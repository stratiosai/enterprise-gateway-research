"""Bounded collection into a private, per-attempt directory. Rows are candidates, never proof by count."""
import argparse
from datetime import datetime, timezone, timedelta
import http.client
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import time
from urllib.parse import urlsplit
from uuid import uuid4
from lab import ROOT, capture, guid

GRAPH = "graph.microsoft.com"
SOURCES = ("azure", "sentinel", "agent", "device", "purview")
OPERATIONS = ["InvokeAgent", "InferenceCall", "ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer"]


def check(pattern, value):
    if not re.fullmatch(pattern, value):
        raise ValueError("invalid filter")
    return value


def window(c):
    if c["scope"] != "lab":
        raise ValueError("lab use only")
    check("eg-[a-f0-9]{12}", c["run"])
    a, b = [datetime.fromisoformat(c[k].replace("Z", "+00:00")) for k in ("start", "end")]
    if a.utcoffset() != timedelta() or b.utcoffset() != timedelta() or not timedelta() < b-a <= timedelta(hours=2):
        raise ValueError("require UTC window up to two hours")
    return f"between (datetime({a.isoformat()}) .. datetime({b.isoformat()}))".replace("+00:00", "Z")


class ServiceError(Exception):
    pass


def graph(path, payload=None):
    token = json.loads(capture("az", "account", "get-access-token", "--resource-type", "ms-graph",
                               "--output", "json"))["accessToken"]
    conn = http.client.HTTPSConnection(GRAPH, timeout=60)
    try:
        conn.request("POST" if payload is not None else "GET", "/v1.0/security/" + path,
                     None if payload is None else json.dumps(payload),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        res = conn.getresponse()
        if res.status >= 300:
            raise ServiceError(f"Graph HTTP {res.status}")
        result = json.loads(res.read())
        if "error" in result:
            raise ServiceError("Graph error")
        return result
    finally:
        conn.close()


def audit(c, output):
    operations = set(OPERATIONS)
    user = check(r"[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+", c["user"])
    if user.endswith(".invalid"):
        raise ValueError("placeholder account")
    query = graph("auditLog/queries", dict(displayName=c["run"], filterStartDateTime=c["start"],
                                          filterEndDateTime=c["end"], operationFilters=OPERATIONS,
                                          userPrincipalNameFilters=[user]))
    path = "auditLog/queries/" + guid(query["id"])
    (output / "purview-job.json").write_text(json.dumps({"id": query["id"]}))
    for _ in range(31):
        job = graph(path)
        status = job["status"]
        if job.get("isRecordCountLimitExceeded"):
            raise ServiceError("audit record limit exceeded, narrow the search")
        if status == "succeeded":
            break
        if status not in ("notStarted", "running"):
            raise ServiceError("audit query failed")
        time.sleep(10)
    else:
        raise ServiceError("audit search pending, keep job ID")
    path += "/records"
    page, rows = path, []
    for _ in range(50):
        result = graph(page)
        for item in result["value"]:
            if item.get("operation") not in operations:
                continue
            meta = item.get("auditData") or {}
            if isinstance(meta, str):
                meta = json.loads(meta)
            keep = {k: item.get(k) for k in ("id", "createdDateTime", "operation", "service")}
            for key in ("TraceId", "OpId", "ParentId", "ConversationId", "AgentId", "ToolName",
                        "TargetAgentId", "UserKey", "RequestId", "ErrorCode"):
                if isinstance(meta.get(key), str):
                    keep[key] = meta[key][:256]
            rows.append(keep)
        link = result.get("@odata.nextLink")
        if not link:
            return rows
        parsed = urlsplit(link)
        if (parsed.scheme, parsed.netloc, parsed.path) != ("https", GRAPH, "/v1.0/security/" + path):
            raise ServiceError("untrusted pagination link")
        page = path + "?" + parsed.query
    raise ServiceError("audit truncated, narrow the window")


def logs(workspace, kql):
    return json.loads(capture("az", "monitor", "log-analytics", "query", "-w", guid(workspace),
                              "--analytics-query", kql, "--timespan", "P30D", "-o", "json"))


def hunt(kql):
    return graph("runHuntingQuery", {"Query": kql})["results"]


def collect(c, sources, output):
    period = window(c)
    manifest = {"run": c["run"], "scope": "lab", "start": c["start"], "end": c["end"],
                "created": datetime.now(timezone.utc).isoformat(), "sources": {}}

    def record(name, fetch):
        try:
            rows = fetch()
            if not isinstance(rows, list) or len(rows) > 5000:
                raise ServiceError("unexpected volume or format")
            (output / (name + ".json")).write_text(json.dumps(rows, indent=2))
            status = {"status": "candidate" if rows else "no-match", "rows": len(rows)}
        except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.CalledProcessError,
                ServiceError, http.client.HTTPException) as err:
            status = {"status": "incomplete", "reason": str(err) if isinstance(err, ServiceError)
                      else type(err).__name__}
        manifest["sources"][name] = status
        (output / "index.json").write_text(json.dumps(manifest, indent=2))
        print(name, status["status"], status.get("rows", ""))

    if "azure" in sources:
        if not c.get("workspaces"):
            record("azure", lambda: [])
        for alias, workspace in (c.get("workspaces") or {}).items():
            check("[a-z][a-z0-9-]{0,32}", alias)
            query = f"""AppTraces | where TimeGenerated {period}
| where Message in ("mcp.decision","mcp.transport","mcp.error","record.decision")
| extend a=parse_json(tostring(Properties.audit))
| where tostring(a.runId) == "{c['run']}" and tostring(a.tid) =~ "{guid(c['tenant'])}"
| project TimeGenerated, Message, OperationId, ParentId, rid=tostring(a.requestId),
  gateway=tostring(a.gatewayResourceId), actor=tostring(a.userOid), client=tostring(a.clientId),
  tool=tostring(a.tool), action=tostring(a.action), verdict=tostring(a.decision),
  reason=tostring(a.reason), stage=tostring(a.branch), policy=tostring(a.policyVersion),
  roles=tostring(a.roles), caseRef=tostring(a.clientCaseRef), method=tostring(a.method),
  transport=tostring(a.transportStatus), insights=_ResourceId
| join kind=leftouter (AppRequests | where TimeGenerated {period}
  | project OperationId, ParentId=Id, ResultCode, Success) on OperationId, ParentId
| take 5001"""
            record("azure-" + alias, lambda: logs(workspace, query))
            gateway_id = (f"/subscriptions/{guid(c['subscription'])}/resourceGroups/rg-{c['run']}"
                          f"/providers/Microsoft.ApiManagement/service/{c['run']}-apim")
            record("apim-" + alias, lambda: logs(workspace, f"""ApiManagementGatewayLogs
| where TimeGenerated {period} and _ResourceId =~ "{gateway_id}" and ApiId == "hf-lab"
| project TimeGenerated, rid=tostring(CorrelationId), gateway=_ResourceId,
  ResponseCode, BackendResponseCode, BackendTime, LastErrorReason
| take 5001"""))
    if "sentinel" in sources:
        def alerts():
            ids = [guid(v) for v in c["requests"]]
            if not 1 <= len(ids) <= 100:
                raise ValueError("supply exact request IDs")
            return logs(c["sentinel"], f"""SecurityAlert | where TimeGenerated {period}
| extend d=parse_json(tostring(parse_json(ExtendedProperties)["Custom Details"]))
| mv-expand rid=d.RequestId | where tostring(rid) in (dynamic({json.dumps(ids)}))
| project TimeGenerated, SystemAlertId, ProductName, RequestId=tostring(rid)
| join kind=leftouter (SecurityIncident | where TimeGenerated {period}
  | mv-expand ref=AlertIds | project SystemAlertId=tostring(ref), IncidentNumber, ProviderName)
  on SystemAlertId | take 5001""")
        record("sentinel", alerts)
    if "agent" in sources:
        record("agent", lambda: hunt(f"""CloudAppEvents | where Timestamp {period}
| where ActionType in (dynamic({json.dumps(OPERATIONS)}))
| extend agent=tostring(RawEventData.AgentId), target=tostring(RawEventData.TargetAgentId)
| where agent =~ "{check('[A-Za-z0-9_.-]{1,120}', c['agent'])}" or target =~ "{c['agent']}"
| project Timestamp, ActionType, ReportId, AccountObjectId, agent, target,
  trace=tostring(RawEventData.TraceId), parent=tostring(RawEventData.ParentId),
  session=tostring(RawEventData.ConversationId), tool=tostring(RawEventData.ToolName)
| take 5001"""))
    if "device" in sources:
        record("network", lambda: hunt(f"""DeviceNetworkEvents | where Timestamp {period}
| where DeviceId == "{check('[a-fA-F0-9]{32,64}', c['device'])}"
| where RemoteUrl =~ "{check('[A-Za-z0-9.-]{1,253}', c['gateway_host'])}" or tostring(parse_url(RemoteUrl).Host) =~ "{c['gateway_host']}"
| project Timestamp, DeviceId, ReportId, InitiatingProcessId, InitiatingProcessFileName, RemotePort
| take 5001"""))
        record("process", lambda: hunt(f"""DeviceProcessEvents | where Timestamp {period}
| where DeviceId == "{check('[a-fA-F0-9]{32,64}', c['device'])}"
| where FileName in~ ("codex","codex.exe","ChatGPT") or InitiatingProcessFileName in~ ("codex","codex.exe","ChatGPT")
| project Timestamp, DeviceId, ReportId, FileName, ProcessId, InitiatingProcessFileName
| take 5001"""))
    if "purview" in sources:
        record("purview", lambda: audit(c, output))
    return manifest


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=ROOT / ".local/collection.json")
    p.add_argument("--sources", nargs="+", choices=SOURCES, required=True)
    args = p.parse_args()
    c = json.loads(args.config.read_text())
    window(c)
    account = json.loads(capture("az", "account", "show", "-o", "json"))
    if (account["environmentName"] != "AzureCloud" or account["state"] != "Enabled" or
            guid(account["tenantId"]) != guid(c["tenant"]) or guid(account["id"]) != guid(c["subscription"])
            or guid(c["tenant"]) != os.getenv("LAB_TENANT") or guid(c["subscription"]) != os.getenv("LAB_SUBSCRIPTION")):
        sys.exit("wrong target, check the active Azure CLI profile and lab boundaries")
    output = ROOT / "evidence" / c["run"] / ("collection-" + uuid4().hex)
    output.mkdir(parents=True)
    print("Private candidate metadata:", output)
    result = collect(c, args.sources, output)
    if any(s["status"] != "candidate" for s in result["sources"].values()):
        sys.exit(2)


if __name__ == "__main__":
    main()
