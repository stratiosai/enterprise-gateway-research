"""Bounded collection into a private, per-attempt directory. Rows are candidates, never proof by count."""
import argparse
from datetime import datetime, timezone, timedelta
from hashlib import sha256
import http.client
import json
import os
import re
from pathlib import Path
import subprocess
import sys
from tempfile import NamedTemporaryFile
import time
from urllib.parse import urlsplit
from uuid import uuid4
from agent_audit import OPERATIONS as AGENT_OPERATIONS, audit_projection, load_private
from federation_azure import INSIGHTS
from lab import ROOT, guid
from scenario import run_lock
from tenant_preflight import ReadFailure, call

GRAPH = "graph.microsoft.com"
SOURCES = ("azure", "lifecycle", "native", "sentinel", "agent", "device", "endpoint", "purview")
OPERATIONS = sorted(AGENT_OPERATIONS)


def check(pattern, value):
    if not re.fullmatch(pattern, value):
        raise ValueError("invalid filter")
    return value


def endpoint_queries(config):
    period = window(config)
    target = config["endpoint"]
    device = check(r"[a-fA-F0-9]{32,64}", config["device"])
    entra_device = guid(target["entra_device"])
    agent = check(r"[A-Za-z0-9_.:-]{1,160}", target["local_agent"])
    bridge = check(r"[A-Za-z0-9_.-]{1,100}", target["bridge_image"])
    gateway = check(r"[A-Za-z0-9.-]{1,253}", config["gateway_host"])
    if "." not in gateway or gateway.lower().endswith(".invalid"):
        raise ValueError("provide the exact pilot gateway hostname")
    return {
        "endpoint-health": f"""DeviceInfo | where Timestamp {period}
| where DeviceId == "{device}" and AadDeviceId =~ "{entra_device}"
| project Timestamp, DeviceId, AadDeviceId, OnboardingStatus, SensorHealthState, OSPlatform
| take 5001""",
        "endpoint-discovery": f"""AgentsInfo | where Timestamp {period}
| where Platform == "LocalAgents" and AgentId == "{agent}"
| extend meta=parse_json(tostring(RawAgentInfo)).localAgentMetadata
| where tostring(meta.aadDeviceId) =~ "{entra_device}"
| project Timestamp, AgentId, AadDeviceId=tostring(meta.aadDeviceId), LifecycleStatus, Version,
  TrustedProcess=tostring(meta.trustedProcess), AutoApprove=tostring(meta.autoApprove)
| take 5001""",
        "endpoint-bridge": f"""DeviceProcessEvents | where Timestamp {period}
| where DeviceId == "{device}" and ActionType == "ProcessCreated" and FileName =~ "{bridge}"
| project Timestamp, DeviceId, ReportId, FileName, ProcessId, ProcessCreationTime,
  ProcessUniqueId=tostring(column_ifexists("ProcessUniqueId", ""))
| take 5001""",
        "endpoint-egress": f"""DeviceNetworkEvents | where Timestamp {period}
| where DeviceId == "{device}" and RemotePort == 443 and InitiatingProcessFileName =~ "{bridge}"
| where RemoteUrl =~ "{gateway}" or tostring(parse_url(RemoteUrl).Host) =~ "{gateway}"
| project Timestamp, DeviceId, ReportId, ActionType, InitiatingProcessId, InitiatingProcessCreationTime,
  InitiatingProcessUniqueId=tostring(column_ifexists("InitiatingProcessUniqueId", ""))
| take 5001""",
    }


def window(c):
    if c["scope"] != "lab":
        raise ValueError("lab use only")
    check("eg-[a-f0-9]{12}", c["run"])
    a, b = [datetime.fromisoformat(c[k].replace("Z", "+00:00")) for k in ("start", "end")]
    if a.utcoffset() != timedelta() or b.utcoffset() != timedelta() or not timedelta() < b-a <= timedelta(hours=2):
        raise ValueError("require UTC window up to two hours")
    return f"between (datetime({a.isoformat()}) .. datetime({b.isoformat()}))".replace("+00:00", "Z")


class ServiceError(Exception):
    def __init__(self, message, *, retryable=False):
        super().__init__(message)
        self.retryable = retryable


def save_json(path, value):
    with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}-", mode="w", delete=False) as stream:
        pending = Path(stream.name)
        try:
            json.dump(value, stream, indent=2)
            stream.flush()
            os.fsync(stream.fileno())
            os.replace(pending, path)
        finally:
            pending.unlink(missing_ok=True)


def graph(path, payload=None):
    token = call("account", "get-access-token", "--resource-type", "ms-graph")["accessToken"]
    conn = http.client.HTTPSConnection(GRAPH, timeout=60)
    try:
        conn.request("POST" if payload is not None else "GET", "/v1.0/security/" + path,
                     None if payload is None else json.dumps(payload),
                     {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        res = conn.getresponse()
        if res.status >= 300:
            retryable = res.status in (429, 500, 502, 503, 504)
            raise ServiceError(f"Graph HTTP {res.status}", retryable=retryable)
        raw = res.read(8_000_001)
        if len(raw) > 8_000_000:
            raise ServiceError("Graph response exceeded the evidence size limit")
        result = json.loads(raw)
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
    job_file = output / "purview-job.json"
    if job_file.exists():
        job_id = guid(load_private(job_file)[0]["id"])
    else:
        submission = output / "purview-submit.json"
        if submission.exists():
            raise ServiceError("Purview submission outcome is unknown; recover the original job before resuming")
        save_json(submission, {"started": datetime.now(timezone.utc).isoformat()})
        query = graph("auditLog/queries", dict(displayName=c["run"], filterStartDateTime=c["start"],
                                              filterEndDateTime=c["end"], operationFilters=OPERATIONS,
                                              userPrincipalNameFilters=[user]))
        job_id = guid(query["id"])
        save_json(job_file, {"id": job_id})
    path = "auditLog/queries/" + job_id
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
            rows.append(audit_projection(item))
            if len(rows) > 5000:
                raise ServiceError("audit projection exceeded the evidence row limit")
        link = result.get("@odata.nextLink")
        if not link:
            return rows
        parsed = urlsplit(link)
        if (parsed.scheme, parsed.netloc, parsed.path) != ("https", GRAPH, "/v1.0/security/" + path):
            raise ServiceError("untrusted pagination link")
        page = path + "?" + parsed.query
    raise ServiceError("audit truncated, narrow the window")


def logs(workspace, kql):
    return call("monitor", "log-analytics", "query", "-w", guid(workspace),
                "--analytics-query", kql, "--timespan", "P30D")


def hunt(kql):
    return graph("runHuntingQuery", {"Query": kql})["results"]


def request_ids(config):
    ids = [guid(value) for value in config["requests"]]
    if not 1 <= len(ids) <= 100 or len(set(ids)) != len(ids):
        raise ValueError("supply one to 100 distinct exact request IDs")
    return json.dumps(ids)


def gateway_scope(config):
    return (f"/subscriptions/{guid(config['subscription'])}/resourceGroups/rg-{config['run']}"
            f"/providers/Microsoft.ApiManagement/service/{config['run']}-apim")


def exact_azure_projection(config, alias, name):
    component = config["insights"][alias].lower()
    match = INSIGHTS.fullmatch(component)
    if not match or guid(match[1]) != guid(config["subscription"]):
        raise ValueError("the Application Insights component must be in the approved lab subscription")
    revision = check(r"(?:[a-f0-9]{16}|[a-f0-9]{64})", config["policy_revision"])
    values = {
        "<app-insights-arm-id>": component, "<gateway-arm-id>": gateway_scope(config),
        "<start-utc>": datetime.fromisoformat(config["start"]).isoformat(),
        "<end-utc>": datetime.fromisoformat(config["end"]).isoformat(),
        "<run-id>": config["run"], "<policy-revision>": revision,
    }
    lifecycle = (ROOT / "queries/regional-diagnostics/mcp-lifecycle.kql").read_text()
    for key, value in values.items():
        lifecycle = lifecycle.replace(key, value)
    lifecycle = lifecycle.replace('("<exact-request-id>")', f"(dynamic({request_ids(config)}))")
    if name == "lifecycle":
        return lifecycle
    server = check(r"[a-z][a-z0-9-]{0,63}", config.get("api_id", "hf-lab"))
    return f"""let lifecycle = AppTraces
| where TimeGenerated {window(config)} and _ResourceId =~ '{component}' and Message == 'mcp.lifecycle'
| extend a=parse_json(tostring(Properties.audit))
| where tostring(a.runId) == '{config["run"]}' and tostring(a.gatewayResourceId) =~ '{gateway_scope(config)}'
| where tostring(a.policyVersion) == '{revision}' and tostring(a.stage) == 'response'
| where tolower(tostring(a.requestId)) in (dynamic({request_ids(config)}))
| project request_id=tostring(a.requestId), trace_id=OperationId, http_span=ParentId,
  route=tostring(a.route), revision=tostring(a.policyVersion);
let requests = AppRequests
| where TimeGenerated {window(config)} and _ResourceId =~ '{component}'
| where tostring(Properties['api.type']) == 'Mcp' and tostring(Properties['service.name']) == '{server}'
| where tostring(Properties['gen_ai.operation.name']) == 'tools/call'
| project trace_id=OperationId, http_span=Id, tool=tostring(Properties['gen_ai.tool.name']),
  native_status=ResultCode, duration_ms=DurationMs, event_utc=TimeGenerated;
lifecycle
| join kind=inner requests on trace_id, http_span
| project request_id, trace_id, http_span, route, revision, tool, native_status, duration_ms, event_utc
| take 501"""


def poll_source(fetch, polls, delay, *, sleep=time.sleep):
    history = []
    for attempt in range(polls):
        retryable = False
        try:
            rows = fetch()
            if not isinstance(rows, list) or len(rows) > 5000:
                raise ServiceError("unexpected volume or format")
            state = {"status": "candidate" if rows else "no-match", "rows": len(rows)}
            retryable = not rows
        except (ValueError, KeyError, TypeError, AttributeError, OSError, subprocess.CalledProcessError,
                ServiceError, ReadFailure, http.client.HTTPException) as error:
            rows = None
            reason = (error.state if isinstance(error, ReadFailure)
                      else str(error) if isinstance(error, ServiceError) else type(error).__name__)
            state = {"status": "incomplete", "reason": reason}
            retryable = (isinstance(error, ServiceError) and error.retryable
                         or isinstance(error, ReadFailure) and error.state in {"timeout", "throttled", "transient_service"}
                         or isinstance(error, TimeoutError))
        history.append(state | {"utc": datetime.now(timezone.utc).isoformat()})
        if not retryable or attempt + 1 == polls:
            return rows, state, history
        sleep(delay)


def collect(c, sources, output, *, config_digest=None, resume=False, retry_of=None, polls=1, delay=10):
    period = window(c)
    config_digest = config_digest or sha256(json.dumps(c, sort_keys=True).encode()).hexdigest()
    index = output / "index.json"
    requested = sorted(set(sources))
    if resume:
        manifest, _ = load_private(index)
        if (manifest["run"] != c["run"] or manifest["scope"] != "lab" or manifest["config_sha256"] != config_digest
                or manifest["requested_sources"] != requested):
            raise ValueError("resume requires the original configuration and exact source selection")
        manifest.pop("finished_utc", None)
    else:
        manifest = {"run": c["run"], "scope": "lab", "start": c["start"], "end": c["end"],
                    "created": datetime.now(timezone.utc).isoformat(), "sources": {}, "requested_sources": requested,
                    "config_sha256": config_digest, "retry_of": retry_of}
    save_json(index, manifest)

    def record(name, fetch):
        target = output / (name + ".json")
        earlier = manifest["sources"].get(name, {})
        if earlier.get("status") == "candidate":
            _, digest = load_private(target)
            if digest != earlier["sha256"]:
                raise ValueError("saved candidate rows changed after collection")
            return
        # Purview already polls its persisted server-side job. Avoid issuing a
        # second empty-history poll for a completed search in this invocation.
        rows, status, history = poll_source(fetch, 1 if name == "purview" else polls, delay)
        collector_hash = sha256(Path(__file__).read_bytes()).hexdigest()
        status["polls"] = earlier.get("polls", []) + [row | {"collector_sha256": collector_hash} for row in history]
        if rows is not None:
            save_json(target, rows)
            status["sha256"] = sha256(target.read_bytes()).hexdigest()
        manifest["sources"][name] = status
        save_json(index, manifest)
        print(name, status["status"], status.get("rows", ""))

    if "azure" in sources:
        if not c.get("workspaces"):
            record("azure", lambda: [])
        for alias, workspace in (c.get("workspaces") or {}).items():
            check("[a-z][a-z0-9-]{0,32}", alias)
            ids = request_ids(c)
            gateway_id = gateway_scope(c)
            api = check(r"[a-z][a-z0-9-]{0,63}", c.get("api_id", "hf-lab"))
            query = f"""AppTraces | where TimeGenerated {period}
| where Message in ("mcp.decision","mcp.transport","mcp.error","record.decision")
| extend a=parse_json(tostring(Properties.audit))
| where tostring(a.runId) == "{c['run']}" and tostring(a.tid) =~ "{guid(c['tenant'])}"
| where tostring(a.gatewayResourceId) =~ "{gateway_id}" and tolower(tostring(a.requestId)) in (dynamic({ids}))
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
            record("apim-" + alias, lambda: logs(workspace, f"""ApiManagementGatewayLogs
| where TimeGenerated {period} and _ResourceId =~ "{gateway_id}" and ApiId == "{api}"
| where tolower(tostring(CorrelationId)) in (dynamic({ids}))
| project TimeGenerated, rid=tostring(CorrelationId), gateway=_ResourceId,
  ResponseCode, BackendResponseCode, BackendTime, LastErrorReason
| take 5001"""))
    for name in ("lifecycle", "native"):
        if name not in sources:
            continue
        if not c.get("workspaces"):
            record(name, lambda: [])
        for alias, workspace in (c.get("workspaces") or {}).items():
            check("[a-z][a-z0-9-]{0,32}", alias)
            def collect_exact():
                rows = logs(workspace, exact_azure_projection(c, alias, name))
                limit = 200 if name == "lifecycle" else 500
                if not isinstance(rows, list) or len(rows) > limit:
                    raise ServiceError("exact Azure projection exceeded its row limit")
                return rows

            record(f"{name}-{alias}", collect_exact)
    if "sentinel" in sources:
        def alerts():
            ids = request_ids(c)
            return logs(c["sentinel"], f"""SecurityAlert | where TimeGenerated {period}
| extend d=parse_json(tostring(parse_json(ExtendedProperties)["Custom Details"]))
| mv-expand rid=d.RequestId | where tolower(tostring(rid)) in (dynamic({ids}))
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
    if "endpoint" in sources:
        try:
            queries = endpoint_queries(c)
        except (KeyError, ValueError, TypeError):
            def missing_endpoint_binding():
                raise ServiceError("invalid endpoint pilot binding")
            record("endpoint", missing_endpoint_binding)
        else:
            for name, query in queries.items():
                record(name, lambda: hunt(query))
    if "purview" in sources:
        record("purview", lambda: audit(c, output))
    manifest["finished_utc"] = datetime.now(timezone.utc).isoformat()
    save_json(index, manifest)
    return manifest


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, default=ROOT / ".local/collection.json")
    p.add_argument("--sources", nargs="+", choices=SOURCES)
    p.add_argument("--render-endpoint", action="store_true", help="Print only the scoped endpoint queries for owner execution")
    p.add_argument("--resume", help="Existing collection name with the identical configuration and sources")
    p.add_argument("--retry-of", help="Prior collection name retained as a separate attempt")
    p.add_argument("--poll-attempts", type=int, choices=range(1, 7), default=1, metavar="1..6")
    p.add_argument("--poll-seconds", type=int, choices=range(1, 31), default=10, metavar="1..30")
    args = p.parse_args()
    if bool(args.sources) == args.render_endpoint or (args.render_endpoint and (args.resume or args.retry_of)):
        p.error("choose a source collection or an endpoint query render")
    if args.resume and args.retry_of:
        p.error("choose either resume or a separate retry")
    try:
        c, digest = load_private(args.config)
        window(c)
        if args.render_endpoint:
            for name, query in endpoint_queries(c).items():
                print(f"// {name}\n{query}\n")
            return
        account = call("account", "show")
        if (account["environmentName"] != "AzureCloud" or account["state"] != "Enabled" or
                guid(account["tenantId"]) != guid(c["tenant"]) or guid(account["id"]) != guid(c["subscription"])
                or guid(c["tenant"]) != os.getenv("LAB_TENANT") or guid(c["subscription"]) != os.getenv("LAB_SUBSCRIPTION")):
            raise ValueError("wrong target, check the active Azure CLI profile and lab boundaries")
        root = ROOT / "evidence" / c["run"]
        for name in (args.resume, args.retry_of):
            if name:
                previous = root / check(r"collection-[a-f0-9]{32}", name)
                if previous.is_symlink() or not (previous / "index.json").is_file():
                    raise ValueError("previous collection is not present in this run")
                metadata, _ = load_private(previous / "index.json")
                if metadata["run"] != c["run"] or metadata["scope"] != "lab":
                    raise ValueError("previous collection belongs to a different run")
        output = root / (args.resume or "collection-" + uuid4().hex)
        print("Private candidate metadata:", output)
        with run_lock(output):
            result = collect(c, args.sources, output, config_digest=digest, resume=bool(args.resume),
                             retry_of=args.retry_of, polls=args.poll_attempts, delay=args.poll_seconds)
        if any(s["status"] != "candidate" for s in result["sources"].values()):
            sys.exit(2)
    except ReadFailure as error:
        p.exit(2, f"Collection stopped ({error.state}).\n")
    except (KeyError, OSError, TypeError, ValueError) as error:
        p.exit(2, f"Collection stopped: {error}\n")


if __name__ == "__main__":
    main()
