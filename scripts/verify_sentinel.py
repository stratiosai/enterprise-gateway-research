"""Verify one protected lab denial against its Sentinel alert and incident."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from uuid import NAMESPACE_URL, uuid5

from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, az, checkpoint_once, guid, lab_cost, run_lock, utc, verify_account, write_once
from tenant_preflight import ARM, GRAPH, ReadFailure, call, validate_targets

REQUIRED = ("run", "tenant", "subscription", "workspace", "request", "incident", "start", "end")
OPTIONAL = ("source_subscription", "defender_incident", "defender_alert")
API = "2025-09-01"
SENTINEL_PRODUCTS = {"azure sentinel", "microsoft sentinel"}


def one(rows, label):
    if len(rows) != 1:
        raise ValueError(f"expected one {label}, found {len(rows)}")
    return rows[0]


def linked_alert_id(row):
    properties = row["properties"]
    alert_id = guid(properties["systemAlertId"])
    if guid(row["name"]) != alert_id:
        raise ValueError("incident alert name and system alert ID disagree")
    return alert_id


def object_value(value):
    return json.loads(value) if isinstance(value, str) else value


def verify_alert(rows, linked_ids, decision):
    expected = {"RequestId": decision["request"], "ClientId": decision["client"],
                "Gateway": decision["gateway"], "PolicyRevision": decision["revision"],
                "ToolClass": decision.get("tool_class", "unapproved")}
    matches = []
    for row in rows:
        if guid(row["SystemAlertId"]) not in linked_ids or row["ProductName"].lower() not in SENTINEL_PRODUCTS:
            continue
        properties = object_value(row["ExtendedProperties"])
        details = object_value(properties.get("Custom Details", {}))
        if (any(details.get(key) not in (value, [value]) for key, value in expected.items())
                or details.get("Denials") not in ("1", ["1"], [1], 1)):
            continue
        accounts = [item for item in object_value(row["Entities"])
                    if item.get("Type", "").lower() == "account"
                    and item.get("AadTenantId", "").lower() == decision["tenant"]
                    and item.get("AadUserId", "").lower() == decision["principal"]]
        if len(accounts) == 1:
            matches.append(row)
    return one(matches, "incident-linked Sentinel alert with matching request and account")


def verify_defender(binding, incident_id, alert_id, system_alert_id, decision, read_graph=call, *, observe=None):
    if not re.fullmatch(r"[1-9][0-9]{0,21}", incident_id) or not re.fullmatch(r"[A-Za-z0-9_-]{1,200}", alert_id):
        raise ValueError("supply exact Defender incident and alert IDs")

    def get(path):
        return read_graph("rest", "--method", "get", "--url", f"{GRAPH}/security/{path}",
                          "--subscription", binding["subscription_id"],
                          "--headers", "Prefer=include-unknown-enum-members")

    fetch = observe or (lambda _, read: read())
    alert = fetch("defender_alert", lambda: get(f"alerts_v2/{alert_id}"))
    if (alert["id"], alert["incidentId"], guid(alert["tenantId"]), alert["serviceSource"],
            guid(alert["providerAlertId"])) != (
            alert_id, incident_id, decision["tenant"], "microsoftSentinel", system_alert_id
    ):
        raise ValueError("Defender alert does not match the exact Sentinel alert, tenant and incident")
    accounts = [item for item in alert["evidence"]
                if item.get("@odata.type") == "#microsoft.graph.security.userEvidence"
                and str((item.get("userAccount") or {}).get("azureAdUserId")).lower() == decision["principal"]
                and str((item.get("userAccount") or {}).get("tenantId")).lower() == decision["tenant"]]
    one(accounts, "Defender user evidence with the same account and tenant")
    incident = fetch("defender_incident", lambda: get(f"incidents/{incident_id}"))
    if incident["id"] != incident_id or (incident.get("redirectIncidentId") or ""):
        raise ValueError("Defender incident is outside the expected ID or has been redirected")
    return {"incident_id": incident_id, "alert_id": alert_id, "service_source": alert["serviceSource"],
            "provider_alert_matches": True, "actor_matched": True}


def verify(args, read_azure=az, read_graph=call, *, snapshot=None, capture=None):
    used = set()

    def observe(label, read):
        used.add(label)
        result = snapshot[label] if snapshot is not None else read()
        if capture is not None:
            capture[label] = result
        return result

    tenant, subscriptions = validate_targets(args.tenant, [args.subscription], [args.workspace])
    binding = {"tenant_id": tenant, "subscription_id": subscriptions[0]}
    source = guid(args.source_subscription or args.subscription)
    source_binding = binding | {"subscription_id": source}
    accounts = (binding, source_binding) if binding != source_binding else (binding,)
    for index, account in enumerate(accounts, 1):
        def account_metadata():
            current = read_azure(account, "account", "show")
            return {field: current[field] for field in ("id", "tenantId", "state", "environmentName")}
        verify_account(account, observe(f"account_{index}", account_metadata))

    start, finish = (lab_cost.timestamp(value) for value in (args.start, args.end))
    if not timedelta(0) < finish - start <= timedelta(hours=2) or finish > utc() + timedelta(seconds=20):
        raise ValueError("choose a completed UTC window of at most two hours")
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        raise ValueError("invalid run alias")
    incident_id, request = guid(args.incident), guid(args.request)
    window = f"TimeGenerated between (datetime({start.isoformat()}) .. datetime({finish.isoformat()}))"
    path = args.workspace
    destination = observe("workspace", lambda: read_azure(binding, "rest", "--method", "get",
                                                           "--url", f"{ARM}{path}?api-version=2023-09-01"))
    if destination["id"].lower() != path.lower():
        raise ValueError("workspace scope mismatch")
    workspace = guid(destination["properties"]["customerId"])

    def query(body):
        return read_azure(binding, "monitor", "log-analytics", "query", "--workspace", workspace,
                          "--analytics-query", body, "--timespan", f"{start.isoformat()}/{finish.isoformat()}")

    base = f"/subscriptions/{source}/resourceGroups/rg-{args.run}/providers"
    gateway = f"{args.run}-apim"
    denial_class = getattr(args, "denial_class", "unapproved_tool")
    component = f"{base}/Microsoft.Insights/components/{args.run}-insights"
    if denial_class == "federated_role":
        decision_query = f"""AppTraces
| where {window} and _ResourceId =~ "{component}" and Message == "mcp.decision"
| extend a=parse_json(tostring(Properties.audit))
| where tostring(a.requestId) =~ "{request}" and tostring(a.gatewayResourceId) =~ "{base}/Microsoft.ApiManagement/service/{gateway}"
| where tostring(a.method) == "tools/call" and tostring(a.decision) == "deny" and tostring(a.branch) == "deny_pre_forward"
| project observed_utc=TimeGenerated, request_id=tostring(a.requestId), event=Message, outcome=tostring(a.reason),
          tool=tostring(a.tool), tenant=tostring(a.tid), principal=tostring(a.userOid), client=tostring(a.clientId),
          gateway=tostring(split(tostring(a.gatewayResourceId), "/")[-1]), revision=tostring(a.policyVersion)
| take 2"""
        expected = ("mcp.decision", "missing_analyst", "hf_models_search")
        revision_length = 64
    elif denial_class == "unapproved_tool":
        decision_query = f"""AppTraces
| where {window} and _ResourceId =~ "{base}/Microsoft.Insights/components/{args.run}-insights"
| where tostring(Properties.request_id) =~ "{request}"
| project observed_utc=TimeGenerated, request_id=tostring(Properties.request_id), event=tostring(Properties.event), outcome=tostring(Properties.outcome), tool=tostring(Properties.tool_class),
          tenant=tostring(Properties.tenant_id), principal=tostring(Properties.principal_id),
          client=tostring(Properties.client_id), gateway=tostring(Properties.gateway), revision=tostring(Properties.policy_revision)
| take 2"""
        expected = ("mcp_pre_forward_denial", "unapproved_tool", "unapproved")
        revision_length = 16
    else:
        raise ValueError("invalid incident denial class")
    trace = one(observe("policy_decisions", lambda: query(decision_query)), "policy decision")
    transport = one(observe("gateway_logs", lambda: query(f"""ApiManagementGatewayLogs
| where {window} and _ResourceId =~ "{base}/Microsoft.ApiManagement/service/{gateway}"
| where CorrelationId =~ "{request}"
| project observed_utc=TimeGenerated, request_id=CorrelationId, status=ResponseCode, forwarded=isnotempty(BackendMethod) or isnotempty(BackendUrl)
| take 2""")), "gateway log")
    if any(guid(row["request_id"]) != request or not start <= lab_cost.timestamp(row["observed_utc"]) <= finish
           for row in (trace, transport)):
        raise ValueError("policy or gateway projection is outside the reviewed request or window")
    if (trace["event"], trace["outcome"], trace["tool"], guid(trace["tenant"]), trace["gateway"],
            int(transport["status"]), transport["forwarded"]) != (
            *expected, tenant, gateway, 403, False
    ) or not re.fullmatch(rf"[a-f0-9]{{{revision_length}}}", trace["revision"]):
        raise ValueError("expected an authenticated 403 denial before forwarding")
    decision = {"request": request, "tenant": tenant, "principal": guid(trace["principal"]),
                "client": guid(trace["client"]), "gateway": gateway, "revision": trace["revision"],
                "tool_class": expected[2]}

    insights = f"{ARM}{path}/providers/Microsoft.SecurityInsights"
    incident_url = f"{insights}/incidents/{incident_id}"
    incident = observe("sentinel_incident", lambda: read_azure(
        binding, "rest", "--method", "get", "--url", f"{incident_url}?api-version={API}"))
    props = incident["properties"]
    rule_id = uuid5(NAMESPACE_URL, f"{path.lower()}|enterprise-mcp-denials|{request}")
    expected_rule = f"{path}/providers/Microsoft.SecurityInsights/alertRules/{rule_id}".lower()
    if incident["id"].lower() != incident_url.removeprefix(ARM).lower() or expected_rule not in {
        item.lower() for item in props["relatedAnalyticRuleIds"]
    }:
        raise ValueError("incident is outside the run's expected workspace or analytic rule")
    links = observe("incident_alert_links", lambda: read_azure(
        binding, "rest", "--method", "post", "--url", f"{incident_url}/alerts?api-version={API}"))
    linked = {linked_alert_id(row) for row in links["value"]}
    if links.get("nextLink") or not 1 <= len(linked) == len(links["value"]) <= 50:
        raise ValueError("incident alert linkage is empty, duplicated, paginated or too broad")
    matches = observe("security_alerts", lambda: query(f"""SecurityAlert
| where {window} and tolower(SystemAlertId) in (dynamic({json.dumps(sorted(linked))}))
| project SystemAlertId, ProductName, ExtendedProperties, Entities, TimeGenerated
| take 51"""))
    alert = verify_alert(matches, linked, decision)
    if not start <= lab_cost.timestamp(alert["TimeGenerated"]) <= finish:
        raise ValueError("Sentinel alert is outside the reviewed window")
    evidence = {"run": args.run, "request": request, "gateway_pre_forward_403": True,
                "analytic_rule": str(rule_id), "incident": incident_id, "alert": guid(alert["SystemAlertId"]),
                "alert_source": alert["ProductName"], "actor_matched": True,
                "provider_incident_url": (props.get("additionalData") or {}).get("providerIncidentUrl")}
    if denial_class == "federated_role":
        evidence["federated_denial"] = {"tenant_id": tenant, "subscription_id": source,
                                        "gateway_id": f"{base}/Microsoft.ApiManagement/service/{gateway}".lower(),
                                        "actor_id": decision["principal"], "client_id": decision["client"],
                                        "policy_revision": decision["revision"], "tool": expected[2],
                                        "reason": expected[1], "timestamp": trace["observed_utc"]}
    if args.defender_incident:
        evidence["defender"] = verify_defender(binding, args.defender_incident, args.defender_alert,
                                               evidence["alert"], decision, read_graph, observe=observe)
    if snapshot is not None and set(snapshot) != used:
        raise ValueError("snapshot contains unexpected evidence sources")
    return evidence


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in REQUIRED:
        parser.add_argument("--" + option, required=True)
    for option in OPTIONAL:
        parser.add_argument("--" + option.replace("_", "-"))
    parser.add_argument("--denial-class", choices=("unapproved_tool", "federated_role"), default="unapproved_tool")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--snapshot", type=Path)
    modes.add_argument("--capture-snapshot", type=Path)
    parser.add_argument("--snapshot-sha256")
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    if bool(args.defender_incident) != bool(args.defender_alert):
        parser.error("provide both Defender IDs for the cross-portal check")
    try:
        bound = {key: getattr(args, key) for key in (*REQUIRED, *OPTIONAL)}
        if args.denial_class != "unapproved_tool":
            bound["denial_class"] = args.denial_class
        if args.snapshot:
            if not args.snapshot_sha256 or not args.out:
                raise ValueError("offline verification requires the reviewed snapshot digest and output")
            payload = bounded_file(args.snapshot, 4 * 1024 * 1024, private=True)
            fingerprint = sha256(payload).hexdigest()
            if fingerprint != args.snapshot_sha256:
                raise ValueError("snapshot differs from the reviewed digest")
            saved = unique_json(payload)
            if saved["binding"] != bound or not isinstance(saved["sources"], dict):
                raise ValueError("snapshot lacks sources or belongs to a different reviewed incident scope")

            def no_live_query(*_):
                raise ValueError("offline verification attempted a network read")

            evidence = verify(args, no_live_query, no_live_query, snapshot=saved["sources"])
            checkpoint_once(args.out, evidence | {"snapshot_sha256": fingerprint, "live_query_performed": False,
                                                  "independent_source_review_required": True})
            print(args.out)
            return
        if args.snapshot_sha256 or args.out:
            raise ValueError("explicit snapshot digest and output are used only for offline verification")
        sources = {} if args.capture_snapshot else None
        evidence = verify(args, capture=sources)
        if sources is not None:
            checkpoint_once(args.capture_snapshot, {"binding": bound, "sources": sources})
        directory = ROOT / "evidence" / args.run / "sentinel"
        with run_lock(directory):
            target = directory / utc().strftime("verified-%Y%m%dT%H%M%S%fZ.json")
            write_once(target, evidence)
        print(target.relative_to(ROOT))
    except (KeyError, OSError, ValueError, TypeError, ReadFailure) as error:
        parser.exit(2, f"Sentinel verification stopped: {error}\n")


if __name__ == "__main__":
    main()
