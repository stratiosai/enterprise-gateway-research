"""Verify one protected lab denial against its Sentinel alert and incident."""

import argparse
from datetime import timedelta
import json
import os
import re
from uuid import NAMESPACE_URL, uuid5

from scenario import ROOT, az, guid, lab_cost, run_lock, utc, verify_account, write_once
from tenant_preflight import ARM, validate_targets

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
                "ToolClass": "unapproved"}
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


def verify(args, read_azure=az):
    tenant, subscriptions = validate_targets(args.tenant, [args.subscription], [args.workspace])
    binding = {"tenant_id": tenant, "subscription_id": subscriptions[0]}
    source = guid(args.source_subscription or args.subscription)
    source_binding = binding | {"subscription_id": source}
    for account in (binding, source_binding) if binding != source_binding else (binding,):
        verify_account(account, read_azure(account, "account", "show"))

    start, finish = (lab_cost.timestamp(value) for value in (args.start, args.end))
    if not timedelta(0) < finish - start <= timedelta(hours=2) or finish > utc() + timedelta(seconds=20):
        raise ValueError("choose a completed UTC window of at most two hours")
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        raise ValueError("invalid run alias")
    incident_id, request = guid(args.incident), guid(args.request)
    window = f"TimeGenerated between (datetime({start.isoformat()}) .. datetime({finish.isoformat()}))"
    path = args.workspace
    destination = read_azure(binding, "rest", "--method", "get",
                             "--url", f"{ARM}{path}?api-version=2023-09-01")
    if destination["id"].lower() != path.lower():
        raise ValueError("workspace scope mismatch")
    workspace = guid(destination["properties"]["customerId"])

    def query(body):
        return read_azure(binding, "monitor", "log-analytics", "query", "--workspace", workspace,
                          "--analytics-query", body, "--timespan", f"{start.isoformat()}/{finish.isoformat()}")

    base = f"/subscriptions/{source}/resourceGroups/rg-{args.run}/providers"
    gateway = f"{args.run}-apim"
    trace = one(query(f"""AppTraces
| where {window} and _ResourceId =~ "{base}/Microsoft.Insights/components/{args.run}-insights"
| where tostring(Properties.request_id) =~ "{request}"
| project event=tostring(Properties.event), outcome=tostring(Properties.outcome), tool=tostring(Properties.tool_class),
          tenant=tostring(Properties.tenant_id), principal=tostring(Properties.principal_id),
          client=tostring(Properties.client_id), gateway=tostring(Properties.gateway), revision=tostring(Properties.policy_revision)
| take 2"""), "policy decision")
    transport = one(query(f"""ApiManagementGatewayLogs
| where {window} and _ResourceId =~ "{base}/Microsoft.ApiManagement/service/{gateway}"
| where CorrelationId =~ "{request}"
| project status=ResponseCode, forwarded=isnotempty(BackendMethod) or isnotempty(BackendUrl)
| take 2"""), "gateway log")
    if (trace["event"], trace["outcome"], trace["tool"], guid(trace["tenant"]), trace["gateway"],
            int(transport["status"]), transport["forwarded"]) != (
            "mcp_pre_forward_denial", "unapproved_tool", "unapproved", tenant, gateway, 403, False
    ) or not re.fullmatch(r"[a-f0-9]{16}", trace["revision"]):
        raise ValueError("expected an authenticated 403 denial before forwarding")
    decision = {"request": request, "tenant": tenant, "principal": guid(trace["principal"]),
                "client": guid(trace["client"]), "gateway": gateway, "revision": trace["revision"]}

    insights = f"{ARM}{path}/providers/Microsoft.SecurityInsights"
    incident_url = f"{insights}/incidents/{incident_id}"
    incident = read_azure(binding, "rest", "--method", "get", "--url", f"{incident_url}?api-version={API}")
    props = incident["properties"]
    rule_id = uuid5(NAMESPACE_URL, f"{path.lower()}|enterprise-mcp-denials|{request}")
    expected_rule = f"{path}/providers/Microsoft.SecurityInsights/alertRules/{rule_id}".lower()
    if incident["id"].lower() != incident_url.removeprefix(ARM).lower() or expected_rule not in {
        item.lower() for item in props["relatedAnalyticRuleIds"]
    }:
        raise ValueError("incident is outside the run's expected workspace or analytic rule")
    links = read_azure(binding, "rest", "--method", "post", "--url", f"{incident_url}/alerts?api-version={API}")
    linked = {linked_alert_id(row) for row in links["value"]}
    if links.get("nextLink") or not 1 <= len(linked) <= 50:
        raise ValueError("incident alert linkage is empty, paginated or too broad")
    matches = query(f"""SecurityAlert
| where {window} and tolower(SystemAlertId) in (dynamic({json.dumps(sorted(linked))}))
| project SystemAlertId, ProductName, ExtendedProperties, Entities, TimeGenerated
| take 51""")
    alert = verify_alert(matches, linked, decision)
    return {"run": args.run, "request": request, "gateway_pre_forward_403": True,
            "analytic_rule": str(rule_id), "incident": incident_id, "alert": guid(alert["SystemAlertId"]),
            "alert_source": alert["ProductName"], "actor_matched": True,
            "provider_incident_url": (props.get("additionalData") or {}).get("providerIncidentUrl")}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("run", "tenant", "subscription", "workspace", "request", "incident", "start", "end"):
        parser.add_argument("--" + option, required=True)
    parser.add_argument("--source-subscription")
    args = parser.parse_args()
    try:
        evidence = verify(args)
        directory = ROOT / "evidence" / args.run / "sentinel"
        with run_lock(directory):
            target = directory / utc().strftime("verified-%Y%m%dT%H%M%S%fZ.json")
            write_once(target, evidence)
        print(target.relative_to(ROOT))
    except (KeyError, OSError, ValueError, TypeError) as error:
        parser.exit(2, f"Sentinel verification stopped: {error}\n")


if __name__ == "__main__":
    main()
