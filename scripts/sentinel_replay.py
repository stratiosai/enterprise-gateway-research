"""Rehearse one benign, synthetic Sentinel alert and incident without input ingestion."""

import argparse
from datetime import timedelta
import json
import os
import re
import subprocess
import time
from uuid import NAMESPACE_URL, uuid5

from protected_stage import cloud_preflight
from scenario import RUNS, az, guid, lab_cost, provider_override, read, run_lock, utc, write_once
from sentinel_fixture import API, STAGE, cost_check, resource_ids, scope, verify_live
from verify_sentinel import SENTINEL_PRODUCTS, linked_alert_id, object_value

ARM = "https://management.azure.com"
RULE_FIELDS = (
    "displayName", "description", "severity", "enabled", "query", "queryFrequency",
    "queryPeriod", "triggerOperator", "triggerThreshold", "suppressionDuration",
    "suppressionEnabled", "incidentConfiguration",
)


class Pending(Exception):
    pass


def expression(case, created, expires):
    return f"""datatable(Eligible:bool, CaseKind:string)[true, "synthetic_signal", false, "negative_control"]
| extend TimeGenerated=datetime({created.isoformat()}), LabCase="{case}"
| where Eligible and now() <= datetime({expires.isoformat()})
| project TimeGenerated, LabCase, CaseKind"""


def alert_record(rows, case):
    matches = []
    for row in rows:
        properties = object_value(row["ExtendedProperties"])
        details = object_value(properties.get("Custom Details", {}))
        if details.get("LabCase") not in ([case], case):
            continue
        if details.get("CaseKind") not in (["synthetic_signal"], "synthetic_signal"):
            raise ValueError("the Sentinel signal matched an unexpected case, including the negative control")
        if row["ProductName"].lower() not in SENTINEL_PRODUCTS:
            raise ValueError("the signal alert did not identify Sentinel as its source")
        matches.append(row)
    if not matches:
        raise Pending("alert absent")
    if len(matches) != 1:
        raise ValueError("the fixture produced duplicate alerts")
    return matches[0]


def workspace_query(binding, fetch):
    workspace = scope(binding)
    account_workspace = fetch(binding, "rest", "--method", "get",
                              "--url", f"{ARM}{workspace}?api-version=2023-09-01")
    if account_workspace["id"].lower() != workspace.lower():
        raise ValueError("workspace readback is out of scope")
    customer = guid(account_workspace["properties"]["customerId"])

    def query(kql):
        return fetch(binding, "monitor", "log-analytics", "query", "--workspace", customer,
                     "--timespan", "PT1H", "--analytics-query", kql)

    return query


def arm_signal(link, run, started, deadline):
    values = link["properties"]
    occurrence = lab_cost.timestamp(values["timeGenerated"])
    if (values["alertDisplayName"] != f"Disposable configuration proof | {run}"
            or values["productName"].lower() not in SENTINEL_PRODUCTS
            or not started <= occurrence <= deadline
            or str(values["additionalData"]["Search Query Results Overall Count"]) != "1"):
        raise ValueError("the incident link is not the exact fresh Sentinel signal")
    return {"alert_id": linked_alert_id(link), "alert_source": values["productName"],
            "occurrence_utc": values["timeGenerated"], "positive_matches": 1, "negative_matches": 0}


def observe(binding, case, started, rule, deadline, *, fetch=az, pause=time.sleep, query=None):
    base = scope(binding) + "/providers/Microsoft.SecurityInsights"
    if query is None:
        query = workspace_query(binding, fetch)
    result = None
    workspace_deadline = deadline
    workspace_state = "not_observed"

    while utc() < deadline:
        try:
            result = fetch(binding, "rest", "--method", "get", "--url",
                           f"{ARM}{base}/incidents?api-version={API}&$top=25")
            if result.get("nextLink"):
                raise ValueError("unexpected incident pagination in the disposable workspace")
            selected = [row for row in result["value"] if rule.lower() in {
                value.lower() for value in (row["properties"].get("relatedAnalyticRuleIds") or [])
            }]
            if not selected:
                raise Pending("incident absent")
            if len(selected) != 1:
                raise ValueError("the fixture produced duplicate incidents")
            incident = selected[0]
            identifier = guid(incident["name"])
            incident_path = f"{base}/incidents/{identifier}"
            if incident["id"].lower() != incident_path.lower():
                raise ValueError("incident scope differs from the disposable workspace")
            links = fetch(binding, "rest", "--method", "post",
                          "--url", f"{ARM}{incident_path}/alerts?api-version={API}")
            if not links["value"]:
                raise Pending("incident has no alert links yet")
            if len(links["value"]) != 1 or links.get("nextLink"):
                raise ValueError("fixture incident has unexpected alert links")
            arm_link = arm_signal(links["value"][0], binding["run"], started, deadline)
            if result is None:
                workspace_deadline = min(deadline, utc() + timedelta(minutes=2))
            properties = incident["properties"]
            result = {"incident_id": identifier, "incident_number": properties["incidentNumber"],
                      "provider_incident_url": (properties.get("additionalData") or {}).get("providerIncidentUrl"),
                      "arm_incident_alert_verified": True, **arm_link}
            kql = f"""SecurityAlert
| where TimeGenerated >= datetime({started.isoformat()})
| where tostring(ExtendedProperties) contains_cs "{case}"
| project SystemAlertId, TimeGenerated, ProductName, ExtendedProperties
| take 10"""
            alert = alert_record(query(kql), case)
            if guid(alert["SystemAlertId"]) != arm_link["alert_id"]:
                raise ValueError("the incident's linked alert differs from the exact signal")
            return result | {"workspace_alert_state": "verified"}
        except Pending as error:
            status = str(error)
        except ValueError as error:
            if not str(error).startswith("az monitor failed"):
                raise
            status = "workspace SecurityAlert query unavailable"
            workspace_state = "query_unavailable"
        if result is not None and utc() >= workspace_deadline:
            return result | {"workspace_alert_state": workspace_state}
        print(f"Waiting for synthetic Sentinel evidence ({status}).", flush=True)
        pause(max(0, min(25, (deadline - utc()).total_seconds())))
    if result is not None:
        return result | {"workspace_alert_state": workspace_state}
    raise ValueError("the incident did not link the synthetic alert before expiry")


def replay(directory, binding):
    remaining = lab_cost.timestamp(binding["expires_at"])
    started = utc()
    deadline = min(started + timedelta(minutes=18), remaining - timedelta(minutes=5))
    if deadline - started < timedelta(minutes=12):
        raise ValueError("allow at least 17 minutes before the run expires")
    cost_check(directory, binding)
    cloud_preflight(binding)
    verify_live(binding)
    if not (directory / f"{STAGE}.applied.json").is_file():
        raise ValueError("the reviewed Sentinel fixture must be deployed")
    workspace = scope(binding)
    base = workspace + "/providers/Microsoft.SecurityInsights"
    automation = az(binding, "rest", "--method", "get", "--url", f"{ARM}{base}/automationRules?api-version={API}")
    if automation["value"] or automation.get("nextLink"):
        raise ValueError("the disposable workspace contains automation rules")
    rule = resource_ids(binding)["azapi_resource.disabled_rule"]
    url = f"{ARM}{rule}?api-version={API}"
    original = az(binding, "rest", "--method", "get", "--url", url)
    etag = original["etag"]
    disabled = {field: original["properties"][field] for field in RULE_FIELDS}
    case = str(uuid5(NAMESPACE_URL, binding["run"] + "/sentinel-benign-replay"))
    query = expression(case, started, deadline)
    query_workspace = workspace_query(binding, az)
    checked = query_workspace(query)
    if len(checked) != 1 or checked[0]["LabCase"] != case or checked[0]["CaseKind"] != "synthetic_signal":
        raise ValueError("Azure Monitor did not return exactly the selected synthetic case")
    desired = disabled | {
        "enabled": True, "incidentConfiguration": {"createIncident": True},
        "query": query, "queryPeriod": "PT30M", "suppressionEnabled": True, "suppressionDuration": "PT1H",
        "customDetails": {"LabCase": "LabCase", "CaseKind": "CaseKind"},
    }
    write_once(directory / "sentinel-replay-started.json",
               {"run": binding["run"], "case": case, "started": started.isoformat(), "expires": deadline.isoformat()})

    def put(properties, tag):
        return az(binding, "rest", "--method", "put", "--url", url,
                  "--headers", f"If-Match={tag}", "Content-Type=application/json",
                  "--body", json.dumps({"etag": tag, "kind": "Scheduled", "properties": properties}))

    try:
        live = put(desired, etag)
        if live["properties"]["enabled"] is not True or live["properties"]["query"].strip() != query:
            raise ValueError("the synthetic signal rule was not enabled as reviewed")
        result = observe(binding, case, started, rule, deadline, query=query_workspace)
        write_once(directory / "sentinel-replay-evidence.json", result)
        return result
    finally:
        current = az(binding, "rest", "--method", "get", "--url", url)
        if current["properties"]["query"].strip() == query:
            restored = put(disabled, current["etag"])
            if restored["properties"]["enabled"] is not False:
                raise ValueError("the signal rule is still enabled")
        elif (current["properties"]["enabled"], current["properties"]["query"].strip()) != (
            False, disabled["query"].strip()
        ):
            raise ValueError("concurrent rule change detected; use the scoped teardown")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or provider_override():
        parser.error("use a disposable run alias and the scoped Azure CLI context")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            binding = read(directory / "binding.json")
            if binding["run"] != args.run or (directory / "cleanup.json").exists():
                raise ValueError("no active Sentinel fixture")
            result = replay(directory, binding)
        print(json.dumps(result))
    except KeyboardInterrupt:
        parser.exit(130, "Sentinel replay interrupted. Inspect the private receipt and tear down the fixture.\n")
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Sentinel replay stopped: {error}\n")


if __name__ == "__main__":
    main()
