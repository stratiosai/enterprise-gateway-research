"""Join probe cases to the exact disposable gateway, Catalog and Records decision IDs."""
import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import re
import time
from uuid import UUID

from scenario import ROOT, RUNS, az, lab_cost, read, rg_scope, utc, verify_account, write_once

CASES = {
    "a_read": ("allow", 200, "A"), "b_read": ("deny_record_acl", 200, "B"),
    "b_unapproved": ("deny_tool", 403, None), "b_wrong_audience": ("deny_audience", 401, None),
    "no_token": ("deny_authentication", 401, None), "b_direct": ("deny_direct", 403, None),
    "a_concurrent": ("allow", 200, "A"), "b_concurrent": ("deny_record_acl", 200, "B"),
}


def uid(value):
    if value is None:
        return None
    return str(UUID(value))


def exact(rows, key, value, label):
    matches = [row for row in rows if uid(row.get(key)) == value]
    if len(matches) != 1:
        raise ValueError(f"{label}: expected one source row, got {len(matches)}")
    return matches[0]


def known_cases(probe):
    cases = probe["cases"]
    if len(cases) != len(CASES) or {row["case"] for row in cases} != set(CASES):
        raise ValueError("incomplete or duplicate protected probe cases")
    keys = [uid(row["gateway_request"]) for row in cases if row["gateway_request"]]
    if len(keys) != len(CASES) - 1 or len(set(keys)) != len(keys):
        raise ValueError("ambiguous or incomplete APIM request IDs")
    return cases


def match(probe, gateway_logs, traces, catalog_logs, records):
    record_ids = set()
    result = []
    for case in known_cases(probe):
        label = case["case"]
        expected, http, subject = CASES[label]
        rid, cid = uid(case["gateway_request"]), uid(case["catalog_call"])
        if (case["verified_response"] is not True or case["expected"] != expected or case["http"] != http
                or bool(cid) != bool(subject) or bool(rid) == (label == "b_direct")):
            raise ValueError(f"{label}: unexpected protected response")
        if label == "b_direct":
            result.append({"case": label, "direct_http_denial": True})
            continue
        log = exact(gateway_logs, "rid", rid, label)
        if int(log["http"]) != http:
            raise ValueError(f"{label}: gateway status disagrees with probe")
        if subject:
            policy = exact(traces, "rid", rid, label)
            if policy["outcome"] != "allow" or int(log["backend"]) != 200 or log["sent_backend"] is not True:
                raise ValueError(f"{label}: gateway forwarding was not established")
            hop = exact(catalog_logs, "gateway_request", rid, label)
            if uid(hop["catalog_call"]) != cid or hop["outcome"] != expected:
                raise ValueError(f"{label}: Catalog disagrees with probe or gateway")
            record_id = uid(hop["record_request"])
            if record_id is None or record_id in record_ids:
                raise ValueError(f"{label}: missing or reused Records ID")
            row = exact(records, "request_id", record_id, label)
            if row["subject"] != subject or row["outcome"] != expected:
                raise ValueError(f"{label}: Records ACL evidence disagrees")
            record_ids.add(record_id)
            result.append({"case": label, "gateway": rid, "catalog": cid, "records": record_id,
                           "subject": subject, "outcome": expected})
        else:
            if (int(log["backend"] or 0) != 0 or log["sent_backend"] is not False
                    or any(uid(row["gateway_request"]) == rid for row in catalog_logs)):
                raise ValueError(f"{label}: unexpected downstream processing")
            statuses = [row["outcome"] for row in traces if uid(row["rid"]) == rid]
            if statuses != (["unapproved_tool"] if expected == "deny_tool" else []):
                raise ValueError(f"{label}: unexpected policy decision")
            result.append({"case": label, "gateway": rid, "outcome": expected, "backend_response": False})
    if {uid(row["request_id"]) for row in records} != record_ids or len(records) != len(record_ids):
        raise ValueError("unmatched Records decisions in the probe time window")
    return result


def queries(probe, manifest):
    cases = known_cases(probe)
    ids = json.dumps([uid(row["gateway_request"]) for row in cases if row["gateway_request"]])
    start = lab_cost.timestamp(probe["started"])
    finish = lab_cost.timestamp(probe["finished"])
    if not timedelta(0) < finish - start <= timedelta(minutes=30) or finish > utc() + timedelta(seconds=20):
        raise ValueError("invalid probe evidence window")
    window = f"TimeGenerated between (datetime({start.isoformat()}) .. datetime({(finish + timedelta(minutes=2)).isoformat()}))"
    base = rg_scope(manifest).lower() + "/providers/"
    gateway = base + f"microsoft.apimanagement/service/{manifest['run']}-apim"
    insights = base + f"microsoft.insights/components/{manifest['run']}-insights"
    catalog = base + f"microsoft.app/containerapps/{manifest['run']}-catalog"
    environment = base + f"microsoft.app/managedenvironments/{manifest['run']}-apps"
    name = manifest["run"] + "-catalog"
    return {
        "apim": f"""ApiManagementGatewayLogs
| where {window} and tolower(_ResourceId) == '{gateway}'
| where tolower(CorrelationId) in (dynamic({ids}))
| project rid=tolower(CorrelationId), http=ResponseCode, backend=coalesce(BackendResponseCode,0), sent_backend=isnotempty(BackendMethod) or isnotempty(BackendUrl)
| take 64""",
        "policy": f"""AppTraces
| where {window} and tolower(_ResourceId) == '{insights}'
| extend rid=tolower(tostring(Properties.request_id))
| where rid in (dynamic({ids}))
| project rid, outcome=tostring(Properties.outcome)
| take 64""",
        "catalog": rf"""ContainerAppConsoleLogs_CL
| where {window} and ContainerAppName_s == '{name}'
| where tolower(_ResourceId) in ('{catalog}', '{environment}')
| extend d=parse_json(extract(@"(\{{.*\}})$", 1, Log_s))
| extend gateway_request=tolower(tostring(d.gateway_request))
| where gateway_request in (dynamic({ids}))
| project gateway_request, catalog_call=tostring(d.catalog_call),
          record_request=tostring(d.record_request), outcome=tostring(d.outcome)
| take 64""",
    }


def collect(args, manifest, probe, records):
    query_set = queries(probe, manifest)
    group = "rg-" + args.run
    workspace = az(manifest, "monitor", "log-analytics", "workspace", "show",
                   "--resource-group", group, "--workspace-name", args.run + "-logs")
    workspace_id = uid(workspace["customerId"])
    expected = rg_scope(manifest).lower() + f"/providers/microsoft.operationalinsights/workspaces/{args.run}-logs"
    if workspace["id"].lower() != expected:
        raise ValueError("workspace readback differs from run scope")
    last_error = None
    for attempt in range(args.attempts):
        data = {}
        errors = {}
        for source, query in query_set.items():
            try:
                data[source] = az(manifest, "monitor", "log-analytics", "query", "-w", workspace_id,
                                  "--analytics-query", query, "--timespan", "PT2H")
            except ValueError as error:
                errors[source] = str(error)
        write_once(args.output / f"collection-{attempt + 1}.json",
                   {"utc": utc().isoformat(), "data": data, "errors": errors})
        try:
            if errors:
                raise ValueError("one or more Azure log queries failed")
            return match(probe, data["apim"], data["policy"], data["catalog"], records)
        except ValueError as error:
            last_error = error
        if attempt + 1 < args.attempts:
            time.sleep(15)
    raise ValueError(f"protected evidence incomplete: {last_error}")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--attempts", type=int, choices=range(1, 9), metavar="1..8", default=4)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run")
    try:
        directory = ROOT / "evidence" / args.run
        for path in (args.probe, args.records):
            if not path.resolve().is_relative_to(directory.resolve()):
                raise ValueError("evidence must be stored under its run")
        manifest = read(RUNS / args.run / "binding.json")
        probe, evidence = read(args.probe), read(args.records)
        if {manifest["run"], probe["run"], evidence["run"]} != {args.run} or evidence["source"] != "azure-table":
            raise ValueError("source or run binding mismatch")
        verify_account(manifest, az(manifest, "account", "show"))
        args.output = args.probe.parent / utc().strftime("join-%Y%m%dT%H%M%S%fZ")
        args.output.mkdir(mode=0o700)
        start, end = [lab_cost.timestamp(probe[field]) for field in ("started", "finished")]
        records = [row for row in evidence["events"] if start <= lab_cost.timestamp(row["utc"]) <= end]
        links = collect(args, manifest, probe, records)
        write_once(args.output / "linked.json", {"run": args.run, "links": links})
        print(json.dumps({"links": len(links), "evidence": str(args.output.relative_to(ROOT))}))
    except (ValueError, OSError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
