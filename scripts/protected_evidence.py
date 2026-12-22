"""Join probe cases to the exact disposable gateway, Catalog and Records decision IDs."""
import argparse
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from string import Template
import time
from uuid import UUID

from protected_stage import outputs
from scenario import ROOT, RUNS, az, digest, guid, lab_cost, read, rg_scope, utc, verify_account, write_once

CASES = {
    "a_read": ("allow", 200, "A"), "b_read": ("deny_record_acl", 200, "B"),
    "b_unapproved": ("deny_tool", 403, None), "b_wrong_audience": ("deny_audience", 401, None),
    "no_token": ("deny_authentication", 401, None), "b_direct": ("deny_direct", 403, None),
    "a_concurrent": ("allow", 200, "A"), "b_concurrent": ("deny_record_acl", 200, "B"),
}
APP_ONLY_CASE = ("deny_app_only", 401, None)


def uid(value):
    if value is None:
        return None
    return str(UUID(value))


def exact(rows, key, value, label):
    matches = [row for row in rows if uid(row.get(key)) == value]
    if len(matches) != 1:
        raise ValueError(f"{label}: expected one source row, got {len(matches)}")
    return matches[0]


def sent_to_backend(row):
    value = row.get("sent_backend")
    if value is True or value == "True":
        return True
    if value is False or value == "False":
        return False
    raise ValueError("gateway log lacks an explicit backend forwarding flag")


def known_cases(probe):
    cases = probe["cases"]
    labels = {row["case"] for row in cases}
    expected = set(CASES) | ({"app_only"} if "app_only" in labels else set())
    if len(cases) != len(expected) or labels != expected:
        raise ValueError("incomplete or duplicate protected probe cases")
    keys = [uid(row["gateway_request"]) for row in cases if row["gateway_request"]]
    if len(keys) != len(expected) - 1 or len(set(keys)) != len(keys):
        raise ValueError("ambiguous or incomplete APIM request IDs")
    return cases


def policy_span(policy, authority, subject, http, seen, label):
    operation, span = policy["operation"], policy["span"]
    if (not re.fullmatch(r"[a-f0-9]{32}", operation) or int(operation, 16) == 0
            or not re.fullmatch(r"[a-f0-9]{16}", span) or int(span, 16) == 0
            or (operation, span) in seen or str(policy["span_http"]) != str(http)
            or not policy["span_utc"]):
        raise ValueError(f"{label}: missing, conflicting or reused HTTP span")
    if (uid(policy["tenant_id"]) != authority["tenant"] or uid(policy["client_id"]) != authority["client"]
            or uid(policy["principal_id"]) != authority["subjects"][subject]
            or policy["gateway"] != authority["gateway"] or policy["revision"] != authority["revision"]
            or "Catalog.Invoke" not in policy["delegated_scopes"].split() or policy["delegated_role"] != "Lab.Caller"):
        raise ValueError(f"{label}: policy identity or revision differs from the run")
    seen.add((operation, span))
    return {"operation_id": operation, "http_span_id": span, "policy_revision": policy["revision"],
            "subject": subject, "gateway_scope": "Catalog.Invoke", "gateway_role": "Lab.Caller", "policy_event_utc": policy["event_utc"],
            "policy_ingestion_utc": policy["ingestion_utc"], "http_span_utc": policy["span_utc"]}


def match(probe, gateway_logs, traces, catalog_logs, records, authority):
    record_ids = set()
    span_ids = set()
    catalog_ids = set()
    result = []
    cases = known_cases(probe)
    if bool(authority.get("app_only")) != any(case["case"] == "app_only" for case in cases):
        raise ValueError("app-only evidence differs from the provisioned control")
    for case in cases:
        label = case["case"]
        expected, http, subject = APP_ONLY_CASE if label == "app_only" else CASES[label]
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
            attribution = policy_span(policy, authority, subject, http, span_ids, label)
            if cid in catalog_ids:
                raise ValueError(f"{label}: reused Catalog call ID")
            catalog_ids.add(cid)
            if policy["outcome"] != "allow" or int(log["backend"]) != 200 or not sent_to_backend(log):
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
                           "outcome": expected} | attribution)
        else:
            if (int(log["backend"] or 0) != 0 or sent_to_backend(log)
                    or any(uid(row["gateway_request"]) == rid for row in catalog_logs)):
                raise ValueError(f"{label}: unexpected downstream processing")
            statuses = [row["outcome"] for row in traces if uid(row["rid"]) == rid]
            if statuses != (["unapproved_tool"] if expected == "deny_tool" else []):
                raise ValueError(f"{label}: unexpected policy decision")
            attribution = {"attribution": "gateway_status_only"}
            if label == "app_only":
                authority_check = authority["app_only"] | {
                    "tenant_id": authority["tenant"], "audience": authority["catalog_audience"],
                    "role": "Probe.AppOnly", "delegated_scope_present": False,
                }
                if case["workload"] != authority_check:
                    raise ValueError("app-only probe did not verify the exact signed workload identity")
                attribution = {"attribution": "signed_probe_token_and_gateway_status"}
            if expected == "deny_tool":
                attribution = policy_span(exact(traces, "rid", rid, label), authority, "B", http, span_ids, label)
            result.append({"case": label, "gateway": rid, "outcome": expected, "backend_response": False}
                          | attribution)
    expected_sources = (
        ("gateway", gateway_logs, "rid", {row["gateway"] for row in result if "gateway" in row}),
        ("policy", traces, "rid", {row["gateway"] for row in result if "http_span_id" in row}),
        ("Catalog", catalog_logs, "gateway_request", {row["gateway"] for row in result if "records" in row}),
        ("Records decisions", records, "request_id", record_ids),
    )
    for label, rows, key, expected in expected_sources:
        if len(rows) != len(expected) or {uid(row[key]) for row in rows} != expected:
            raise ValueError(f"unmatched {label} in the probe time window")
    return result


def queries(probe, manifest, environment_label=""):
    return queries_for(probe, manifest, known_cases(probe), environment_label)


def queries_for(probe, manifest, cases, environment_label=""):
    ids = json.dumps([uid(row["gateway_request"]) for row in cases if row["gateway_request"]])
    start = lab_cost.timestamp(probe["started"])
    finish = lab_cost.timestamp(probe["finished"])
    if not timedelta(0) < finish - start <= timedelta(minutes=30) or finish > utc() + timedelta(seconds=20):
        raise ValueError("invalid probe evidence window")
    window = f"TimeGenerated between (datetime({start.isoformat()}) .. datetime({(finish + timedelta(minutes=2)).isoformat()}))"
    alias = manifest["run"]
    if not re.fullmatch(r"eg-[a-f0-9]{12}", alias) or probe["run"] != alias:
        raise ValueError("probe and query target differ")
    if environment_label and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", environment_label):
        raise ValueError("invalid Container Apps environment label")
    base = f"/subscriptions/{guid(manifest['subscription_id'])}/resourceGroups/rg-{alias}/providers/"
    params = dict(window=window, ids=ids, environment_label=environment_label, gateway=base + f"Microsoft.ApiManagement/service/{alias}-apim",
                  insights=base + f"Microsoft.Insights/components/{alias}-insights",
                  catalog=base + f"Microsoft.App/containerApps/{alias}-catalog",
                  environment=base + f"Microsoft.App/managedEnvironments/{alias}-apps", name=alias + "-catalog",
                  records=base + f"Microsoft.App/containerApps/{alias}-records", records_name=alias + "-records")
    folder = ROOT / "queries" / "protected-read"
    return {source: Template((folder / filename).read_text()).substitute(params)
            for source, filename in (("apim", "gateway.kql"), ("policy", "policy.kql"), ("catalog", "catalog.kql"),
                                     ("application_spans", "application-spans.kql"))}


def attach_application_spans(links, spans, run):
    used = set()

    def select(trace, name, app, kind, **keys):
        matches = [row for row in spans if row["trace_id"] == trace and row["name"] == name
                   and row["app"] == run + "-" + app and row["kind"] == kind
                   and all(row[key] == value for key, value in keys.items())]
        if len(matches) != 1:
            raise ValueError(f"{name}: expected one linked application span, got {len(matches)}")
        row = matches[0]
        identifier = row["span_id"]
        if not re.fullmatch(r"[a-f0-9]{16}", identifier) or not int(identifier, 16) or (trace, identifier) in used:
            raise ValueError(f"{name}: invalid or reused application span ID")
        used.add((trace, identifier))
        return identifier

    for link in links:
        if "records" not in link:
            continue
        trace = link["operation_id"]
        tool = select(trace, "catalog.read_record", "catalog", "SERVER", gateway_request=link["gateway"],
                      catalog_call=link["catalog"], record_request=link["records"], outcome=link["outcome"])
        obo = select(trace, "entra.obo_exchange", "catalog", "CLIENT", parent=tool)
        http = select(trace, "catalog.records_http", "catalog", "CLIENT", parent=tool, record_request=link["records"])
        records = select(trace, "records.read", "records", "SERVER", parent=http, record_request=link["records"],
                         outcome=link["outcome"])
        link["application_spans"] = {"catalog": tool, "obo": obo, "records_http": http, "records": records}
    if len(used) != len(spans):
        raise ValueError("unmatched application spans in the probe time window")
    return links


def policy_scope(directory, manifest):
    state = outputs(directory, "identity")
    identity = state["protected_route"]
    subjects = {key: guid(value) for key, value in read(directory / "identity.inputs.json")["subjects"].items()}
    if (guid(identity["tenant_id"]) != manifest["tenant_id"] or set(subjects) != {"A", "B"}
            or len(set(subjects.values())) != 2):
        raise ValueError("identity readback differs from the protected trial")
    route = outputs(directory, "publish-gateway")["catalog"]
    gateway = manifest["run"] + "-apim"
    expected = rg_scope(manifest) + "/providers/Microsoft.ApiManagement/service/" + gateway
    revision = route.get("policy_revision") or ""
    if route["gateway_id"].lower() != expected.lower() or not re.fullmatch(r"[a-f0-9]{16}", revision):
        raise ValueError("published route lacks an approved gateway or policy revision")
    authority = {"tenant": manifest["tenant_id"], "client": guid(identity["public_client_id"]), "subjects": subjects,
                 "gateway": gateway, "revision": revision, "catalog_audience": guid(identity["catalog_app_id"]),
                 "records_audience": guid(identity["records_app_id"])}
    origin = outputs(directory, "publish-runtime")["catalog_origin"]
    origin_match = re.fullmatch(rf"https://{re.escape(manifest['run'])}-catalog\.([a-z0-9][a-z0-9-]{{0,62}})\.[a-z0-9]+\.azurecontainerapps\.io", origin)
    if not origin_match:
        raise ValueError("published Catalog origin lacks its expected Azure Container Apps environment")
    authority["environment_label"] = origin_match[1]
    if fixture := state.get("app_only_control"):
        authority["app_only"] = {key: guid(fixture[key]) for key in ("client_id", "principal_id")}
    return authority


def collect(args, manifest, probe, records, authority, *, poll_interval=25):
    def reconcile(data):
        links = match(probe, data["apim"], data["policy"], data["catalog"], records, authority)
        return attach_application_spans(links, data["application_spans"], manifest["run"])

    return collect_sources(args, manifest, probe, queries(probe, manifest, authority["environment_label"]),
                           reconcile, poll_interval=poll_interval)


def collect_sources(args, manifest, probe, query_set, reconcile, *, poll_interval=15):
    group = "rg-" + args.run
    workspace = az(manifest, "monitor", "log-analytics", "workspace", "show",
                   "--resource-group", group, "--workspace-name", args.run + "-logs")
    workspace_id = guid(workspace["customerId"])
    expected = rg_scope(manifest).lower() + f"/providers/microsoft.operationalinsights/workspaces/{args.run}-logs"
    if workspace["id"].lower() != expected:
        raise ValueError("workspace readback differs from run scope")
    query_hashes = {source: sha256(query.encode()).hexdigest() for source, query in query_set.items()}
    end = lab_cost.timestamp(probe["finished"]) + timedelta(minutes=2)
    timespan = f"{probe['started']}/{end.isoformat()}"
    last_error = None
    for attempt in range(args.attempts):
        data = {}
        errors = {}
        for source, query in query_set.items():
            try:
                data[source] = az(manifest, "monitor", "log-analytics", "query", "-w", workspace_id,
                                  "--analytics-query", query, "--timespan", timespan)
                if not isinstance(data[source], list) or len(data[source]) > 64:
                    raise ValueError("source response exceeded safe row boundary")
            except ValueError as error:
                data.pop(source, None)
                errors[source] = str(error)
        write_once(args.output / f"collection-{attempt + 1}.json",
                   {"run": args.run, "utc": utc().isoformat(), "workspace": workspace["id"],
                    "query_sha256": query_hashes, "data": data, "errors": errors})
        try:
            if errors:
                raise ValueError("one or more Azure log queries failed")
            return reconcile(data)
        except (ValueError, TypeError, KeyError) as error:
            last_error = error
        if attempt + 1 < args.attempts:
            time.sleep(poll_interval)
    raise ValueError(f"protected evidence incomplete: {last_error}")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--attempts", type=int, choices=range(1, 9), metavar="1..8", default=8)
    parser.add_argument("--poll-interval", type=int, choices=range(15, 61), metavar="15..60", default=25)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run")
    try:
        directory = ROOT / "evidence" / args.run
        for path in (args.probe, args.records):
            if not path.resolve().is_relative_to(directory.resolve()):
                raise ValueError("evidence must be stored under its run")
        run_directory = RUNS / args.run
        manifest = read(run_directory / "binding.json")
        probe, evidence = read(args.probe), read(args.records)
        if {manifest["run"], probe["run"], evidence["run"]} != {args.run} or evidence["source"] != "azure-table":
            raise ValueError("source or run binding mismatch")
        verify_account(manifest, az(manifest, "account", "show"))
        args.output = args.probe.resolve().parent / utc().strftime("join-%Y%m%dT%H%M%S%fZ")
        args.output.mkdir(mode=0o700)
        start, end = [lab_cost.timestamp(probe[field]) for field in ("started", "finished")]
        # Records stamps events on a separate host. Allow bounded clock skew.
        # The exact request-ID join still rejects unrelated decisions in this window.
        skew = timedelta(seconds=2)
        records = [row for row in evidence["events"]
                   if start - skew <= lab_cost.timestamp(row["utc"]) <= end + skew]
        authority = policy_scope(run_directory, manifest)
        links = collect(args, manifest, probe, records, authority, poll_interval=args.poll_interval)
        write_once(args.output / "linked.json", {
            "run": args.run, "links": links, "subscription_id": manifest["subscription_id"],
            "authority": authority, "probe_sha256": digest(args.probe), "records_sha256": digest(args.records),
        })
        print(json.dumps({"links": len(links), "evidence": str(args.output.relative_to(ROOT))}))
    except (ValueError, OSError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    main()
