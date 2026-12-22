"""Reconcile independently reviewed protected-record runs from two lab subscriptions."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from protected_evidence import attach_application_spans, known_cases, match, queries
from receipt_signatures import HEX_DIGEST, bounded_file, unique_json
from scenario import ROOT, RUNS, checkpoint_once, guid, lab_cost, rg_scope

ROUTES = ("platform", "domain")
STAMP = r"[0-9]{8}T[0-9]{12}Z"
CASES_OUTSIDE_THIS_PROOF = ("app_only", "vendor_path", "duplicate_write", "emergency_block")


def reviewed(path, expected_digest):
    payload = bounded_file(path, 2 * 1024 * 1024, private=True)
    if not HEX_DIGEST.fullmatch(expected_digest) or sha256(payload).hexdigest() != expected_digest:
        raise ValueError("file differs from its reviewed digest")
    return unique_json(payload), sha256(payload).hexdigest()


def verify_overlap(probe):
    start = lab_cost.timestamp(probe["started"])
    finish = lab_cost.timestamp(probe["finished"])
    intervals = {}
    for case in known_cases(probe):
        begins = lab_cost.timestamp(case["started"])
        ends = lab_cost.timestamp(case["finished"])
        if not start <= begins < ends <= finish:
            raise ValueError("probe call falls outside the recorded time window")
        intervals[case["case"]] = begins, ends
    a, b = intervals["a_concurrent"], intervals["b_concurrent"]
    overlap = min(a[1], b[1]) - max(a[0], b[0])
    if overlap.total_seconds() <= 0:
        raise ValueError("the two client request intervals did not overlap")
    return int(overlap.total_seconds() * 1_000_000)


def lane(target, tenant, subjects, source_root, run_root, *, index_path=None):
    run = target["run"]
    if not re.fullmatch(r"eg-[0-9a-f]{12}", run):
        raise ValueError("invalid protected run")
    subscription = guid(target["subscription_id"])
    local = run_root / run / "protected-read"
    index, _ = reviewed(index_path or local / "evidence.json", target["index_sha256"])
    teardown, _ = reviewed(local / "teardown.json", target["teardown_sha256"])
    attempt = index["attempt"]
    if index["run"] != run or not re.fullmatch(r"[a-f0-9]{32}", attempt):
        raise ValueError("evidence index differs from the reviewed run")
    if teardown["group_absent"] is not True or teardown["state_empty"] is not True:
        raise ValueError("protected run cleanup did not verify")
    folder = "protected-" + attempt
    files = index["sha256"]
    root = source_root / run
    if root.resolve() != root.absolute():
        raise ValueError("unexpected evidence directory alias")

    def source(name):
        path = root / name
        if not path.resolve().is_relative_to(root):
            raise ValueError("indexed evidence escaped the run directory")
        return reviewed(path, files[name])

    link_paths = [name for name in files if re.fullmatch(rf"{folder}/join-{STAMP}/linked\.json", name)]
    record_paths = [name for name in files if re.fullmatch(rf"records-{STAMP}\.json", name)]
    if len(link_paths) != 1 or len(record_paths) != 1:
        raise ValueError("expected one linked result and Records export in the index")
    links, _ = source(link_paths[0])
    records, records_sha = source(record_paths[0])
    probe, probe_sha = source(f"{folder}/probe.json")
    join = link_paths[0].rsplit("/", 1)[0]
    collections = [int(found[1]) for name in files
                   if (found := re.fullmatch(rf"{re.escape(join)}/collection-([1-8])\.json", name))]
    if not collections or sorted(collections) != list(range(1, max(collections) + 1)):
        raise ValueError("collection receipts are missing or out of sequence")
    raw, _ = source(f"{join}/collection-{max(collections)}.json")

    for case in known_cases(probe):
        saved, _ = source(f"{folder}/{case['case']}.json")
        if saved != case:
            raise ValueError("probe summary differs from an individual case receipt")

    authority = links["authority"]
    gateway = run + "-apim"
    manifest = {"run": run, "subscription_id": subscription}
    workspace = rg_scope(manifest) + f"/providers/Microsoft.OperationalInsights/workspaces/{run}-logs"
    expected_hashes = {
        name: sha256(query.encode()).hexdigest()
        for name, query in queries(probe, manifest, authority.get("environment_label", "")).items()
    }
    if (any(item["run"] != run for item in (probe, links, records, raw))
            or records["source"] != "azure-table" or probe["all_expected_responses"] is not True
            or links["probe_sha256"] != probe_sha or links["records_sha256"] != records_sha
            or links["subscription_id"] != subscription or authority["gateway"] != gateway
            or authority["tenant"] != tenant or authority["subjects"] != subjects
            or raw["workspace"].lower() != workspace.lower() or raw["errors"] or raw["query_sha256"] != expected_hashes
            or not lab_cost.timestamp(probe["finished"]) <= lab_cost.timestamp(raw["utc"])
            <= lab_cost.timestamp(teardown["utc"])):
        raise ValueError("protected sources differ from the reviewed run, authority, or scope")

    begin, finish = [lab_cost.timestamp(probe[key]) for key in ("started", "finished")]
    events = [row for row in records["events"] if begin <= lab_cost.timestamp(row["utc"]) <= finish]
    data = raw["data"]
    joined = match(probe, data["apim"], data["policy"], data["catalog"], events, authority)
    if attach_application_spans(joined, data["application_spans"], run) != links["links"]:
        raise ValueError("raw Records and Azure sources disagree with the linked receipt")
    ids = [row[key] for row in joined for key in ("gateway", "catalog", "records", "operation_id") if key in row]
    apps = [guid(authority[key]) for key in ("client", "catalog_audience", "records_audience")]
    if fixture := authority.get("app_only"):
        apps.append(guid(fixture["client_id"]))
    overlap = verify_overlap(probe)
    assertions = {case["case"]: {"http": case["http"], "outcome": case["expected"],
                                  "attribution": row.get("attribution", "signed_caller_policy_span"
                                                         if "subject" in row else "direct_backend_response"),
                                  "backend": "records_decision" if "records" in row
                                  else "direct_origin_refusal" if row.get("direct_http_denial")
                                  else "not_forwarded"}
                  for case, row in zip(known_cases(probe), joined, strict=True)}
    return ids, apps, {"run": run, "cases": len(joined), "overlap_microseconds": overlap,
                       "technical_callers": ["A", "B"], "gateway_scope": "Catalog.Invoke",
                       "authorization_policy_revision": authority["revision"], "record_A": "allow", "record_B": "deny_record_acl", "teardown_verified": True,
                       "app_only_denial_verified": "app_only" in assertions,
                       "assertions": assertions, "unmatched_required_rows": 0,
                       "required_rows_verified": {name: len(rows) for name, rows in
                                                  (("apim", data["apim"]), ("policy", data["policy"]),
                                                   ("catalog", data["catalog"]), ("records", events),
                                                   ("application_spans", data["application_spans"]))},
                       "index_sha256": target["index_sha256"], "teardown_sha256": target["teardown_sha256"]}


def verify(approval, source_root, run_root):
    tenant = guid(approval["tenant_id"])
    subjects = {label: guid(value) for label, value in approval["subjects"].items()}
    if set(subjects) != {"A", "B"} or len(set(subjects.values())) != 2:
        raise ValueError("approval must bind two distinct test subjects")
    routes = approval["routes"]
    if (set(routes) != set(ROUTES) or len({routes[key]["run"] for key in ROUTES}) != 2
            or len({guid(routes[key]["subscription_id"]) for key in ROUTES}) != 2):
        raise ValueError("approval must specify two runs in separate subscriptions")
    proof = {}
    seen_ids, seen_apps = set(), set()
    for role in ROUTES:
        ids, apps, proof[role] = lane(routes[role], tenant, subjects, source_root, run_root)
        if len(set(ids)) != len(ids) or seen_ids.intersection(ids):
            raise ValueError("request, execution or operation IDs were reused")
        if len(set(apps)) != len(apps) or seen_apps.intersection(apps):
            raise ValueError("the two protected routes require independent application registrations")
        seen_ids.update(ids)
        seen_apps.update(apps)
    pending_controls = list(CASES_OUTSIDE_THIS_PROOF)
    if all(route["app_only_denial_verified"] for route in proof.values()):
        pending_controls.remove("app_only")
    return {"protected_read_pair_verified": True, "routes": proof, "primary_matrix_cases_added": 0,
            "other_control_receipts_required": pending_controls}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--approved-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        approval, digest = reviewed(args.approval, args.approved_sha256)
        receipt = verify(approval, ROOT / "evidence", RUNS)
        checkpoint_once(args.out, receipt | {"approval_sha256": digest})
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Protected pair verification failed ({type(error).__name__}): {error}\n")
    print(json.dumps({"protected_read_pair_verified": True, "primary_matrix_cases_added": 0}))


if __name__ == "__main__":
    main()
