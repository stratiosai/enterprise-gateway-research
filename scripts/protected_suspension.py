"""Prove a scoped Catalog runtime hold and an independently operating peer gateway."""
import argparse
from datetime import timedelta
from hashlib import sha256
import os
from pathlib import Path
import re
import sys
import time
from types import SimpleNamespace
from uuid import uuid4

from azure.core.exceptions import AzureError

from export_records import read_run_table
from protected_evidence import attach_application_spans, collect_sources, exact, policy_scope, policy_span, queries_for, sent_to_backend, uid
from protected_login import sign_in
from protected_probe import READ, endpoints, initialize, measure, request
from protected_run import lease_limit
from protected_stage import cloud_preflight, cost_check, federation_boundary, outputs, protected_profile
from receipt_signatures import bounded_file, unique_json
from scenario import RUNS, checkpoint_once, guid, lab_cost, provider_override, read, utc
from services.shared.suspension import validate

ROUTES = ("platform", "domain")
PHASES = ("baseline", "held", "restored")
CONTROL_FILES = ("initial", "block", "release")
DRILL_TOOL = "read_record"
MAX_BLOCK_SECONDS = 300


def private_control(path, deadline):
    while not path.exists() and utc() < deadline:
        time.sleep(1)
    payload = bounded_file(path, 64_000, private=True)
    return unique_json(payload), sha256(payload).hexdigest()


def control(row, route, action=None):
    if (row["run"] != route["manifest"]["run"] or row["runtime_stage"] != "runtime"
            or row["operator_id"] != route["operator"] or row.get("action") != action
            or not row["etag"] or row["etag"] == "*"):
        raise ValueError("control receipt differs from the approved run, operator or phase")
    observed = lab_cost.timestamp(row["observed_utc"])
    if not route["opened"] <= observed <= utc():
        raise ValueError("control receipt is outside the drill window")
    if action:
        if (row["kind"] != "tool" or row["target"] != DRILL_TOOL
                or not lab_cost.timestamp(row["decision_utc"]) <= lab_cost.timestamp(row["readback_utc"]) <= observed
                or row["previous_etag"] == row["etag"]):
            raise ValueError("control did not record a versioned change to the exact tool")
    return validate(row["rules"])


def reconcile(phases, baseline, block, release, route):
    original = control(baseline, route)
    held = control(block, route, "block")
    restored = control(release, route, "release")
    if (DRILL_TOOL in original["tool"] or held != original | {"tool": sorted((*original["tool"], DRILL_TOOL))}
            or restored != original or block["previous_etag"] != baseline["etag"]
            or release["previous_etag"] != block["etag"] or release["etag"] == baseline["etag"]):
        raise ValueError("suspension change or restoration did not preserve the other rules")
    decided, released = [lab_cost.timestamp(row["decision_utc"]) for row in (block, release)]
    if (not lab_cost.timestamp(baseline["observed_utc"]) <= phases["baseline"][0]
            < phases["baseline"][1] <= decided <= lab_cost.timestamp(block["observed_utc"]) <= phases["held"][0]
            < phases["held"][1] <= released <= lab_cost.timestamp(release["observed_utc"]) <= phases["restored"][0]
            < phases["restored"][1]):
        raise ValueError("the same-session probes were not captured in the observed control phases")
    seconds = (phases["held"][2] - decided).total_seconds()
    if not 0 <= seconds <= MAX_BLOCK_SECONDS:
        raise ValueError("the target denial missed the five-minute pilot window")
    return seconds


def runtime_links(cases, data, records, authority, run):
    used_spans, matching_records, catalog_calls = set(), set(), set()
    links = []
    for case in cases:
        label = case["case"]
        rid = guid(case["gateway_request"])
        suspended = case["expected"] == "deny_suspended"
        expected = 403 if suspended else 200
        if case["verified_response"] is not True or case["http"] != expected:
            raise ValueError("client did not verify the expected protected operation")
        gateway = exact(data["apim"], "rid", rid, label)
        policy = exact(data["policy"], "rid", rid, label)
        catalog = exact(data["catalog"], "gateway_request", rid, label)
        attribution = policy_span(policy, authority, "A", expected, used_spans, label)
        seen = lab_cost.timestamp(gateway["event_utc"])
        if (not sent_to_backend(gateway) or int(gateway["http"]) != expected
                or int(gateway["backend"]) != expected or policy["outcome"] != "allow"
                or catalog["outcome"] != case["expected"]
                or not lab_cost.timestamp(case["started"]) - timedelta(seconds=5) <= seen
                <= lab_cost.timestamp(case["finished"]) + timedelta(seconds=5)):
            raise ValueError("gateway and Catalog evidence disagree about the request")
        result = {"case": label, "gateway": rid, "outcome": case["expected"]} | attribution
        if suspended:
            if catalog["catalog_call"] or catalog["record_request"] or case["catalog_call"]:
                raise ValueError("the suspended tool reached Records")
        else:
            call = guid(case["catalog_call"])
            record = guid(catalog["record_request"])
            if uid(catalog["catalog_call"]) != call or call in catalog_calls or record in matching_records:
                raise ValueError("positive control had a missing or reused operation reference")
            decision = exact(records, "request_id", record, label)
            if decision["subject"] != "A" or decision["outcome"] != "allow":
                raise ValueError("peer or restored request lacks a successful independent Records decision")
            catalog_calls.add(call)
            matching_records.add(record)
            result |= {"catalog": call, "records": record}
        links.append(result)
    if len(records) != len(matching_records):
        raise ValueError("unmatched Records activity in the suspension probe window")
    return attach_application_spans(links, data["application_spans"], run)


def route_setup(side, run, opened):
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
        raise ValueError("invalid disposable run")
    directory = RUNS / run
    manifest = read(directory / "binding.json")
    federation_boundary(manifest)
    if (manifest["run"] != run or manifest["subscription_id"] != guid(os.environ[f"LAB_{side.upper()}_SUBSCRIPTION"])
            or (directory / "cleanup.json").exists()
            or not (directory / "suspension-initialized.json").is_file()):
        raise ValueError("an active suspension-enabled protected run is required in the approved subscription")
    cost_check(directory, manifest, protected_profile(directory))
    cloud_preflight(manifest)
    endpoint, _ = endpoints(directory, run)
    authority = policy_scope(directory, manifest)
    runtime = read(directory / "runtime.inputs.json")
    operator = guid(runtime["security_operator_id"])
    if operator in {*authority["subjects"].values(), *[guid(runtime[key]) for key in (
            "image_publisher_id", "audit_reviewer_id")]}:
        raise ValueError("the security operator must differ from the callers, publisher and reviewer")
    identity = outputs(directory, "identity")["protected_route"] | {"subjects": authority["subjects"]}
    return {"manifest": manifest, "endpoint": endpoint, "operator": operator, "authority": authority,
            "identity": identity, "opened": opened}


def verify_capture(folder, runs, target, routes, capture):
    if capture["runs"] != runs or capture["target_route"] != target:
        raise ValueError("capture is bound to a different drill")
    receipts, hashes = {}, {}
    for name in CONTROL_FILES:
        receipts[name], hashes[name] = private_control(folder / f"{name}.json", utc())
    if hashes != capture["control_sha256"]:
        raise ValueError("control receipt changed after the probe")
    effects = capture["requests"]
    if set(effects) != set(ROUTES):
        raise ValueError("the capture does not cover both gateways")
    indexed = {}
    ids = set()
    for side, cases in effects.items():
        if [case["case"] for case in cases] != list(PHASES):
            raise ValueError("one client result is required per route and phase")
        for case in cases:
            phase = case["case"]
            payload = bounded_file(folder / f"{side}-{phase}.json", 64_000, private=True)
            wanted = "deny_suspended" if phase == "held" and side == target else "allow"
            rid = guid(case["gateway_request"])
            if (unique_json(payload) != case or case["expected"] != wanted
                    or case["verified_response"] is not True or rid in ids):
                raise ValueError("the separately recorded client result changed, disagreed, or reused an identifier")
            ids.add(rid)
            indexed[side, phase] = (lab_cost.timestamp(case["started"]), lab_cost.timestamp(case["finished"]))
    phases = {}
    for phase in PHASES:
        windows = [indexed[side, phase] for side in ROUTES]
        if any(a >= b for a, b in windows):
            raise ValueError("invalid client request interval")
        phases[phase] = min(a for a, _ in windows), max(b for _, b in windows), indexed[target, phase][1]
    elapsed = reconcile(phases, receipts["initial"], receipts["block"], receipts["release"], routes[target])
    return effects, elapsed, hashes


def run_drill(runs, target, folder, *, resume=False):
    start_path = folder / "started.json"
    if resume:
        started = unique_json(bounded_file(start_path, 64_000, private=True))
        if started["runs"] != runs or started["target_route"] != target:
            raise ValueError("cannot resume a different scope")
        opened = lab_cost.timestamp(started["utc"])
    else:
        opened = utc()
    routes = {side: route_setup(side, runs[side], opened) for side in ROUTES}
    if (routes["platform"]["authority"]["subjects"] != routes["domain"]["authority"]["subjects"]
            or routes["platform"]["authority"]["client"] == routes["domain"]["authority"]["client"]):
        raise ValueError("use the same approved subject accounts and distinct client applications")
    cutoff = min(opened + timedelta(minutes=20),
                 *(lab_cost.timestamp(row["manifest"]["expires_at"]) for row in routes.values()))
    capture_path = folder / "capture.json"
    if resume:
        capture = unique_json(bounded_file(capture_path, 64_000, private=True))
        return collect_drill(runs, target, folder, routes, *verify_capture(folder, runs, target, routes, capture))
    checkpoint_once(start_path, {"runs": runs, "target_route": target, "utc": opened.isoformat()})
    target_route = routes[target]
    hashes = {}
    effects = {side: [] for side in ROUTES}
    senders, tokens = {}, {}

    def sender(manifest):
        def call(*args, **kwargs):
            return request(*args, **kwargs, timeout=lease_limit(manifest, 20))
        return call

    for side, row in routes.items():
        senders[side] = sender(row["manifest"])
        print(f"Sign in as subject A for the {side} gateway.", file=sys.stderr, flush=True)
        tokens[side] = sign_in(row["identity"], "A")
        initialize(row["endpoint"], tokens[side], send=senders[side])
    for phase, signal_name, action in (
        ("baseline", "initial", None), ("held", "block", "block"), ("restored", "release", "release"),
    ):
        print(f"Waiting for the independent security operator's {signal_name}.json.", file=sys.stderr, flush=True)
        row, hashes[signal_name] = private_control(folder / f"{signal_name}.json", cutoff)
        control(row, target_route, action)
        for side in (target, next(key for key in ROUTES if key != target)):
            route = routes[side]
            expected = "deny_suspended" if phase == "held" and side == target else "allow"
            result = measure(phase, route["endpoint"], tokens[side], READ, expected, send=senders[side])
            checkpoint_once(folder / f"{side}-{phase}.json", result)
            if result["verified_response"] is not True:
                raise ValueError("the scoped runtime operation did not return the expected result")
            effects[side].append(result)
        checkpoint_once(folder / f"{phase}-captured.json", {"utc": utc().isoformat()})

    capture = {"runs": runs, "target_route": target, "control_sha256": hashes, "requests": effects}
    checkpoint_once(capture_path, capture)
    return collect_drill(runs, target, folder, routes, *verify_capture(folder, runs, target, routes, capture))

def collect_drill(runs, target, folder, routes, effects, elapsed, hashes):
    links = {}
    for side, cases in effects.items():
        route = routes[side]
        start = min(lab_cost.timestamp(case["started"]) for case in cases)
        end = max(lab_cost.timestamp(case["finished"]) for case in cases)
        probe = {"run": runs[side], "started": start.isoformat(), "finished": end.isoformat(), "cases": cases}
        manifest = route["manifest"]
        records = [row for row in read_run_table(manifest) if start <= lab_cost.timestamp(row["utc"]) <= end]
        collection = folder / (side + "-azure-" + uuid4().hex)
        collection.mkdir(mode=0o700)
        checkpoint_once(collection / "records.json", {"run": runs[side], "source": "azure-table", "events": records})
        links[side] = collect_sources(
            SimpleNamespace(run=runs[side], output=collection, attempts=6), manifest, probe,
            queries_for(probe, manifest, cases, route["authority"]["environment_label"]),
            lambda data: runtime_links(cases, data, records, route["authority"], manifest["run"]),
        )
    proof_ids = [row[key] for rows in links.values() for row in rows
                 for key in ("gateway", "operation_id", "catalog", "records") if key in row]
    if len(set(proof_ids)) != len(proof_ids):
        raise ValueError("an evidence identifier was reused across routes or phases")
    return {"runs": runs, "suspended_route": target, "enforcement_seconds": elapsed,
            "control_sha256": hashes, "links": links, "primary_matrix_cases_added": 0,
            "backend_suspension_verified": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--platform-run", required=True)
    parser.add_argument("--domain-run", required=True)
    parser.add_argument("--target", choices=ROUTES, required=True)
    parser.add_argument("--folder", type=Path, required=True)
    parser.add_argument("--collect-only", action="store_true",
                        help="retry source collection for the same captured requests without issuing new calls")
    args = parser.parse_args()
    try:
        if provider_override() or not args.folder.is_dir() or args.folder.is_symlink() or args.folder.stat().st_mode & 0o077:
            raise ValueError("use the scoped Azure CLI context and a private evidence directory")
        result = run_drill({"platform": args.platform_run, "domain": args.domain_run}, args.target, args.folder,
                           resume=args.collect_only)
        checkpoint_once(args.folder / "verification.json", result)
        print(f"Protected suspension verified in {result['enforcement_seconds']:.2f} seconds.")
    except (AzureError, OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError) as error:
        parser.exit(2, f"Suspension rehearsal stopped ({type(error).__name__}). Inspect the private run evidence.\n")


if __name__ == "__main__":
    main()
