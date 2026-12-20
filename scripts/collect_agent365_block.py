"""Collect exact Azure source receipts for the isolated Agent 365 server-control drill."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from string import Template
import subprocess
from xml.etree.ElementTree import ParseError

from agent_audit import load_private
from guard_policy import resource_id
from lab_cost import timestamp
from scenario import ROOT, RUNS, az, checkpoint_once, guid, provider_override, read, rg_scope, utc, verify_account
from verify_agent365_block import CASES, PHASES, POLICY_WRITE, distinct_rows, verify

MAX_ROWS = 64
POLICY_DELETE = POLICY_WRITE.removesuffix("/write") + "/delete"


def checked_rows(rows):
    if not isinstance(rows, list) or len(rows) > MAX_ROWS or any(not isinstance(row, dict) for row in rows):
        raise ValueError("source result is malformed or exceeded the bounded row limit")
    return rows


def projected_writes(activity, policy, snapshots):
    moments = [timestamp(row["utc"]) for row in snapshots]
    candidates = []
    for item in checked_rows(activity):
        operation = item["operationName"]["value"].lower()
        status = item["status"]["value"].lower()
        when = timestamp(item["eventTimestamp"])
        if item["resourceId"].lower() != policy.lower():
            raise ValueError("Activity Log returned an event outside the exact policy")
        if operation not in {POLICY_WRITE, POLICY_DELETE} or status != "succeeded":
            continue
        claims = item.get("claims") or {}
        actors = {guid(claims[key]) for key in ("appid", "azp") if claims.get(key)}
        for phase, lower, upper in zip(PHASES[1:], moments[:-1], moments[1:], strict=True):
            if lower < when <= upper:
                candidates.append({
                    "phase": phase, "utc": item["eventTimestamp"], "resource": item["resourceId"],
                    "operation_id": guid(item["operationId"]), "operation": operation, "status": status,
                    "actor_app_id": next(iter(actors)) if len(actors) == 1 else None,
                })
    return candidates


def evidence_queries(manifest, binding, calls):
    base = rg_scope(manifest) + "/providers/"
    alias = manifest["run"]
    params = {
        "window": f"TimeGenerated between (datetime({binding['start']}) .. datetime({binding['end']}))",
        "attempts": json.dumps([guid(call["attempt_id"]) for call in calls]),
        "ids": json.dumps([guid(call["gateway_request_id"]) for call in calls if call["gateway_request_id"]]),
        "gateway": base + f"Microsoft.ApiManagement/service/{alias}-apim",
        "catalog": base + f"Microsoft.App/containerApps/{alias}-catalog",
        "environment": base + f"Microsoft.App/managedEnvironments/{alias}-apps",
        "name": alias + "-catalog",
    }
    query_root = ROOT / "queries" / "protected-read"
    return {source: Template((query_root / f"agent365-{name}-attempts.kql").read_text()).substitute(params)
            for source, name in (("gateway", "gateway"), ("backend", "catalog"))}


def assemble_counts(calls, rows, binding, watermark, workspace_id):
    if watermark is None:
        return []
    source = binding["backend"].lower()
    start, end = (timestamp(binding[field]) for field in ("start", "end"))
    covered, through = (timestamp(watermark[field]) for field in ("window_start", "complete_through"))
    if (watermark["run"] != binding["run"] or watermark["resource"].lower() != source
            or watermark["workspace_id"].lower() != workspace_id.lower() or not covered <= start < through <= end
            or not watermark["source_reference"].strip()):
        raise ValueError("Catalog completeness receipt differs from the collected source or time window")
    attempts = distinct_rows(calls, "attempt_id", [call["attempt_id"] for call in calls])
    grouped = {attempt: [] for attempt in attempts}
    for row in checked_rows(rows):
        attempt = guid(row["attempt_id"])
        if attempt not in grouped:
            raise ValueError("Catalog query returned a different attempt")
        grouped[attempt].append(row)
    result = []
    for attempt, call in attempts.items():
        finish = timestamp(call["finished_utc"]) + timedelta(seconds=5)
        began = timestamp(call["utc"])
        if finish > through:
            continue
        associated = grouped[attempt]
        if any(not began <= timestamp(row["event_utc"]) < finish for row in associated):
            raise ValueError("Catalog evidence for an attempt falls outside the client observation")
        if call["case"] in {"baseline", "unrelated", "restored"} and associated:
            if len(associated) != 1 or (associated[0]["catalog_call_id"], associated[0]["gateway_request_id"],
                                       associated[0]["outcome"]) != (call["catalog_call_id"], call["gateway_request_id"],
                                                                     "allow"):
                raise ValueError("Catalog positive control differs from the exact client and gateway identifiers")
        result.append({"case": call["case"], "attempt_id": attempt, "resource": binding["backend"],
                       "start": began.isoformat(), "end": finish.isoformat(),
                       "complete_through": through.isoformat(), "executions": len(associated)})
    return result


def load_capture(run, folder, operator, cutoff):
    binding, binding_hash = load_private(folder / "capture-binding.json")
    if binding["run"] != run:
        raise ValueError("capture belongs to a different run")
    phases = [load_private(folder / f"{phase}.json") for phase in PHASES]
    snapshots = [value["policy_snapshot"] for value, _ in phases]
    calls = [call for value, _ in phases for call in value["client_calls"]]
    distinct_rows(calls, "case", CASES)
    start = timestamp(snapshots[0]["utc"])
    if not start < cutoff <= utc() or cutoff - start > timedelta(hours=2):
        raise ValueError("collection cutoff must end a completed drill window of at most two hours")
    if any(snapshot["phase"] != phase for phase, snapshot in zip(PHASES, snapshots, strict=True)):
        raise ValueError("policy snapshots are out of phase")
    if any(timestamp(call["finished_utc"]) >= cutoff for call in calls):
        raise ValueError("collection cutoff must follow all five client calls")
    scope = binding | {"operator_app_id": guid(operator), "start": start.isoformat(), "end": cutoff.isoformat()}
    return scope, snapshots, calls, {"binding": binding_hash, **{phase: digest for phase, (_, digest) in zip(PHASES, phases)}}


def collect(manifest, binding, snapshots, calls, watermark, *, fetch=az):
    run = manifest["run"]
    backend = rg_scope(manifest).lower() + f"/providers/microsoft.app/containerapps/{run}-catalog"
    if (binding["subscription_id"] != manifest["subscription_id"] or binding["api_id"] != "catalog"
            or binding["unrelated_api"] != "agent365-control"
            or any(binding[field].lower() != backend for field in ("backend", "unrelated_backend"))):
        raise ValueError("capture differs from the original disposable Catalog deployment")
    verify_account(manifest, fetch(manifest, "account", "show"))
    workspace = fetch(manifest, "monitor", "log-analytics", "workspace", "show",
                      "--resource-group", f"rg-{run}", "--workspace-name", f"{run}-logs")
    expected = rg_scope(manifest).lower() + f"/providers/microsoft.operationalinsights/workspaces/{run}-logs"
    if workspace["id"].lower() != expected:
        raise ValueError("workspace is outside the bound lab resource group")
    query_set = evidence_queries(manifest, binding, calls)
    query_hashes = {source: sha256(text.encode()).hexdigest() for source, text in query_set.items()}
    span = f"{binding['start']}/{binding['end']}"
    errors, data = {}, {}
    for source, query in query_set.items():
        try:
            data[source] = checked_rows(fetch(manifest, "monitor", "log-analytics", "query", "-w",
                                             guid(workspace["customerId"]), "--analytics-query", query, "--timespan", span))
        except (ValueError, subprocess.SubprocessError) as error:
            errors[source] = str(error)
    policy = resource_id(manifest, binding["api_id"])
    try:
        events = fetch(manifest, "monitor", "activity-log", "list", "--resource-id", policy,
                       "--start-time", binding["start"], "--end-time", binding["end"], "--max-events", str(MAX_ROWS + 1),
                       "--select", "claims", "eventTimestamp", "operationName", "operationId", "resourceId", "status")
        writes = projected_writes(events, policy, snapshots)
    except (ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        errors["activity"] = str(error)
        writes = []
    gateway, counts = [], []
    try:
        references = [call for call in calls if call["gateway_request_id"]]
        by_request = {guid(call["gateway_request_id"]): call["case"] for call in references}
        if len(by_request) != len(references):
            raise ValueError("client projection repeats a gateway request ID")
        gateway = [row | {"case": by_request[guid(row["request_id"])]} for row in data.get("gateway", [])]
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        errors["gateway_projection"] = str(error)
    if "backend" in data:
        try:
            counts = assemble_counts(calls, data["backend"], binding, watermark, workspace["id"])
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            errors["backend_projection"] = str(error)
    projection = {"policy_snapshots": snapshots, "policy_writes": writes, "client_calls": calls,
                  "gateway_logs": gateway, "backend_counts": counts}
    sources = {"workspace": workspace["id"], "query_sha256": query_hashes, "source_errors": errors,
               "catalog_rows": data.get("backend", []), "policy_write_candidates": writes}
    return projection, sources


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--operator-app-id", required=True)
    parser.add_argument("--cutoff", required=True)
    parser.add_argument("--watermark", type=Path)
    parser.add_argument("--watermark-sha256")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or provider_override():
        parser.error("use an exact disposable run and the approved Azure CLI configuration")
    if bool(args.watermark) != bool(args.watermark_sha256):
        parser.error("supply both the source completeness receipt and its approved SHA-256")
    try:
        args.out.mkdir(mode=0o700)
        run = args.run
        manifest = read(RUNS / run / "binding.json")
        if manifest["run"] != run:
            raise ValueError("run binding does not match the selected capture")
        watermark, checksum = load_private(args.watermark) if args.watermark else (None, None)
        if checksum != args.watermark_sha256:
            raise ValueError("Catalog source completeness receipt differs from its approved digest")
        binding, snapshots, calls, capture_hashes = load_capture(
            run, ROOT / "evidence" / run / "agent365-block", args.operator_app_id, timestamp(args.cutoff),
        )
        projection, sources = collect(manifest, binding, snapshots, calls, watermark)
        checkpoint_once(args.out / "binding.json", binding)
        checkpoint_once(args.out / "projection.json", projection)
        checkpoint_once(args.out / "sources.json", sources | {"capture_sha256": capture_hashes, "watermark_sha256": checksum})
        try:
            if sources["source_errors"]:
                raise ValueError("one or more independent Azure log reads failed")
            result = verify(binding, projection)
        except (ValueError, TypeError, AttributeError, KeyError, ParseError) as error:
            result = {"run": run, "isolated_server_cycle_matched": False, "reason": str(error)}
        checkpoint_once(args.out / "result.json", result)
        print(json.dumps(result))
        return 0 if result["isolated_server_cycle_matched"] else 2
    except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Agent 365 collection stopped: {error}.\n")


if __name__ == "__main__":
    raise SystemExit(main())
