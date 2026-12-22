"""Reconstruct one protected-read run from private evidence without cloud access."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
from xml.etree import ElementTree

from protected_pair import CASES_OUTSIDE_THIS_PROOF, lane, reviewed
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, RUNS, checkpoint_once, digest, lab_cost


def review(run, index_sha256, teardown_sha256, *, index_path=None, evidence_root=None, run_root=None):
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
        raise ValueError("invalid protected run")
    run_root = run_root if run_root is not None else RUNS
    evidence_root = evidence_root if evidence_root is not None else ROOT / "evidence"
    directory = run_root / run
    journal = directory / "protected-read"
    binding = unique_json(bounded_file(directory / "binding.json", 16 * 1024, private=True))
    identity = unique_json(bounded_file(directory / "identity.inputs.json", 16 * 1024, private=True))
    if binding["run"] != run:
        raise ValueError("run binding differs from the requested review")

    index_path = index_path or journal / "evidence.json"
    index, _ = reviewed(index_path, index_sha256)
    source_root = evidence_root / run
    for name, expected in index["sha256"].items():
        path = source_root / name
        if not path.resolve().is_relative_to(source_root):
            raise ValueError("indexed evidence escaped the run directory")
        reviewed(path, expected)

    target = {"run": run, "subscription_id": binding["subscription_id"],
              "index_sha256": index_sha256, "teardown_sha256": teardown_sha256}
    _, _, summary = lane(target, binding["tenant_id"], identity["subjects"], evidence_root, run_root,
                         index_path=index_path)
    open_checks = [check for check in CASES_OUTSIDE_THIS_PROOF
                   if check != "app_only" or not summary["app_only_denial_verified"]]
    return summary | {"indexed_files_verified": len(index["sha256"]),
                      "unapproved_tool_denied_before_forwarding": True,
                      "open_checks": open_checks + ["independent_operator_attestation"],
                      "independent_operator_attestation": "required"}


RUN_FILES = ("binding.json", "identity.inputs.json", "protected-read/evidence.json",
             "protected-read/started.json", "protected-read/teardown.json", "cleanup.json", "subjects/cleanup.json")


def safe_file(root, name):
    relative = Path(name)
    path = root / relative
    if (relative.is_absolute() or ".." in relative.parts or path.resolve() != path
            or not path.is_relative_to(root)):
        raise ValueError("review packet path is outside its private root")
    return path


def inventory(run, index):
    hashes = index["sha256"]
    if (index["run"] != run or not isinstance(hashes, dict) or not 1 <= len(hashes) <= 100):
        raise ValueError("invalid protected-run evidence inventory")
    return {f"evidence/{run}/{name}" for name in hashes} | {f"runs/{run}/{name}" for name in RUN_FILES}


def review_packet(packet, run, index_sha, teardown_sha, packet_sha):
    root = packet.absolute()
    if root.resolve() != root or root.stat().st_mode & 0o077:
        raise ValueError("review packet must be in a private directory")
    manifest, _ = reviewed(root / "packet.json", packet_sha)
    index, _ = reviewed(safe_file(root, f"runs/{run}/protected-read/evidence.json"), index_sha)
    sources = manifest["sha256"]
    if manifest["run"] != run or set(sources) != inventory(run, index):
        raise ValueError("review packet inventory differs from the original run")
    files = {name: reviewed(safe_file(root, name), expected)[0] for name, expected in sources.items()}
    prefix = f"runs/{run}/"
    started = files[prefix + "protected-read/started.json"]
    teardown = files[prefix + "protected-read/teardown.json"]
    foundation = files[prefix + "cleanup.json"]
    subjects = files[prefix + "subjects/cleanup.json"]
    if (started["run"] != run or started["attempt"] != index["attempt"]
            or any(foundation[key] != teardown[key] for key in ("group_absent", "state_empty", "utc"))
            or subjects["run"] != run or type(subjects["active_subjects_remaining"]) is not int
            or subjects["active_subjects_remaining"] != 0 or subjects["local_credential_files_removed"] is not True
            or lab_cost.timestamp(started["started_utc"]) > lab_cost.timestamp(teardown["utc"])
            or lab_cost.timestamp(started["started_utc"]) > lab_cost.timestamp(subjects["verified_utc"])):
        raise ValueError("review packet teardown evidence differs from the original attempt")
    return review(run, index_sha, teardown_sha, evidence_root=root / "evidence", run_root=root / "runs") | {
        "packet_files_verified": len(files), "subject_cleanup_verified": True,
    }


def prepare_packet(packet, run, index_sha, teardown_sha):
    review(run, index_sha, teardown_sha)
    index, _ = reviewed(RUNS / run / "protected-read/evidence.json", index_sha)
    root = packet.absolute()
    if root.parent.resolve() != root.parent:
        raise ValueError("review packet parent must be a real directory")
    root.mkdir(mode=0o700)
    hashes = {}
    for name in sorted(inventory(run, index)):
        target = safe_file(root, name)
        parts = Path(name).parts
        base = ROOT / "evidence" if parts[0] == "evidence" else RUNS
        original = safe_file(base, str(Path(*parts[1:])))
        raw = bounded_file(original, 2 * 1024 * 1024, private=True)
        target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if parts[0] == "runs" and parts[-1] in {"binding.json", "identity.inputs.json"}:
            data = unique_json(raw)
            fields = ("run", "tenant_id", "subscription_id") if parts[-1] == "binding.json" else ("subjects",)
            checkpoint_once(target, {key: data[key] for key in fields})
        else:
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as output:
                output.write(raw)
        hashes[name] = digest(target)
    manifest = root / "packet.json"
    checkpoint_once(manifest, {"run": run, "sha256": hashes})
    packet_sha = digest(manifest)
    return review_packet(root, run, index_sha, teardown_sha, packet_sha) | {
        "packet": str(root), "packet_sha256": packet_sha,
    }


def delegation_candidate(summary, evidence_root, index_path, *, packet_sha=None):
    from verify import contract_sha256

    run = summary["run"]
    index, _ = reviewed(index_path, summary["index_sha256"])
    member = f"protected-{index['attempt']}/tool-schemas.json"
    recorded, schema_sha = reviewed(safe_file(evidence_root / run, member), index["sha256"][member])
    schemas = recorded["tool_schemas"]
    expected_gateway = f"https://{run}-apim.azure-api.net/catalog/mcp"
    if (recorded["run"] != run or recorded["endpoint"] != expected_gateway or set(schemas) != {"A", "B"}
            or schemas["A"] != schemas["B"] or set(schemas["A"]) != {"read_record"}
            or not re.fullmatch(r"[a-f0-9]{64}", schemas["A"]["read_record"]["schema_sha256"])):
        raise ValueError("subjects A and B did not discover the same reviewed read tool")
    cases = summary["assertions"]
    requirements = {
        "permitted": ("a_read", 200, "allow", "records_decision", "signed_caller_policy_span"),
        "record_denied": ("b_read", 200, "deny_record_acl", "records_decision", "signed_caller_policy_span"),
        "wrong_audience_denied": ("b_wrong_audience", 401, "deny_audience", "not_forwarded", "gateway_status_only"),
    }
    observed = {}
    for field, (name, http, outcome, backend, attribution) in requirements.items():
        case = cases[name]
        if (case["http"], case["outcome"], case["backend"], case["attribution"]) != (http, outcome, backend, attribution):
            raise ValueError(f"delegation evidence does not establish {field}")
        observed[field] = 1
    pins = {"index_sha256": summary["index_sha256"], "teardown_sha256": summary["teardown_sha256"],
            "tool_schema_receipt_sha256": schema_sha}
    if packet_sha:
        pins["packet_sha256"] = packet_sha
    return {"kind": "delegation_review_candidate", "question": "Q02", "scope": "lab", "run": run,
            "status": "inconclusive", "acceptance_sha256": contract_sha256("Q02"),
            "revision": summary["authorization_policy_revision"], "source_pins": pins,
            "observed": observed | {"leaks": None},
            "same_tool_schema_verified": True,
            "response_control": "saved probe verified the restricted marker was absent from denied responses",
            "requires_review": ["audience_control_source_provenance", "leakage_across_caches_and_telemetry",
                                "independent_operator_attestation"]}


def inspect_saved_telemetry_plan(plan, revision):
    managed = {row["address"]: row["change"]["after"] for row in plan["resource_changes"]
               if row["mode"] == "managed" and row["change"]["actions"] == ["create"]}
    policy = ElementTree.fromstring(managed["azurerm_api_management_api_policy.catalog[0]"]["xml_content"])
    revisions = {item.get("value") for item in policy.iter("metadata") if item.get("name") == "policy_revision"}
    if revisions != {revision}:
        raise ValueError("saved gateway policy revision differs from the observed protected-read decisions")
    cache_elements = sorted({item.tag for item in policy.iter() if item.tag.startswith("cache-")})
    config = managed["azurerm_api_management_api_diagnostic.catalog[0]"]
    directions = ("frontend_request", "frontend_response", "backend_request", "backend_response")
    zero_capture = all(len(config[side]) == 1 and config[side][0]["body_bytes"] == 0
                       and not config[side][0]["headers_to_log"] for side in directions)
    return {"catalog_policy_cache_elements": cache_elements, "planned_catalog_body_and_header_capture_disabled": zero_capture,
            "planned_catalog_client_ip_capture_disabled": config["log_client_ip"] is False}


def leakage_review(summary):
    run = summary["run"]
    directory = RUNS / run
    journal = directory / "protected-read"
    index, _ = reviewed(journal / "evidence.json", summary["index_sha256"])
    root = ROOT / "evidence" / run
    marker = "synthetic restricted record"
    hits = []
    for name, checksum in index["sha256"].items():
        content, _ = reviewed(safe_file(root, name), checksum)
        if marker in json.dumps(content, ensure_ascii=False).casefold():
            hits.append(name)
    applied = safe_file(directory, "publish-gateway.applied.json")
    stage = unique_json(bounded_file(applied, 64_000, private=True))
    saved_plan = safe_file(directory, "infra/lab/protected/publish-gateway.tfplan")
    plan_sha = digest(saved_plan)
    if (stage["stage"] != "publish-gateway" or plan_sha != stage["sha256"]
            or "azurerm_api_management_api_policy.catalog[0]" not in stage["creates"]):
        raise ValueError("saved Terraform plan differs from the original gateway apply receipt")
    result = subprocess.run(["terraform", "show", "-json", saved_plan.name], cwd=saved_plan.parent, check=True,
                            capture_output=True, timeout=30, env={"PATH": os.environ["PATH"], "CHECKPOINT_DISABLE": "1"})
    plan = unique_json(result.stdout)
    planned = inspect_saved_telemetry_plan(plan, summary["authorization_policy_revision"])
    probe_name = f"protected-{index['attempt']}/probe.json"
    probe, _ = reviewed(safe_file(root, probe_name), index["sha256"][probe_name])
    readbacks = []
    for path in directory.glob("azuremonitor-*.json"):
        raw = bounded_file(safe_file(directory, path.name), 64_000, private=True)
        observed = unique_json(raw)
        if (observed["run"] == run and lab_cost.timestamp(stage["utc"]) <= lab_cost.timestamp(observed["utc"])
                <= lab_cost.timestamp(probe["started"])):
            readbacks.append((observed["utc"], observed["metadata_only"], sha256(raw).hexdigest()))
    readback = max(readbacks, key=lambda item: lab_cost.timestamp(item[0])) if readbacks else None
    return {"run": run, "index_sha256": summary["index_sha256"], "publish_plan_sha256": plan_sha,
            "policy_revision": summary["authorization_policy_revision"], "indexed_files_scanned": len(index["sha256"]),
            "files_with_restricted_fixture_marker": sorted(hits), **planned,
            "diagnostic_readback": {"observed_utc": readback[0], "metadata_only": readback[1], "sha256": readback[2]}
            if readback else None, "azure_reads_performed": False, "q02_leaks": None}


def private_output(path):
    output = path.absolute()
    if output.parent.resolve() != output.parent or output.parent.stat().st_mode & 0o077:
        raise ValueError("review output requires a private output directory")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--index-sha256", required=True, help="expected private evidence-index digest")
    parser.add_argument("--teardown-sha256", required=True, help="expected teardown receipt digest")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--prepare-packet", type=Path, help="create a private review folder from the saved run")
    mode.add_argument("--packet", type=Path, help="review a private packet from an approved handoff")
    parser.add_argument("--packet-sha256", help="expected digest of the packet inventory")
    parser.add_argument("--q02-candidate", type=Path, help="write a private, inconclusive delegation review draft")
    parser.add_argument("--q02-leakage-report", type=Path, help="inspect the saved local gateway plan and evidence markers")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or bool(args.packet) != bool(args.packet_sha256):
        parser.error("provide a valid run and both packet inputs for a portable review")
    if args.q02_candidate and (args.prepare_packet or args.q02_candidate.name == "Q02.json"):
        parser.error("use a separate draft file with an existing run or review packet")
    if args.q02_leakage_report and (args.packet or args.prepare_packet or args.q02_leakage_report.name == "Q02.json"):
        parser.error("use the original local run to produce a separate leakage review report")
    details = args.run, args.index_sha256, args.teardown_sha256
    os.umask(0o077)
    try:
        if args.prepare_packet:
            result = prepare_packet(args.prepare_packet, *details)
        elif args.packet:
            result = review_packet(args.packet, *details, args.packet_sha256)
        else:
            result = review(*details)
        if args.q02_candidate:
            root = args.packet.absolute() if args.packet else None
            evidence_root = (root if root is not None else ROOT) / "evidence"
            run_root = root / "runs" if root is not None else RUNS
            index = run_root / args.run / "protected-read" / "evidence.json"
            output = private_output(args.q02_candidate)
            candidate = delegation_candidate(result, evidence_root, index, packet_sha=args.packet_sha256)
            checkpoint_once(output, candidate)
            result["delegation_candidate"] = str(output)
        if args.q02_leakage_report:
            output = private_output(args.q02_leakage_report)
            checkpoint_once(output, leakage_review(result))
            result["leakage_report"] = str(output)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ElementTree.ParseError,
            subprocess.SubprocessError) as error:
        parser.exit(2, f"Protected evidence review failed: {error}\n")


if __name__ == "__main__":
    main()
