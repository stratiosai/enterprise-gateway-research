"""Reconstruct one protected-read run from private evidence without cloud access."""

import argparse
import json
import os
from pathlib import Path
import re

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
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or bool(args.packet) != bool(args.packet_sha256):
        parser.error("provide a valid run and both packet inputs for a portable review")
    if args.q02_candidate and (args.prepare_packet or args.q02_candidate.name == "Q02.json"):
        parser.error("use a separate draft file with an existing run or review packet")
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
            output = args.q02_candidate.absolute()
            if output.parent.resolve() != output.parent or output.parent.stat().st_mode & 0o077:
                raise ValueError("review draft requires a private output directory")
            candidate = delegation_candidate(result, evidence_root, index, packet_sha=args.packet_sha256)
            checkpoint_once(output, candidate)
            result["delegation_candidate"] = str(output)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Protected evidence review failed: {error}\n")


if __name__ == "__main__":
    main()
