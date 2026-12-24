"""Reconstruct closed compound workload evidence without recollecting or replaying."""

import argparse
import json
from pathlib import Path
import re

from protected_pair import reviewed
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, RUNS, lab_cost
from workload_plan import SCENARIOS, verify_teardown


def private(path):
    return unique_json(bounded_file(path, 2 * 1024 * 1024, private=True))


def catalog(directory, folder, sources, started_at, closed_at):
    from catalog_run import CHECKPOINTS
    from catalog_deployment_fixture import EVIDENCE_SCHEMA

    marker = private(directory / "catalog-deployment-fixture.started.json")
    marked_at = lab_cost.timestamp(marker["utc"])
    if (marker["run"] != directory.name or not started_at <= marked_at < closed_at
            or marker["evidence"] != str(folder.relative_to(ROOT))):
        raise ValueError("catalog evidence differs from the fixture's original recorded attempt")
    schema = marker.get("schema")
    summary = f"{folder.name}/complete.json"
    has_summary = summary in sources
    required = {f"{folder.name}/{name}" for name in CHECKPOINTS}
    if schema == EVIDENCE_SCHEMA and not has_summary:
        required.remove(summary)
    if set(sources) != required:
        raise ValueError("catalog evidence does not cover the required original checkpoints")
    latest = marked_at
    for name, contract in CHECKPOINTS.items():
        source = f"{folder.name}/{name}"
        if source not in required:
            continue
        row = sources[source]
        observed = lab_cost.timestamp(row["utc"])
        if (row["run"] != directory.name or not latest <= observed <= closed_at
                or any(row.get(key) != value for key, value in contract.items())):
            raise ValueError(f"catalog checkpoint failed offline review: {name}")
        latest = observed
    if schema == EVIDENCE_SCHEMA:
        verify_catalog_readbacks(folder.name, sources)
    elif schema is not None or any("observed" in row or "unrelated_sha256" in row for row in sources.values()):
        raise ValueError("unsupported or inconsistent catalog evidence schema")
    return {"versions_verified": 2, "withdrawals_verified": 2,
            "actual_apim_route": False, "portal_reader_verified": False,
            "exact_readback_fields_verified": schema == EVIDENCE_SCHEMA,
            "completion_source": "saved_summary" if has_summary else "original_readbacks",
            "assertions": ["owner_and_support_metadata", "fixture_v1_reference_and_wrong_version_refusal",
                           "fixture_v1_withdrawal_and_unrelated_assets_preserved",
                           "fixture_v2_reference_and_wrong_version_refusal",
                           "fixture_v2_withdrawal_and_unrelated_assets_preserved"],
            "open_checks": ["portal_reader_authorization", "live_apim_invocation", "catalog_only_invocation_denial"]}


def verify_catalog_readbacks(folder, sources):
    from catalog_deployment_fixture import ASSET, DEFINITION, DEPLOYMENT, ENDPOINT, ENVIRONMENT, TOOL_DIGEST
    from catalog_release import document_hash

    asset = sources[f"{folder}/asset.json"]
    baseline = asset["unrelated_sha256"]
    if (type(asset["baseline_count"]) is not int or asset["baseline_count"] not in (0, 1)
            or not re.fullmatch(r"[a-f0-9]{64}", baseline)
            or (asset["baseline_count"] == 0) != (baseline == document_hash([]))):
        raise ValueError("invalid catalog baseline fingerprint or count")
    workspace = "/workspaces/default"
    api = f"{workspace}/apis/{ASSET}"
    for version in ("fixture-v1", "fixture-v2"):
        expected = {"deployment_path": f"{api}/deployments/{DEPLOYMENT}",
                    "definition_path": f"{api}/versions/{version}/definitions/{DEFINITION}",
                    "environment_path": f"{workspace}/environments/{ENVIRONMENT}",
                    "endpoints": [ENDPOINT], "tool_contract_sha256": TOOL_DIGEST, "unrelated_sha256": baseline}
        if sources[f"{folder}/verify-{version}.json"]["observed"] != expected:
            raise ValueError(f"catalog readback differs from the exact {version} deployment")
        withdrawn = sources[f"{folder}/withdraw-{version}.json"]["observed"]
        if (withdrawn != {"version": version, "deployment_count": 0, "endpoints": [], "unrelated_sha256": baseline}
                or type(withdrawn["deployment_count"]) is not int):
            raise ValueError(f"catalog withdrawal differs from the exact {version} baseline")


def network_observations(manifest, run, folder, sources, hashes, started_at, closed_at, *, recovering=False):
    from verify_network_lab import binding, reconcile

    names = ("bindings", "control", "private", "public")
    required = {f"{folder.name}/{name}.json" for name in names}
    summary_name = f"{folder.name}/verify.json"
    has_summary = summary_name in sources
    if has_summary or not recovering:
        required.add(summary_name)
    if set(sources) != required:
        raise ValueError("network evidence requires the binding and all three original observations")
    summary = sources.get(summary_name)
    if has_summary and not isinstance(summary, dict):
        raise ValueError("saved network verdict must be a verification receipt")
    rows = {name: sources[f"{folder.name}/{name}.json"] for name in names}
    if manifest["run"] != run:
        raise ValueError("network run binding differs from its directory")
    snapshot_sha = hashes[f"{folder.name}/bindings.json"]
    if not all(started_at <= lab_cost.timestamp(rows[name]["utc"]) <= closed_at for name in names[1:]):
        raise ValueError("network receipts fall outside the original run")
    result = reconcile(manifest, snapshot_sha, binding(manifest, rows["bindings"]),
                       {name: rows[name] for name in ("control", "private", "public")})
    if summary is not None and (summary["run"] != run or summary["plane"] != "verify"
            or summary["bindings_sha256"] != snapshot_sha or summary["observed"] != result
            or not max(lab_cost.timestamp(rows[name]["utc"]) for name in names[1:])
            <= lab_cost.timestamp(summary["utc"]) <= closed_at):
        raise ValueError("network verification differs from the saved source observations")
    return result, not has_summary or summary.get("reconstructed_from_saved_observations") is True


def network(directory, folder, sources, hashes, started_at, closed_at, *, recovering=False):
    manifest = private(directory / "binding.json")
    result, reconstructed = network_observations(
        manifest, directory.name, folder, sources, hashes, started_at, closed_at, recovering=recovering)
    return {"private_http": result["private"]["status"], "public_http": result["public"]["status"],
            "private_endpoints": result["control"]["approved_private_endpoints"],
            "verification_reconstructed_offline": reconstructed}


def reviewed_network_recovery(directory, root, index, index_path, attempt, started_at, closed_at):
    # The older live run saved the completed collection in a child folder while
    # keeping the original binding and control receipt in the attempt root.
    journal = directory / "network-private"
    if index_path.absolute() != journal / "recovered-evidence.json":
        raise ValueError("same-run network recovery requires its original journal index")
    recovered_at = lab_cost.timestamp(index["utc"])
    folder = root / f"network-{attempt}"
    files = {"bindings.json", "control.json", "private.json", "public.json", "verify.json"}
    hashes = index["sha256"]
    if (not started_at <= recovered_at <= closed_at
            or set(hashes) != {f"{folder.name}/recovered/{name}" for name in files}):
        raise ValueError("same-run network recovery differs from its original attempt")
    sources, normalized = {}, {}
    for name in sorted(files):
        path = folder / "recovered" / name
        if path.resolve() != path:
            raise ValueError("same-run network recovery has an aliased evidence path")
        expected = hashes[str(path.relative_to(root))]
        key = f"{folder.name}/{name}"
        sources[key], normalized[key] = reviewed(path, expected)
        if name in {"bindings.json", "control.json"}:
            original = folder / name
            if original.resolve() != original:
                raise ValueError("same-run network recovery has an aliased original path")
            reviewed(original, expected)
        if name != "bindings.json" and lab_cost.timestamp(sources[key]["utc"]) > recovered_at:
            raise ValueError("same-run network recovery predates a source observation")
    return network(directory, folder, sources, normalized, started_at, closed_at) | {
        "original_binding_and_control_verified": True,
    }


def review(run, scenario, index_sha, teardown_sha, *, source_index=None):
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run) or scenario not in SCENARIOS:
        raise ValueError("invalid workload run or scenario")
    directory = RUNS / run
    journal = directory / scenario
    original = journal / "evidence.json"
    recovering = source_index is not None
    if recovering and (original.exists() or original.is_symlink()):
        raise ValueError("an original evidence index is available; review it without --source-index")
    index_path = source_index if recovering else original
    index, _ = reviewed(index_path, index_sha)
    teardown, _ = reviewed(journal / "teardown.json", teardown_sha)
    teardown_scope = verify_teardown(directory, teardown)
    started = private(journal / "started.json")
    started_at = lab_cost.timestamp(started["started_utc"])
    closed_at = lab_cost.timestamp(teardown["utc"])
    if (index["run"] != run or started["run"] != run or not started_at < closed_at
            or not re.fullmatch(r"[a-f0-9]{32}", started["attempt"])
            or index.get("attempt", None if recovering else started["attempt"]) != started["attempt"]):
        raise ValueError("evidence index or verified teardown differs from the original run")
    teardown_start = journal / "teardown-started.json"
    if teardown_start.exists() or teardown_start.is_symlink():
        marker = private(teardown_start)
        if (marker["run"] != run or marker["attempt"] != started["attempt"]
                or not started_at <= lab_cost.timestamp(marker["utc"]) <= closed_at):
            raise ValueError("teardown checkpoint differs from the original attempt")
    hashes = index["sha256"]
    if not isinstance(hashes, dict) or not 1 <= len(hashes) <= 100:
        raise ValueError("invalid workload evidence index")
    archived_recovery = scenario == "network-private" and recovering and index.get("source") == "same_live_run"
    if archived_recovery:
        detail = reviewed_network_recovery(directory, ROOT / "evidence" / run, index, index_path,
                                           started["attempt"], started_at, closed_at)
    elif scenario == "protected-read":
        from protected_review import review as protected

        detail = protected(run, index_sha, teardown_sha, index_path=index_path)
    else:
        root = ROOT / "evidence" / run
        sources = {}
        folders = set()
        for name, sha in hashes.items():
            relative = Path(name)
            if (relative.is_absolute() or len(relative.parts) != 2 or ".." in relative.parts
                    or not (root / relative).resolve().is_relative_to(root)):
                raise ValueError("indexed source is outside the archived attempt")
            folders.add(relative.parts[0])
            sources[name], _ = reviewed(root / relative, sha)
        if len(folders) != 1:
            raise ValueError("evidence index mixes different fixture attempts")
        folder = root / folders.pop()
        if scenario == "catalog-deployment":
            if (not re.fullmatch(r"catalog-deployment-[a-f0-9]{32}", folder.name)
                    or (started.get("workload_plan_sha256")
                        and folder.name != f"catalog-deployment-{started['attempt']}")):
                raise ValueError("invalid catalog fixture attempt")
            detail = catalog(directory, folder, sources, started_at, closed_at)
        else:
            if "attempt" not in index or folder.name != f"network-{started['attempt']}":
                raise ValueError("network evidence differs from the original attempt")
            detail = network(directory, folder, sources, hashes, started_at, closed_at, recovering=recovering)
    if scenario == "network-private":
        detail |= {"assertions": ["standard_v2_private_gateway_and_backend", "private_dns_and_https_200",
                                  "public_access_disabled_403"],
                   "open_checks": ["partner_listener", "approved_public_listener", "streaming_and_reconnect_on_azure"]}
    return {"run": run, "scenario": scenario, "index_sha256": index_sha, "teardown_sha256": teardown_sha,
            "indexed_files_verified": len(hashes), "teardown_verified": True, "teardown_utc": teardown["utc"],
            "teardown_scope": teardown_scope,
            "observed": detail,
            "index_source": ("original_recovery_journal" if archived_recovery else
                             "reviewed_source_index" if recovering else "original_run_journal"),
            "azure_collection_performed": False}


def main(argv):
    parser = argparse.ArgumentParser(prog="scenario.py workload-evidence", description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--scenario", choices=SCENARIOS, required=True)
    parser.add_argument("--index-sha256", required=True)
    parser.add_argument("--teardown-sha256", required=True)
    parser.add_argument("--source-index", type=Path, help="reviewed private source index when the original compound index is absent")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(review(args.run, args.scenario, args.index_sha256, args.teardown_sha256,
                                source_index=args.source_index)))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Workload evidence review stopped: {error}\n")
