"""Reconstruct closed compound workload evidence without recollecting or replaying."""

import argparse
import json
from pathlib import Path
import re

from protected_pair import reviewed
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, RUNS, lab_cost
from workload_plan import SCENARIOS


def private(path):
    return unique_json(bounded_file(path, 2 * 1024 * 1024, private=True))


def catalog(directory, folder, sources, started_at, closed_at):
    from catalog_run import CHECKPOINTS

    marker = private(directory / "catalog-deployment-fixture.started.json")
    marked_at = lab_cost.timestamp(marker["utc"])
    if (marker["run"] != directory.name or not started_at <= marked_at < closed_at
            or marker["evidence"] != str(folder.relative_to(ROOT))):
        raise ValueError("catalog evidence differs from the fixture's original recorded attempt")
    if set(sources) != {f"{folder.name}/{name}" for name in CHECKPOINTS}:
        raise ValueError("catalog evidence does not cover the exact six checkpoint files")
    latest = marked_at
    for name, contract in CHECKPOINTS.items():
        row = sources[f"{folder.name}/{name}"]
        observed = lab_cost.timestamp(row["utc"])
        if (row["run"] != directory.name or not latest <= observed <= closed_at
                or any(row.get(key) != value for key, value in contract.items())):
            raise ValueError(f"catalog checkpoint failed offline review: {name}")
        latest = observed
    return {"versions_verified": 2, "withdrawals_verified": 2,
            "actual_apim_route": False, "portal_reader_verified": False}


def network(directory, folder, sources, hashes, started_at, closed_at):
    from verify_network_lab import binding, reconcile

    required = ("bindings", "control", "private", "public", "verify")
    if set(sources) != {f"{folder.name}/{name}.json" for name in required}:
        raise ValueError("network evidence does not cover the output snapshot and exact four receipts")
    rows = {name: sources[f"{folder.name}/{name}.json"] for name in required}
    manifest = private(directory / "binding.json")
    if manifest["run"] != directory.name:
        raise ValueError("network run binding differs from its directory")
    snapshot_sha = hashes[f"{folder.name}/bindings.json"]
    if not all(started_at <= lab_cost.timestamp(rows[name]["utc"]) <= closed_at for name in required[1:]):
        raise ValueError("network receipts fall outside the original run")
    result = reconcile(manifest, snapshot_sha, binding(manifest, rows["bindings"]),
                       {name: rows[name] for name in ("control", "private", "public")})
    if (rows["verify"]["run"] != directory.name or rows["verify"]["plane"] != "verify"
            or rows["verify"]["bindings_sha256"] != snapshot_sha or rows["verify"]["observed"] != result):
        raise ValueError("network verification differs from the saved source observations")
    return {"private_http": result["private"]["status"], "public_http": result["public"]["status"],
            "private_endpoints": result["control"]["approved_private_endpoints"]}


def review(run, scenario, index_sha, teardown_sha):
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run) or scenario not in SCENARIOS:
        raise ValueError("invalid workload run or scenario")
    directory = RUNS / run
    journal = directory / scenario
    index, _ = reviewed(journal / "evidence.json", index_sha)
    teardown, _ = reviewed(journal / "teardown.json", teardown_sha)
    cleanup = private(directory / "cleanup.json")
    started = private(journal / "started.json")
    started_at = lab_cost.timestamp(started["started_utc"])
    closed_at = lab_cost.timestamp(teardown["utc"])
    if (index["run"] != run or started["run"] != run or not started_at < closed_at
            or not re.fullmatch(r"[a-f0-9]{32}", started["attempt"])
            or (index.get("attempt", started["attempt"]) != started["attempt"])
            or teardown["group_absent"] is not True or teardown["state_empty"] is not True
            or any(teardown[key] != cleanup[key] for key in ("group_absent", "state_empty", "utc"))):
        raise ValueError("evidence index or verified teardown differs from the original run")
    hashes = index["sha256"]
    if not isinstance(hashes, dict) or not 1 <= len(hashes) <= 100:
        raise ValueError("invalid workload evidence index")
    if scenario == "protected-read":
        from protected_review import review as protected

        detail = protected(run, index_sha, teardown_sha)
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
            if not re.fullmatch(r"catalog-deployment-[a-f0-9]{32}", folder.name):
                raise ValueError("invalid catalog fixture attempt")
            detail = catalog(directory, folder, sources, started_at, closed_at)
        else:
            if "attempt" not in index or folder.name != f"network-{started['attempt']}":
                raise ValueError("network evidence differs from the original attempt")
            detail = network(directory, folder, sources, hashes, started_at, closed_at)
    return {"run": run, "scenario": scenario, "index_sha256": index_sha, "teardown_sha256": teardown_sha,
            "indexed_files_verified": len(hashes), "teardown_verified": True, "observed": detail}


def main(argv):
    parser = argparse.ArgumentParser(prog="scenario.py workload-evidence", description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--scenario", choices=SCENARIOS, required=True)
    parser.add_argument("--index-sha256", required=True)
    parser.add_argument("--teardown-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(review(args.run, args.scenario, args.index_sha256, args.teardown_sha256)))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Workload evidence review stopped: {error}\n")
