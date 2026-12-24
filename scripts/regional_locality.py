"""Verify a reviewed count-only regional export against private source receipts."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path

from lab_cost import timestamp
from receipt_signatures import HEX_DIGEST, bounded_file, unique_json
from regional_access import MATRIX, reconcile
from scenario import checkpoint_once, guid, utc


def load(path):
    source = bounded_file(path, 2 * 1024 * 1024, private=True)
    return unique_json(source), sha256(source).hexdigest()


def verify_retention(binding, retention, retention_hash, readback, now):
    if (guid(retention["tenant_id"]) != guid(binding["tenant_id"])
            or readback["binding_sha256"] != retention_hash or readback["all_configured_checks_match"] is not True
            or not timestamp(binding["end"]) <= timestamp(readback["observed_utc"]) <= now):
        raise ValueError("retention readback does not match the reviewed tenant, binding or window")
    expected = {row["id"].lower(): row for row in retention["workspaces"]}
    observed = {row["workspace_id"].lower(): row for row in readback["workspaces"]}
    if (len(expected) != len(retention["workspaces"]) or len(observed) != len(readback["workspaces"])
            or set(expected) != set(observed)):
        raise ValueError("retention workspace receipts are duplicated or incomplete")
    for scope in binding["workspaces"].values():
        workspace = scope["workspace_id"].lower()
        policy = expected[workspace]
        result = observed[workspace]
        if (policy["region"] != scope["region"] or result["region"] != scope["region"]
                or "AppRequests" not in policy["tables"] or set(policy["tables"]) != set(result["tables"])):
            raise ValueError("retention does not cover the same regional workspace and request table")
        for name, approved in policy["tables"].items():
            checked = result["tables"][name]
            if checked["matched"] is not True or checked["observed"] != approved or checked["expected"] != approved:
                raise ValueError("observed table retention differs from the approved table values")


def verify(binding, binding_hash, locations, readers, cross, retention, retention_hash, readback, packet,
           restricted_hash, now):
    access = reconcile(binding, binding_hash, locations, readers, now, cross_workspace=cross)
    verify_retention(binding, retention, retention_hash, readback, now)
    if not HEX_DIGEST.fullmatch(restricted_hash):
        raise ValueError("provide a pinned digest of the retained regional artifact")
    restricted = binding["workspaces"]["restricted"]
    approved = {
        "run": binding["run"],
        "workspace_counts": cross["counts"],
        "regional_pointer": {"workspace_id": restricted["workspace_id"].lower(), "region": restricted["region"],
                             "artifact_sha256": restricted_hash},
    }
    if packet != approved or any(type(value) is not int for value in packet["workspace_counts"].values()):
        raise ValueError("export differs from the approved counts and regional pointer")
    lane = binding.get("lane")
    if lane is not None and lane not in ("lab", "corporate"):
        raise ValueError("invalid regional evidence lane")
    return {"run": binding["run"], "lane": lane, "tenant_id": guid(binding["tenant_id"]),
            "scoped_queries": access["scoped_queries"], "workspaces": access["workspaces"],
            "restricted_reader_refused": access["tested_visibility"]["central"]["restricted"] == "denied",
            "retention_configuration_verified": True, "reviewed_export_matches_projection": True,
            "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binding", "receipts", "cross-workspace-receipt", "retention-binding", "retention-receipt",
                 "export-packet", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--restricted-artifact-sha256", required=True)
    args = parser.parse_args()
    try:
        binding, binding_hash = load(args.binding)
        locations, locations_hash = load(args.receipts / "locations.json")
        sources = {role: load(args.receipts / f"{role}.json") for role in MATRIX}
        cross, cross_hash = load(args.cross_workspace_receipt)
        retention, retention_hash = load(args.retention_binding)
        readback, readback_hash = load(args.retention_receipt)
        packet, packet_hash = load(args.export_packet)
        result = verify(binding, binding_hash, locations, {key: row for key, (row, _) in sources.items()},
                        cross, retention, retention_hash, readback, packet, args.restricted_artifact_sha256, utc())
        checkpoint_once(args.out, result | {"source_sha256": {
            "access_binding": binding_hash, "locations": locations_hash, "cross_workspace": cross_hash,
            "readers": {key: fingerprint for key, (_, fingerprint) in sources.items()},
            "retention_binding": retention_hash, "retention_readback": readback_hash, "export_packet": packet_hash,
        }})
        print(json.dumps({"receipt": str(args.out), "workspaces": result["workspaces"]}))
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        parser.exit(2, f"Regional export review stopped: {error}\n")


if __name__ == "__main__":
    main()
