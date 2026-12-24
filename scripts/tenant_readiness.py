"""Review saved tenant inventory and owner evidence for H1–H8."""
import argparse
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from lab_cost import timestamp
from receipt_signatures import HEX_DIGEST, bounded_file, unique_json
from scenario import checkpoint_once, guid, utc

HANDOFFS = {
    "H1": ("effective-permissions", "fresh-token", "temporary-grant-cleanup"),
    "H2": ("assigned-entitlements", "gateway-consent", "server-block-and-restore"),
    "H3": ("audit-recording-and-reader", "attributed-agent-event"),
    "H4": ("workspace-and-connector", "incident-and-alert"),
    "H5": ("hunting-access", "fresh-cloud-app-event"),
    "H6": ("device-onboarding-and-health", "agent-process-and-network"),
    "H7": ("workload-coverage-and-billing", "fresh-defender-alert"),
    "H8": ("client-connections", "matched-client-and-apim-results", "connection-cleanup"),
}
BLOCKED_STATES = {"permission_denied", "unlicensed", "unsupported", "no_events", "owner_evidence_required"}


def source(path):
    payload = bounded_file(path, 2 * 1024 * 1024, private=True)
    return unique_json(payload), sha256(payload).hexdigest()


def grants(rows):
    selected = set()
    for row in rows:
        principal = guid(row["principal_id"])
        permission, scope = row["permission"], row["scope"]
        if not all(isinstance(value, str) and 0 < len(value) <= 512 and value == value.strip()
                   and value.isprintable() for value in (permission, scope)):
            raise ValueError("invalid approved or observed grant descriptor")
        selected.add((principal, permission, scope))
    if len(selected) != len(rows):
        raise ValueError("duplicate grant descriptor")
    return selected


def inspect_handoff(key, binding, directory, start, end):
    base = directory / key
    if base.resolve() != base.absolute():
        raise ValueError(f"{key} owner evidence cannot use a linked directory")
    path = base / "receipt.json"
    required = set(HANDOFFS[key])
    if not path.exists() and not path.is_symlink():
        return {"state": "owner_evidence_required", "missing_checks": sorted(required), "unapproved_grants": None}
    receipt, fingerprint = source(path)
    approved = binding["handoffs"][key]
    if (receipt["run"] != binding["run"] or receipt["lane"] != binding["lane"] or receipt["handoff"] != key
            or guid(receipt["owner_id"]) != guid(approved["owner_id"])
            or not start <= timestamp(receipt["observed_utc"]) <= end):
        raise ValueError(f"{key} receipt is outside the approved run, owner or window")

    state = receipt["state"]
    if state in BLOCKED_STATES:
        return {"state": state, "missing_checks": sorted(required), "unapproved_grants": None,
                "receipt_sha256": fingerprint}
    if state != "observed" or receipt["grant_inventory_complete"] is not True:
        raise ValueError(f"{key} requires a complete grant projection for observed evidence")
    expected = grants(approved["grants"])
    effective = grants(receipt["effective_grants"])
    source_hashes = receipt["evidence_sha256"]
    if not set(source_hashes) <= required:
        raise ValueError(f"{key} contains unrecognized evidence kinds")
    missing = required - set(source_hashes)
    for name, expected_hash in source_hashes.items():
        item, present_hash = source(base / f"{name}.json")
        if (not HEX_DIGEST.fullmatch(expected_hash) or expected_hash != present_hash
                or item["run"] != binding["run"] or item["lane"] != binding["lane"]
                or item["handoff"] != key or item["kind"] != name
                or not start <= timestamp(item["observed_utc"]) <= end
                or not isinstance(item["source_ref"], str) or not item["source_ref"].strip()):
            raise ValueError(f"{key} evidence does not match its digest or approved scope")
        if item.get("observed") is not True:
            missing.add(name)
    extra_grants = len(effective - expected)
    missing_grants = len(expected - effective)
    return {"state": "ready_for_source_review" if not (missing or extra_grants or missing_grants) else "incomplete",
            "missing_checks": sorted(missing), "unapproved_grants": extra_grants,
            "missing_grants": missing_grants, "receipt_sha256": fingerprint, "evidence_sha256": source_hashes}


def review(binding, inventory, inventory_hash, directory, now):
    start, end = (timestamp(binding[field]) for field in ("start", "end"))
    if (not re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"]) or binding["lane"] not in ("lab", "corporate")
            or not timedelta(0) < end - start <= timedelta(days=30) or end > now
            or set(binding["handoffs"]) != set(HANDOFFS)):
        raise ValueError("use an approved lane, bounded campaign window and all eight handoffs")
    targets = inventory["targets"]
    subscriptions = {guid(item) for item in binding["subscriptions"]}
    if (not 1 <= len(subscriptions) == len(binding["subscriptions"]) <= 6
            or inventory["lane"] != binding["lane"] or inventory_hash != binding["inventory_sha256"]
            or guid(targets["tenant"]) != guid(binding["tenant_id"])
            or {guid(item) for item in targets["subscriptions"]} != subscriptions
            or not start <= timestamp(inventory["utc"]) <= end):
        raise ValueError("saved inventory differs from the reviewed tenant, subscriptions, lane or window")
    if not directory.is_dir() or directory.resolve() != directory.absolute() or directory.stat().st_mode & 0o077:
        raise ValueError("use an existing private directory for owner evidence")
    for settings in binding["handoffs"].values():
        guid(settings["owner_id"])
        grants(settings["grants"])
    out = {key: inspect_handoff(key, binding, directory, start, end) for key in HANDOFFS}
    checks = inventory.get("checks", {})
    observations = {name: checks[name]["state"] for name in (
        "licensed_service_plans", "active_directory_role_schedules", "agent365", "purview_auditing",
        "defender_xdr", "defender_endpoint", "defender_cloud_apps", "sentinel",
    ) if isinstance(checks.get(name), dict) and "state" in checks[name]}
    observations["defender_cloud_pricing"] = [
        row.get("defender_cloud_pricing", {}).get("state") for row in checks.get("subscriptions", [])
    ]
    return {"run": binding["run"], "lane": binding["lane"], "tenant_id": guid(binding["tenant_id"]),
            "inventory_sha256": inventory_hash, "handoffs": out,
            "inventory_observations": observations,
            "ready_for_source_review": sum(row["state"] == "ready_for_source_review" for row in out.values()),
            "unapproved_grants_observed": sum(row["unapproved_grants"] or 0 for row in out.values()),
            "grant_inventory_unknown": sorted(key for key, row in out.items() if row["unapproved_grants"] is None),
            "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("binding", "inventory", "owner-evidence", "out"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    args = parser.parse_args()
    try:
        binding, binding_hash = source(args.binding)
        inventory, fingerprint = source(args.inventory)
        receipt = review(binding, inventory, fingerprint, args.owner_evidence, utc())
        checkpoint_once(args.out, receipt | {"binding_sha256": binding_hash})
        print(json.dumps({"receipt": str(args.out), "ready_for_source_review": receipt["ready_for_source_review"]}))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Tenant readiness stopped: {error}\n")


if __name__ == "__main__":
    main()
