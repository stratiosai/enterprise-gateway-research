"""Compare approved route ownership and entitlements with a scoped inventory."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path

from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import utc, write_once

SOURCE_FIELDS = {"directory", "gateway"}
ROUTE_FIELDS = {"route", "owner"}
GRANT_FIELDS = {"grant", "route", "principal", "client", "permission"}
GROUP_FIELDS = {"route", "group", "principal"}


def inventory(rows, fields, keys):
    if not isinstance(rows, list):
        raise ValueError("inventory entries must be arrays")
    indexed = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != fields:
            raise ValueError(f"inventory entry requires {', '.join(sorted(fields))}")
        for name in fields - {"active"}:
            value = row[name]
            if not isinstance(value, str) or not value.strip() or value.strip() != value:
                raise ValueError(f"invalid inventory field {name}")
        if "active" in fields and type(row["active"]) is not bool:
            raise ValueError("inventory active flag must be boolean")
        key = tuple(row[field] for field in keys)
        if key in indexed:
            raise ValueError(f"duplicate inventory key {key}")
        indexed[key] = row
    return indexed


def audit(document, now):
    if set(document) != {"schema_version", "scope", "sources", "approved", "observed"} or document["schema_version"] != 1:
        raise ValueError("expected a version 1 route lifecycle inventory")
    if not isinstance(document["scope"], str) or not document["scope"].strip():
        raise ValueError("inventory scope is required")
    sources = document["sources"]
    if set(sources) != SOURCE_FIELDS:
        raise ValueError("directory and gateway source evidence are both required")
    for source in sources.values():
        if (set(source) != {"reference", "observed_at", "complete"} or source["complete"] is not True
                or not isinstance(source["reference"], str) or not source["reference"].strip()
                or timestamp(source["observed_at"]) > now):
            raise ValueError("evidence must identify both complete, timestamped source inventories")
    approved, observed = document["approved"], document["observed"]
    if set(approved) != {"routes", "grants", "group_links"} or set(observed) != set(approved) | {"principals"}:
        raise ValueError("inventory requires exact route, grant, group and principal sections")

    routes = inventory(approved["routes"], ROUTE_FIELDS, ("route",))
    route_names = {row["route"] for row in routes.values()}
    observed_routes = inventory(observed["routes"], ROUTE_FIELDS | {"active"}, ("route",))
    principals = inventory(observed["principals"], {"principal", "active"}, ("principal",))
    approval_fields = {"expires_at", "sponsor"}
    grants = inventory(approved["grants"], GRANT_FIELDS | approval_fields, ("grant",))
    observed_grants = inventory(observed["grants"], GRANT_FIELDS, ("grant",))
    group_key = ("route", "group", "principal")
    groups = inventory(approved["group_links"], GROUP_FIELDS | approval_fields, group_key)
    observed_groups = inventory(observed["group_links"], GROUP_FIELDS, group_key)

    for row in (*grants.values(), *groups.values()):
        if row["route"] not in route_names:
            raise ValueError("approved entitlements must refer to declared routes")
        timestamp(row["expires_at"])

    def active(principal):
        return principals.get((principal,), {}).get("active", False)

    orphans = []
    for key, row in sorted(observed_routes.items()):
        if not row["active"]:
            continue
        declared = routes.get(key)
        if declared is None:
            reason = "route_undeclared"
        elif row["owner"] != declared["owner"]:
            reason = "owner_binding_mismatch"
        elif not active(row["owner"]):
            reason = "owner_missing_or_inactive"
        else:
            continue
        orphans.append({"route": row["route"], "owner": row["owner"], "reason": reason})

    def stale(expected, actual, fields):
        result = []
        for key, row in sorted(actual.items()):
            approved_row = expected.get(key)
            if approved_row is None:
                reason = "unapproved"
            elif any(row[name] != approved_row[name] for name in fields):
                reason = "binding_mismatch"
            elif not observed_routes.get((row["route"],), {}).get("active"):
                reason = "route_inactive_or_missing"
            elif not active(row["principal"]):
                reason = "principal_missing_or_inactive"
            elif "group" in row and not active(row["group"]):
                reason = "group_missing_or_inactive"
            elif not active(approved_row["sponsor"]):
                reason = "sponsor_missing_or_inactive"
            elif timestamp(approved_row["expires_at"]) <= now:
                reason = "approval_expired"
            else:
                continue
            result.append(row | {"reason": reason})
        return result

    stale_grants = stale(grants, observed_grants, GRANT_FIELDS)
    stale_groups = stale(groups, observed_groups, GROUP_FIELDS)
    return {
        "scope": document["scope"], "assessed_at": now.isoformat(), "sources": sources,
        "counts": {"orphaned_routes": len(orphans), "stale_grants": len(stale_grants),
                   "stale_group_links": len(stale_groups)},
        "orphaned_routes": orphans, "stale_grants": stale_grants, "stale_group_links": stale_groups,
    }


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        payload = bounded_file(args.inventory, 4_000_000)
        report = audit(unique_json(payload), utc())
        write_once(args.out, report | {"inventory_sha256": sha256(payload).hexdigest()})
        print(json.dumps(report["counts"]))
        return 1 if any(report["counts"].values()) else 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Lifecycle inventory failed: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
