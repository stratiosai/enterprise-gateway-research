"""Compare approved route ownership and entitlements with a scoped inventory."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
import os
import re
import sys
from pathlib import Path

from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, utc, write_once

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



def expected_transition(before, intent, now):
    """Calculate the exact approved route and entitlement changes for one departure."""
    audit(before, now)
    required = {"departure", "route", "principal", "action", "new_owner", "expires_at"}
    if (set(intent) != required or not re.fullmatch(r"eg-[a-f0-9]{12}", intent["departure"])
            or timestamp(intent["expires_at"]) <= now):
        raise ValueError("use one approved departure and an expiry after review")
    route, principal = intent["route"], intent["principal"]
    observed = before["observed"]
    routes = {row["route"]: row for row in observed["routes"]}
    declared = {row["route"]: row for row in before["approved"]["routes"]}
    principals = {row["principal"]: row["active"] for row in observed["principals"]}
    if (route not in routes or route not in declared or not routes[route]["active"] or principal not in principals
            or routes[route]["owner"] != principal or declared[route]["owner"] != principal):
        raise ValueError("departure must target the approved current owner of one published route")
    owner = intent["new_owner"]
    transfer = intent["action"] == "transfer"
    if transfer:
        if owner == principal or principals.get(owner) is not True:
            raise ValueError("ownership transfer requires an active successor")
    elif intent["action"] != "retire" or owner is not None:
        raise ValueError("select an active successor for transfer or retire the reviewed route")

    expected = deepcopy(before)
    withdrawals = set()
    withdrawn_links = set()

    def should_withdraw(row):
        return row["route"] == route and (not transfer or row["principal"] == principal)

    for section in ("approved", "observed"):
        rows = expected[section]
        selected = next(item for item in rows["routes"] if item["route"] == route)
        if transfer:
            selected["owner"] = owner
        elif section == "observed":
            selected["active"] = False
        # Retirement withdraws every entitlement on the route. Transfer
        # preserves the route's other approved and observed principals.
        grants, links = rows["grants"], rows["group_links"]
        withdrawals.update(row["grant"] for row in grants if should_withdraw(row))
        withdrawn_links.update((row["route"], row["group"], row["principal"]) for row in links if should_withdraw(row))
        rows["grants"] = [row for row in grants if not should_withdraw(row)]
        rows["group_links"] = [row for row in links if not should_withdraw(row)]

    next(row for row in expected["observed"]["principals"] if row["principal"] == principal)["active"] = False
    expected_grants = {row["grant"]: {field: row[field] for field in sorted(GRANT_FIELDS)}
                       for row in before["approved"]["grants"]}
    actual_grants = {row["grant"]: row for row in observed["grants"]}
    if any(expected_grants[key] != actual_grants[key] for key in withdrawals & expected_grants.keys() & actual_grants.keys()):
        raise ValueError("departure grant binding differs between approval and directory evidence")
    selected_entitlements = {"grants": [actual_grants[key] if key in actual_grants else expected_grants[key]
                                        for key in sorted(withdrawals)],
                             "group_links": [{"route": key, "group": group, "principal": user}
                                             for key, group, user in sorted(withdrawn_links)]}
    return expected, selected_entitlements


def plan_departure(before, before_sha, intent, now):
    _, removals = expected_transition(before, intent, now)
    return {"scope": before["scope"], "before_sha256": before_sha, "reviewed_at": now.isoformat(),
            "intent": intent, "expected_removals": removals}


def verify_transition(before, before_sha, after, approved, now):
    reviewed_at = timestamp(approved["reviewed_at"])
    if approved != plan_departure(before, before_sha, approved["intent"], reviewed_at):
        raise ValueError("departure plan differs from the reviewed before snapshot or intent")
    expiry = timestamp(approved["intent"]["expires_at"])
    audit(after, now)
    if (before["scope"] != after["scope"] or not reviewed_at <= now
            or any(not reviewed_at <= timestamp(source["observed_at"]) < expiry
                   or source["reference"] == before["sources"][system]["reference"]
                   for system, source in after["sources"].items())):
        raise ValueError("after snapshots must be independently identified and captured within the approved window")

    expected, _ = expected_transition(before, approved["intent"], reviewed_at)

    def canonical(values):
        return sorted(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in values)

    for section in ("approved", "observed"):
        for name, rows in expected[section].items():
            if canonical(rows) != canonical(after[section][name]):
                raise ValueError(f"departure transition differs in {section} {name}")
    observed_at = max(timestamp(source["observed_at"]) for source in after["sources"].values())
    removals = {name: len(before["observed"][name]) - len(after["observed"][name])
                for name in ("grants", "group_links")}
    return {"scope": approved["scope"], "departure": approved["intent"]["departure"],
            "action": approved["intent"]["action"], "route": approved["intent"]["route"],
            "observed_removals": removals, "remaining_findings": audit(after, observed_at)["counts"],
            "transition_verified": True, "unrelated_inventory_preserved": True,
            "live_collection_performed": False, "independent_source_review_required": True}


def transition_cli(argv):
    parser = argparse.ArgumentParser(description="Plan and verify one scoped departure from private inventory files.")
    parser.add_argument("action", choices=("plan-departure", "verify-departure"))
    for key in ("before", "intent", "plan", "after", "out"):
        parser.add_argument(f"--{key}", type=Path, required=key in {"before", "out"})
    parser.add_argument("--plan-sha256")
    args = parser.parse_args(argv)

    def load(path):
        raw = bounded_file(path, 4_000_000, private=True)
        return unique_json(raw), sha256(raw).hexdigest()

    try:
        before, before_sha = load(args.before)
        now = utc()
        if args.action == "plan-departure":
            if not args.intent or any((args.plan, args.after, args.plan_sha256)):
                raise ValueError("planning requires only one before inventory and one departure intent")
            intent, _ = load(args.intent)
            checkpoint_once(args.out, plan_departure(before, before_sha, intent, now))
            print(json.dumps({"plan_sha256": sha256(args.out.read_bytes()).hexdigest()}))
        else:
            if not (args.plan and args.after and args.plan_sha256) or args.intent:
                raise ValueError("verification requires before and after inventories and the pinned plan")
            plan, plan_sha = load(args.plan)
            if plan_sha != args.plan_sha256:
                raise ValueError("departure plan does not match the reviewed digest")
            after, after_sha = load(args.after)
            result = verify_transition(before, before_sha, after, plan, now)
            checkpoint_once(args.out, result | {"plan_sha256": plan_sha, "after_sha256": after_sha,
                                                "before_sha256": before_sha})
            print(json.dumps({"receipt": str(args.out), "transition_verified": True}))
        return 0
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as error:
        parser.exit(2, f"Lifecycle departure stopped: {error}")

def main():
    os.umask(0o077)
    if sys.argv[1:2] in (["plan-departure"], ["verify-departure"]):
        return transition_cli(sys.argv[1:])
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
