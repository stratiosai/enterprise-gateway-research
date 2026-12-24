"""Check a saved platform Terraform plan against a reviewed additive change scope."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once


class PlanRejected(ValueError):
    """A plan failed a check whose explanation is safe to publish."""


def review(plan, scope):
    if (set(scope) != {"environment", "protected", "changes"} or scope["environment"] not in {"SCR", "DEV", "QA", "PROD"}
            or not isinstance(scope["protected"], dict) or not scope["protected"]
            or not isinstance(scope["changes"], dict) or not scope["changes"]):
        raise PlanRejected("expected a target environment, protected inventory and reviewed changes")
    protected, changes = scope["protected"], scope["changes"]
    if (protected.keys() & changes.keys() or any(action not in ("create", "update") for action in changes.values())
            or any(not isinstance(resource_id, str) or not resource_id for resource_id in protected.values())):
        raise PlanRejected("reviewed actions or protected identities are invalid")
    if (not re.fullmatch(r"1\.\d+", plan["format_version"]) or plan.get("errored") is not False
            or plan.get("complete") is False or plan.get("applyable") is False
            or any(plan.get(field) for field in ("resource_drift", "deferred_changes", "action_invocations"))):
        raise PlanRejected("plan is incomplete, incompatible, or includes drift or action invocations")

    observed = set()
    observed_changes = {}
    for row in plan["resource_changes"]:
        address, change = row["address"], row["change"]
        actions = change["actions"]
        if (address in observed or any(field in row for field in ("previous_address", "deposed"))
                or "importing" in change or "generated_config" in change):
            raise PlanRejected("plan includes duplicate addresses, state moves, deposed instances or imports")
        observed.add(address)
        if row["mode"] == "data" and actions in (["read"], ["no-op"]) and address not in protected and address not in changes:
            continue
        if row["mode"] != "managed":
            raise PlanRejected("plan includes an unsupported resource mode or data change")
        if address in protected:
            expected_id = protected[address]
            before, after = (change.get(field) or {} for field in ("before", "after"))
            if (actions != ["no-op"] or before.get("id") != expected_id or after.get("id") != expected_id
                    or (change.get("after_unknown") or {}).get("id")):
                raise PlanRejected("a protected managed instance would change or has a different identity")
        elif actions != ["no-op"]:
            if address not in changes or actions != [changes[address]]:
                raise PlanRejected("plan contains an unreviewed action, deletion or replacement")
            observed_changes[address] = actions[0]
    if not protected.keys() <= observed or observed_changes != changes:
        raise PlanRejected("plan is missing protected instances or reviewed changes")
    return {"environment": scope["environment"], "protected_count": len(protected),
            "create_count": sum(action == "create" for action in observed_changes.values()),
            "update_count": sum(action == "update" for action in observed_changes.values())}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("plan-json", "scope", "out"):
        parser.add_argument(f"--{option}", required=True, type=Path)
    for option in ("plan", "scope"):
        parser.add_argument(f"--reviewed-{option}-sha256", required=True)
    args = parser.parse_args()
    try:
        plan = bounded_file(args.plan_json, 64 * 1024 * 1024, private=True)
        scope = bounded_file(args.scope, 256 * 1024, private=True)
        plan_sha, scope_sha = sha256(plan).hexdigest(), sha256(scope).hexdigest()
        if (plan_sha, scope_sha) != (args.reviewed_plan_sha256, args.reviewed_scope_sha256):
            raise PlanRejected("inputs do not match the independently reviewed digests")
        verdict = review(unique_json(plan), unique_json(scope))
        checkpoint_once(args.out, verdict | {"plan_json_sha256": plan_sha, "scope_sha256": scope_sha})
    except PlanRejected as error:
        parser.exit(2, f"Platform plan review refused: {error}.\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        parser.exit(2, "Platform plan review refused. Check the private inputs, reviewed digests and change scope.\n")
    print(json.dumps(verdict))


if __name__ == "__main__":
    main()
