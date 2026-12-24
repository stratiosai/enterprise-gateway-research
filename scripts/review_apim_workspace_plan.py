#!/usr/bin/env python3
"""Confirm that a dedicated workspace foundation plan stages exactly two empty workspaces."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re

from scenario import checkpoint_once


WORKSPACE_NAME = re.compile(r"[a-z][a-z0-9-]{1,58}[a-z0-9]")
SERVICE_ID = re.compile(
    r"/subscriptions/[a-f0-9-]{36}/resourceGroups/[a-z0-9_.()-]+"
    r"/providers/Microsoft\.ApiManagement/service/[a-z0-9-]+", re.IGNORECASE,
)


def review(plan, inputs, *, mock=False):
    service, workspaces = inputs["service_id"], inputs["workspaces"]
    if not SERVICE_ID.fullmatch(service) or len(workspaces) != 2 or any(
        not WORKSPACE_NAME.fullmatch(name) or not isinstance(display, str)
        for name, display in workspaces.items()
    ):
        raise ValueError("invalid workspace foundation inputs")
    if (
        plan.get("resource_drift") or plan.get("deferred_changes")
        or (not mock and (plan.get("complete") is not True or plan.get("errored") is not False))
    ):
        raise ValueError("workspace foundation requires a complete plan without drift")
    expected = {f'azapi_resource.workspace["{name}"]': name for name in workspaces}
    seen = set()
    for row in plan["resource_changes"]:
        address, change = row["address"], row["change"]
        if (
            row["mode"] == "data" and address == "data.azapi_resource.service"
            and row["type"] == "azapi_resource" and "previous_address" not in row
            and change["actions"] in (["no-op"], ["read"]) and not change.get("importing")
        ):
            continue
        if (
            address not in expected or address in seen or row["mode"] != "managed"
            or row["type"] != "azapi_resource" or "previous_address" in row
            or change["actions"] != ["create"] or change["before"] is not None or change.get("importing")
        ):
            raise ValueError("the plan includes an unapproved resource operation")
        name = expected[address]
        after = change["after"]
        if (
            after["name"] != name or after["parent_id"] != service
            or after["type"] != "Microsoft.ApiManagement/service/workspaces@2024-05-01"
            or after["body"] != {"properties": {
                "displayName": workspaces[name], "description": "Platform-owned isolation pilot",
            }}
        ):
            raise ValueError("a planned workspace differs from the reviewed inputs")
        seen.add(address)
    if seen != expected.keys():
        raise ValueError("the plan is missing a workspace")
    return {
        "source": "mock-terraform-test" if mock else "saved-terraform-plan",
        "workspace_creates": len(seen),
        "role_assignment_changes": 0,
        "gateway_changes": 0,
        "runtime_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--plan-json", type=Path)
    source.add_argument("--mock-events", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        input_bytes = args.inputs.read_bytes()
        source_bytes = (args.plan_json or args.mock_events).read_bytes()
        mock = args.mock_events is not None
        if mock:
            events = [json.loads(line) for line in source_bytes.splitlines()]
            matching = [row for row in events if row["type"] == "test_plan" and
                        row["@testrun"] == "stages_two_workspace_children_below_existing_service"]
            plan, = [row["test_plan"] for row in matching]
        else:
            plan = json.loads(source_bytes)
        receipt = review(plan, json.loads(input_bytes), mock=mock)
        receipt.update(inputs_sha256=sha256(input_bytes).hexdigest(), source_sha256=sha256(source_bytes).hexdigest())
        checkpoint_once(args.out, receipt)
    except (KeyError, TypeError, ValueError, OSError) as error:
        parser.exit(1, f"Workspace plan review failed ({type(error).__name__}). Check the dedicated plan and inputs.\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
