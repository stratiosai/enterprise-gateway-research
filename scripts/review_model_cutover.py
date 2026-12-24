#!/usr/bin/env python3
"""Verify a state-only model-router cutover against a private, reviewed baseline."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from scenario import checkpoint_once, guid


MODEL_CHILDREN = {
    "api": "azurerm_api_management_api",
    "chat-completions": "azurerm_api_management_api_operation",
    "responses": "azurerm_api_management_api_operation",
    "diagnostic": "azapi_resource",
    "policy": "azurerm_api_management_api_policy",
}
ROLE_ADDRESS = 'azuread_application_app_role.gateway-endpoint["model-router-model"]'


class CutoverRejected(ValueError):
    """A failed cutover check with a message safe to expose."""


def review(plan, baseline):
    if (
        plan.get("format_version", "").partition(".")[0] != "1"
        or plan.get("complete") is not True
        or plan.get("errored") is not False
        or plan.get("resource_drift")
        or plan.get("deferred_changes")
    ):
        raise CutoverRejected("the Terraform plan must be complete, error-free and have no resource drift")

    module = baseline["destination_module"]
    if module != 'module.gateway_model["model-router-model"]':
        raise CutoverRejected("unexpected model module destination")
    children = baseline["children"]
    if set(children) != MODEL_CHILDREN.keys():
        raise CutoverRejected("pin the API, both operations, diagnostic and policy in the baseline")
    role = baseline["role"]
    role_id = guid(role["role_id"])
    app_id = "/applications/" + guid(role["application_object_id"])
    role_provider_id = f"{app_id}/appRoles/{role_id}"
    if role.get("value") != "model.router.access":
        raise CutoverRejected("unexpected model router app role value")
    identities = {
        f"{module}.{kind}.{name}": (kind, children[name])
        for name, kind in MODEL_CHILDREN.items()
    }
    identities[ROLE_ADDRESS] = ("azuread_application_app_role", {
        "id": role_provider_id, "source": ROLE_ADDRESS,
    })
    expected_sources = {
        f"module.model-router-model.{kind}.{name}" for name, kind in MODEL_CHILDREN.items()
    }
    actual_sources = {item["source"] for address, (_, item) in identities.items() if address != ROLE_ADDRESS}
    if actual_sources != expected_sources:
        raise CutoverRejected("the baseline must use the current explicit model-router module")
    if any(not isinstance(item["id"], str) or not item["id"] for _, item in identities.values()):
        raise CutoverRejected("baseline must pin every existing provider ID")

    seen = set()
    verified = set()
    for row in plan["resource_changes"]:
        address = row["address"]
        change = row["change"]
        if address in seen:
            raise CutoverRejected("the Terraform plan contains a duplicate resource address")
        seen.add(address)
        source = row.get("previous_address", address)
        if row["mode"] == "data" and address not in identities and source == address:
            if change["actions"] in (["no-op"], ["read"]) and not change.get("importing"):
                continue
        if (
            row["mode"] != "managed"
            or change["actions"] != ["no-op"]
            or change.get("importing")
            or change["before"] != change["after"]
            or "deposed" in row
        ):
            raise CutoverRejected("the cutover plan includes an operation other than a state-only move")
        if address not in identities:
            if source != address:
                raise CutoverRejected("the plan moves a resource outside the reviewed model cutover")
            continue
        kind, expected = identities[address]
        before = change["before"]
        current_source = address.replace(module, "module.model-router-model", 1)
        if (
            row["type"] != kind or source != expected["source"] or source != current_source
            or before.get("id") != expected["id"]
        ):
            raise CutoverRejected("a cutover resource does not match its reviewed source or provider ID")
        if address == ROLE_ADDRESS and (
            before.get("role_id") != role_id or before.get("application_id") != app_id
            or before.get("value") != role["value"]
        ):
            raise CutoverRejected("the imported role does not match the existing application role")
        verified.add(address)

    if verified != identities.keys() or seen & expected_sources or any(
        change["actions"] != ["no-op"] for change in plan.get("output_changes", {}).values()
    ):
        raise CutoverRejected("a required cutover resource is missing or Terraform outputs changed")

    return {
        "schema_version": 1,
        "verified_resources": len(verified),
        "verified_state_moves": sum(address != item["source"] for address, (_, item) in identities.items()),
        "resource_changes_planned": False,
        "permission_changes_planned": False,
        "runtime_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan-json", required=True, type=Path)
    parser.add_argument("--baseline", required=True, type=Path)
    parser.add_argument("--reviewed-plan-sha256", required=True)
    parser.add_argument("--reviewed-baseline-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        plan_bytes = args.plan_json.read_bytes()
        baseline_bytes = args.baseline.read_bytes()
        plan_sha = sha256(plan_bytes).hexdigest()
        baseline_sha = sha256(baseline_bytes).hexdigest()
        if (plan_sha, baseline_sha) != (args.reviewed_plan_sha256, args.reviewed_baseline_sha256):
            raise CutoverRejected("input bytes differ from the reviewed plan or baseline")
        receipt = review(json.loads(plan_bytes), json.loads(baseline_bytes))
        receipt.update(plan_sha256=plan_sha, baseline_sha256=baseline_sha)
        checkpoint_once(args.out, receipt)
    except CutoverRejected as error:
        parser.exit(1, f"Model cutover review failed. {error}\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f"Model cutover review failed ({type(error).__name__}). Check the private inputs.\n")
    print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    main()
