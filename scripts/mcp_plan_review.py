"""Check a saved Terraform plan against a reviewed native MCP handoff."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path

from catalog_release import APIM_API, document_hash
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once

PROVIDER = "registry.terraform.io/azure/azapi"
RESOURCE_TYPE = f"Microsoft.ApiManagement/service/apis@{APIM_API}"


def has_unknown(value):
    if isinstance(value, dict):
        return any(has_unknown(field) for field in value.values())
    if isinstance(value, list):
        return any(has_unknown(field) for field in value)
    return value is True


def review(handoff, handoff_sha, plan, *, submission_review_sha=None):
    if document_hash(handoff) != handoff_sha or handoff.get("deployment_performed") is not False:
        raise ValueError("the MCP handoff differs from the reviewed artifact")
    if (submission_review_sha is not None
            and handoff.get("team_submission_review", {}).get("receipt_sha256") != submission_review_sha):
        raise ValueError("the MCP handoff does not carry the approved team submission receipt")
    if (plan.get("errored") or plan.get("complete") is False or plan.get("deferred_changes")
            or plan.get("action_invocations")):
        raise ValueError("the Terraform plan is incomplete or contains deferred work or actions")

    inputs = handoff["terraform_inputs"]
    gateway = inputs["gateway_id"].lower()
    route = inputs["route"]
    if handoff["apim_api_id"].lower() != f"{gateway}/apis/{route['name']}":
        raise ValueError("the handoff target does not match its Terraform inputs")
    expected_body = {"properties": {
        "type": "mcp", "path": route["path"], "displayName": route["display_name"],
        "protocols": ["https"], "backendId": route["backend"], "subscriptionRequired": False,
        "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}},
    }}

    matched = []
    for row in plan["resource_changes"]:
        change = row["change"]
        actions = change["actions"]
        after = change.get("after") or {}
        if row["mode"] == "data" and actions in (["read"], ["no-op"]):
            continue
        selected = (row["mode"] == "managed" and row["type"] == "azapi_resource"
                    and row["provider_name"] == PROVIDER and after.get("type") == RESOURCE_TYPE
                    and (after.get("parent_id") or "").lower() == gateway
                    and after.get("name") == route["name"])
        if not selected and row["mode"] == "managed" and actions == ["no-op"] and not row.get("previous_address"):
            continue
        if not selected or actions not in (["create"], ["update"], ["no-op"]):
            raise ValueError("the Terraform plan changes resources outside the selected MCP route or replaces it")
        unknown = change.get("after_unknown", {})
        request_fields = ("body", "sensitive_body", "create_query_parameters", "update_query_parameters")
        if (after.get("body") != expected_body or any(after.get(field) for field in request_fields[1:])
                or any(has_unknown(unknown.get(field)) for field in request_fields)):
            raise ValueError("the Terraform route body differs from the reviewed MCP handoff")
        if actions != ["create"]:
            before = change.get("before") or {}
            if ((before.get("parent_id") or "").lower() != gateway or before.get("name") != route["name"]
                    or before.get("type") != RESOURCE_TYPE):
                raise ValueError("the in-place change starts from a different APIM resource")
        matched.append({"address": row["address"], "action": actions[0]})

    if len(matched) != 1:
        raise ValueError("the Terraform plan must contain exactly one reviewed MCP route")
    verdict = {"handoff_sha256": handoff_sha, "apim_api_id": handoff["apim_api_id"],
               "terraform_route": matched[0], "policy_deployment_verified": False}
    if "team_submission_review" in handoff:
        verdict["team_submission_review"] = handoff["team_submission_review"]
    return verdict


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--handoff", type=Path, required=True)
    parser.add_argument("--reviewed-handoff-sha256", required=True)
    parser.add_argument("--reviewed-submission-review-sha256")
    parser.add_argument("--plan-json", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        handoff = unique_json(bounded_file(args.handoff, 512 * 1024))
        plan_bytes = bounded_file(args.plan_json, 16 * 1024 * 1024)
        verdict = review(handoff, args.reviewed_handoff_sha256, unique_json(plan_bytes),
                         submission_review_sha=args.reviewed_submission_review_sha256)
        checkpoint_once(args.out, verdict | {"terraform_plan_json_sha256": sha256(plan_bytes).hexdigest()})
        print(json.dumps({"receipt": str(args.out), "action": verdict["terraform_route"]["action"]}))
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"MCP plan review stopped: {error}\n")


if __name__ == "__main__":
    main()
