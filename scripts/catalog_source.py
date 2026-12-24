"""Prepare, review and read back one metadata-only APIM link in Azure API Center."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path
import re
from subprocess import SubprocessError

from catalog import API
from catalog_preflight import APIM, CENTER, SOURCE_API, read_arm, review as review_preflight, scoped_id, source_inventory
from catalog_release import center_ref, document_hash
from lab_cost import timestamp
from mcp_plan_review import PROVIDER, has_unknown
from receipt_signatures import bounded_file, unique_json
from scenario import az, checkpoint_once, utc, verify_account

TYPE = f"Microsoft.ApiCenter/services/workspaces/apiSources@{SOURCE_API}"
NAME = re.compile(r"[a-z][a-z0-9-]{2,62}")
ENVIRONMENT = {
    "sandbox": ("development", "design"), "development": ("development", "development"),
    "test": ("testing", "testing"), "production": ("production", "production"),
}


def workspace(link):
    return link["catalog_id"] + "/workspaces/default"


def body(link):
    return {"properties": {
        "azureApiManagementSource": {"resourceId": link["apim_id"]},
        "importSpecification": "never",
        "targetEnvironmentId": f"{workspace(link)}/environments/{link['environment']}",
        "targetLifecycleStage": link["lifecycle"],
    }}


def prepare(inventory, approval, access, request, fetch=az):
    preflight = review_preflight(inventory, approval)
    catalog = approval["center_id"]
    apim = request["apim_id"]
    name, environment = request["name"], request["environment"]
    if (
        not preflight["eligible_for_owner_review"] or approval["publication_mode"] != "restricted_sync"
        or apim.lower() not in {value.lower() for value in approval["proposed_apim_sources"]}
        or not NAME.fullmatch(name) or not NAME.fullmatch(environment)
    ):
        raise ValueError("source must match the approved restricted synchronization preflight")
    if (
        access["tenant_id"] != inventory["tenant_id"] or access["catalog_id"].lower() != catalog.lower()
        or access["apim_id"].lower() != apim.lower() or access["assignment_matches"] is not True
        or access["visible_read_without_policy_writes"] is not True
        or not timedelta() <= utc() - timestamp(access["observed_at"]) <= timedelta(hours=1)
        or access["source_mode"] != inventory["source_mode"]
        or (fetch is az and inventory["source_mode"] != "azure_control_plane")
    ):
        raise ValueError("source requires a matching recent catalog reader review")
    subs = inventory["providers"]
    catalog_sub = scoped_id(catalog, CENTER, subs)
    scoped_id(apim, APIM, subs)
    kind, lifecycle = ENVIRONMENT[approval["environment"]]
    link = {"catalog_id": catalog, "apim_id": apim, "name": name, "environment": environment, "lifecycle": lifecycle}
    environment_id = body(link)["properties"]["targetEnvironmentId"]
    source_id = f"{workspace(link)}/apiSources/{name}"
    expected_sources = inventory["centers"][catalog.lower()]["sources"]
    for row in expected_sources:
        if (
            row["id"].lower() == source_id.lower() or (row.get("apim_id") or "").lower() == apim.lower()
            or not row.get("target_environment_id")
            or center_ref(workspace(link), row["target_environment_id"]).lower() == environment_id.lower()
        ):
            raise ValueError("source name, APIM service and dedicated environment must be unoccupied")
    scope = {"tenant_id": inventory["tenant_id"], "subscription_id": catalog_sub}
    verify_account(scope, fetch(scope, "account", "show"))
    current_sources = source_inventory(scope, catalog, fetch)
    fields = ("id", "apim_id", "target_environment_id", "import_specification")
    if [[row[field] for field in fields] for row in current_sources] != [
        [row[field] for field in fields] for row in expected_sources
    ]:
        raise ValueError("source inventory changed since the catalog review")
    properties = read_arm(scope, environment_id, API, fetch)["properties"]
    if properties["kind"].lower() != kind:
        raise ValueError("target API Center environment does not match the reviewed environment kind")
    return {
        "source_id": source_id, "tenant_id": inventory["tenant_id"], "catalog_subscription": catalog_sub,
        "source_mode": inventory["source_mode"], "observed_at": utc().isoformat(),
        "preflight_sha256": document_hash(preflight), "access_sha256": document_hash(access),
        "terraform_inputs": {"link": link}, "integration_performed": False,
    }


def review_plan(handoff, approved_sha, plan, *, mocked=False):
    if (
        approved_sha != document_hash(handoff) or handoff["integration_performed"] is not False
        or plan.get("errored") or plan.get("resource_drift") or plan.get("deferred_changes")
        or plan.get("action_invocations") or plan.get("complete") is False
        or (not mocked and (plan.get("complete") is not True or handoff["source_mode"] != "azure_control_plane"
                            or not timedelta() <= utc() - timestamp(handoff["observed_at"]) <= timedelta(minutes=15)))
    ):
        raise ValueError("source planner requires an exact recent handoff and complete Terraform plan")
    link = handoff["terraform_inputs"]["link"]
    row, = plan["resource_changes"]
    change = row["change"]
    values = {
        "type": TYPE, "parent_id": workspace(link), "name": link["name"], "body": body(link),
        "create_headers": {"If-None-Match": "*"},
    }
    extras = ("identity", "sensitive_body", "create_query_parameters", "update_query_parameters")
    after = change["after"]
    unknown = change.get("after_unknown", {})
    if (
        row["address"] != "azapi_resource.source" or row["mode"] != "managed"
        or row["type"] != "azapi_resource" or row["provider_name"] != PROVIDER
        or "previous_address" in row or change["actions"] != ["create"] or change["before"] is not None
        or change.get("importing") or any(after.get(key) != expected for key, expected in values.items())
        or any(after.get(key) for key in extras)
        or any(has_unknown(unknown.get(key)) for key in (*values, *extras))
    ):
        raise ValueError("plan must only create the exact metadata-only source")
    return {
        "source_id": handoff["source_id"], "handoff_sha256": approved_sha, "mocked": mocked,
        "import_specification": "never", "integration_performed": False, "sync_convergence_verified": False,
    }


def readback(handoff, fetch=az):
    if fetch is az and handoff["source_mode"] != "azure_control_plane":
        raise ValueError("live readback requires a live source handoff")
    scope = {"tenant_id": handoff["tenant_id"], "subscription_id": handoff["catalog_subscription"]}
    verify_account(scope, fetch(scope, "account", "show"))
    link = handoff["terraform_inputs"]["link"]
    source_id = f"{workspace(link)}/apiSources/{link['name']}"
    if source_id != handoff["source_id"]:
        raise ValueError("source ID differs from the reviewed link")
    properties = read_arm(scope, source_id, SOURCE_API, fetch)["properties"]
    details = properties["azureApiManagementSource"]
    environment_id = center_ref(workspace(link), properties["targetEnvironmentId"])
    if (
        details["resourceId"].lower() != link["apim_id"].lower()
        or details.get("msiResourceId") or properties["importSpecification"] != "never"
        or environment_id.lower() != body(link)["properties"]["targetEnvironmentId"].lower()
        or properties["targetLifecycleStage"] != link["lifecycle"]
    ):
        raise ValueError("the source configuration differs from the reviewed link")
    state = properties.get("linkState") or {}
    return {
        "source_id": source_id, "link_state": state.get("state"), "link_state_updated_at": state.get("lastUpdatedOn"),
        "source_mode": "azure_control_plane" if fetch is az else "fixture",
        "configuration_verified": True, "sync_convergence_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    draft = commands.add_parser("prepare")
    for field in ("inventory", "approval", "access", "request"):
        draft.add_argument(f"--{field}", required=True, type=Path)
        draft.add_argument(f"--reviewed-{field}-sha256", required=True)
    for command in (commands.add_parser("review-plan"), commands.add_parser("readback")):
        command.add_argument("--handoff", required=True, type=Path)
        command.add_argument("--reviewed-handoff-sha256", required=True)
    commands.choices["review-plan"].add_argument("--plan-json", required=True, type=Path)
    commands.choices["review-plan"].add_argument("--mocked", action="store_true")
    for command in commands.choices.values():
        command.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()

    def reviewed(field):
        value = unique_json(bounded_file(getattr(args, field), 4 * 1024 * 1024, private=True))
        if document_hash(value) != getattr(args, f"reviewed_{field}_sha256"):
            raise ValueError("source review input differs from its reviewed digest")
        return value

    try:
        if args.command == "prepare":
            result = prepare(*(reviewed(field) for field in ("inventory", "approval", "access", "request")))
        else:
            handoff = reviewed("handoff")
            if args.command == "readback":
                result = readback(handoff)
            else:
                raw = bounded_file(args.plan_json, 12 * 1024 * 1024, private=True)
                result = review_plan(handoff, args.reviewed_handoff_sha256, unique_json(raw), mocked=args.mocked)
                result["terraform_plan_json_sha256"] = sha256(raw).hexdigest()
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, SubprocessError, TypeError, ValueError) as error:
        parser.exit(1, f"API Center source check failed ({type(error).__name__}). Check the private inputs.\n")
    print(json.dumps({"receipt": str(args.out), "sha256": document_hash(result), "sync_convergence_verified": False}))


if __name__ == "__main__":
    main()
