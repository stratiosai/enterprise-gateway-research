"""Prepare and review the first curated API Center deployment for a reviewed MCP release."""

import argparse
from datetime import timedelta
from hashlib import sha256
import json
from pathlib import Path

from catalog import API, inventory
from catalog_release import arm_get, binding, document_hash, SHA, verify_source
from lab_cost import timestamp
from mcp_plan_review import PROVIDER, has_unknown
from receipt_signatures import bounded_file, unique_json
from scenario import az, checkpoint_once, guid, utc, verify_account

DEPLOYMENT = "Microsoft.ApiCenter/services/workspaces/apis/deployments@2024-03-01"
CREATE_HEADERS = {"If-None-Match": "*"}


def prepare(manifest, plan, release, release_sha, fetch=az):
    if document_hash(release) != release_sha:
        raise ValueError("catalog release differs from the reviewed digest")
    evidence = release["release_evidence"]
    if any(not SHA.fullmatch(evidence[key]) for key in ("handoff_sha256", "policy_publication_sha256")):
        raise ValueError("the deployment requires a guarded team publication")
    workspace, routes = binding(manifest, plan, release)
    if len(routes) != 1:
        raise ValueError("prepare only one curated deployment")
    (key, route), = routes.items()
    tenant = guid(manifest["tenant_id"])
    for subscription in sorted({guid(manifest["subscription_id"]), route["apim_subscription"]}):
        scope = {"subscription_id": subscription, "tenant_id": tenant}
        verify_account(scope, fetch(scope, "account", "show"))

    verify_source({"subscription_id": route["apim_subscription"], "tenant_id": tenant}, route, fetch)
    assets = inventory(manifest, fetch, details=True)
    matches = [asset for asset in assets if asset["key"] == key]
    if len(matches) != 1 or sorted(row["key"] for row in assets if row["key"] != key) != sorted(
        release.get("unrelated_assets", [])
    ):
        raise ValueError("catalog inventory differs from the reviewed target and unrelated assets")
    asset, = matches
    if (asset["kind"] != "mcp" or asset["owner"] != route["owner"] or asset["support"] != route["support"]
            or asset["metadata"].get("toolContractSha256") != route["tool_contract_sha256"]):
        raise ValueError("catalog asset metadata differs from the reviewed release")
    if asset["deployments"]:
        raise ValueError("this initial publication requires an asset without any existing deployment")

    asset_id = f"{workspace}/apis/{key}"
    version_id = f"{asset_id}/versions/{route['version']}"
    arm_get(manifest, f"{workspace}/environments/{route['environment']}", API, fetch)
    version = arm_get(manifest, version_id, API, fetch)
    arm_get(manifest, f"{version_id}/definitions/{route['definition']}", API, fetch)
    if version["lifecycleStage"].lower() != route["version_lifecycle"]:
        raise ValueError("existing API Center version has a different lifecycle")

    return {
        "release_sha256": release_sha, "tenant_id": tenant,
        "source_api_id": route["apim_api_id"], "source_policy_sha256": route["policy_sha256"],
        "observed_at": utc().isoformat(),
        "source_mode": "azure_control_plane" if fetch is az else "fixture",
        "terraform_inputs": {"publication": {
            "asset_id": asset_id, "name": route["deployment"], "endpoint": route["endpoint"],
            **{field: route[field] for field in ("environment", "version", "definition")},
        }},
        "publication_performed": False,
    }


def review(handoff, handoff_sha, plan, *, mocked=False):
    if document_hash(handoff) != handoff_sha or handoff["publication_performed"] is not False:
        raise ValueError("deployment handoff differs from the reviewed digest")
    if (
        plan.get("errored") or plan.get("complete") is False or plan.get("resource_drift")
        or plan.get("deferred_changes") or plan.get("action_invocations")
        or (not mocked and (plan.get("complete") is not True or handoff["source_mode"] != "azure_control_plane"))
    ):
        raise ValueError("review requires a complete Terraform plan and its matching evidence mode")
    if not mocked and not timedelta() <= utc() - timestamp(handoff["observed_at"]) <= timedelta(minutes=15):
        raise ValueError("repeat the control-plane readback before reviewing the publication plan")
    publication = handoff["terraform_inputs"]["publication"]
    expected = {
        "type": DEPLOYMENT, "name": publication["name"], "parent_id": publication["asset_id"],
        "create_headers": CREATE_HEADERS,
        "body": {"properties": {
            "title": publication["name"][:50], "state": "active",
            "environmentId": "/workspaces/default/environments/" + publication["environment"],
            "definitionId": "/workspaces/default/apis/" + publication["asset_id"].rsplit("/", 1)[1]
            + f"/versions/{publication['version']}/definitions/{publication['definition']}",
            "server": {"runtimeUri": [publication["endpoint"]]},
        }},
    }
    row, = plan["resource_changes"]
    change = row["change"]
    extra = ("identity", "sensitive_body", "create_query_parameters", "update_query_parameters")
    after = change["after"]
    unknown = change.get("after_unknown", {})
    if (
        row["mode"] != "managed" or row["type"] != "azapi_resource" or row["provider_name"] != PROVIDER
        or row["address"] != "azapi_resource.deployment" or "previous_address" in row
        or change["actions"] != ["create"] or change["before"] is not None or change.get("importing")
        or any(after.get(key) != value for key, value in expected.items())
        or any(after.get(key) for key in extra)
        or any(has_unknown(unknown.get(key)) for key in (*expected, *extra))
    ):
        raise ValueError("Terraform plan does not create only the exact reviewed deployment")
    return {
        "handoff_sha256": handoff_sha, "release_sha256": handoff["release_sha256"],
        "deployment_id": publication["asset_id"] + "/deployments/" + publication["name"],
        "source_mode": handoff["source_mode"], "mocked": mocked,
        "publication_performed": False, "runtime_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    draft = commands.add_parser("prepare")
    for key in ("binding", "promotion", "release", "out"):
        draft.add_argument(f"--{key}", required=True, type=Path)
    draft.add_argument("--reviewed-release-sha256", required=True)
    verify = commands.add_parser("review-plan")
    for key in ("handoff", "plan-json", "out"):
        verify.add_argument(f"--{key}", required=True, type=Path)
    verify.add_argument("--reviewed-handoff-sha256", required=True)
    verify.add_argument("--mocked", action="store_true")
    args = parser.parse_args()

    def load(key, limit=2 * 1024 * 1024):
        return bounded_file(getattr(args, key), limit, private=True)

    try:
        if args.command == "prepare":
            receipt = prepare(*(unique_json(load(key)) for key in ("binding", "promotion", "release")),
                              args.reviewed_release_sha256)
        else:
            plan_raw = load("plan_json", 12 * 1024 * 1024)
            receipt = review(unique_json(load("handoff")), args.reviewed_handoff_sha256, unique_json(plan_raw),
                             mocked=args.mocked) | {"terraform_plan_json_sha256": sha256(plan_raw).hexdigest()}
        checkpoint_once(args.out, receipt)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f"Catalog deployment check failed ({type(error).__name__}). Check the private release inputs.\n")
    print(json.dumps({"receipt": str(args.out), "sha256": document_hash(receipt), "publication_performed": False}))


if __name__ == "__main__":
    main()
