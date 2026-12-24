"""Review a Foundry private catalog pilot or its approved portal fallback offline."""

import argparse
import json
from pathlib import Path
import re

from catalog_preflight import CENTER
from catalog_release import APIM_ROUTE, RUNTIME_REVISION, document_hash, promotion_metadata
from incident_reconcile import reconcile
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc

PROJECT = re.compile(
    r"/subscriptions/([0-9a-f-]{36})/resourceGroups/[a-z0-9_.()-]{1,90}/providers/"
    r"Microsoft\.CognitiveServices/accounts/[a-z0-9-]{2,64}/projects/[a-z0-9-]{2,64}", re.IGNORECASE,
)
ALIAS = re.compile(r"[a-z][a-z0-9_-]{1,62}")
MODES = {"private_catalog_preview", "approved_portal_fallback"}


def prepare(promotion, release, review, preflight, target):
    assets = promotion_metadata(promotion)["assets"]
    asset = target["asset"]
    metadata = assets[asset]
    route = release["routes"][asset]
    route_id = route["apim_api_id"]
    workspace = release["workspace_id"]
    workspace_suffix = "/workspaces/default"
    center = workspace.removesuffix(workspace_suffix)
    project = target["project_id"]
    project_scope = PROJECT.fullmatch(project)
    tenant = guid(release["tenant_id"])
    link = f"{workspace}/apis/{asset}/deployments/{route['deployment']}"
    mode = target["mode"]
    matches = [row for row in review["verified"] if row["key"] == asset]
    if (
        release["promotion_sha256"] != document_hash(promotion) or document_hash(release) != review["release_sha256"]
        or review["workspace"].lower() != workspace.lower() or review["run"] != release["run"]
        or not workspace.endswith(workspace_suffix) or not CENTER.fullmatch(center)
        or preflight["center_id"].lower() != center.lower() or preflight["eligible_for_owner_review"] is not True
        or preflight["publication_mode"] != "curated" or guid(preflight["tenant_id"]) != tenant
        or preflight["occupied_sources"] != 0 or preflight["projected_sources"] != 0
        or len(matches) != 1 or not APIM_ROUTE.fullmatch(route_id) or not project_scope
        or guid(project_scope[1]) != guid(target["project_subscription_id"]) or guid(target["tenant_id"]) != tenant
        or not target["owner_review_ref"] or not ALIAS.fullmatch(target["connection_name"])
        or not ALIAS.fullmatch(target["server_label"]) or mode not in MODES
        or target["approval_mode"] not in {"always", "never"}
    ):
        raise ValueError("pilot must bind the exact curated release, tenant and approved Foundry project")
    row, = matches
    if (
        row["deployment"].lower() != link.lower() or row["source_api"].lower() != route_id.lower()
        or row["policy_sha256"] != route["policy_sha256"] or row["source_revision"] != route["apim_revision"]
        or row["tool_contract_sha256"] != metadata["tool_contract_sha256"]
        or not RUNTIME_REVISION.fullmatch(route.get("runtime_policy_revision", ""))
        or row.get("runtime_policy_revision") != route["runtime_policy_revision"]
        or review["observation_source_mode"] != preflight["source_mode"]
        or preflight["source_mode"] not in {"fixture", "azure_control_plane"}
    ):
        raise ValueError("catalog review and approved preflight do not prove the same evidence lane and exact release")
    if mode == "private_catalog_preview" and target["preview_approved"] is not True:
        raise ValueError("Foundry owner must approve the preview before using it")
    if mode == "approved_portal_fallback" and not target.get("preview_deferral_ref"):
        raise ValueError("fallback needs a documented preview deferral")
    mcp, = (item for item in promotion["routes"] if f"{promotion['service']}-{item['name']}" == asset)
    authorization = mcp["authorization"]
    tool = target["allowed_tool"]
    if (
        authorization["mode"] != "delegated" or guid(authorization["tenant"]) != tenant
        or guid(target["oauth_client_id"]) not in {guid(value) for value in authorization["clients"]}
        or tool not in {item["name"] for item in mcp["tools"] if item["effect"] == "read"}
        or target["excluded_asset"] == asset or not ALIAS.fullmatch(target["excluded_asset"])
    ):
        raise ValueError("select a reviewed read-only tool and its approved delegated client")
    return {
        "release_sha256": document_hash(release), "review_sha256": document_hash(review),
        "preflight_sha256": document_hash(preflight), "target_sha256": document_hash(target),
        "tenant_id": tenant, "run": release["run"], "project_id": project, "center_id": center,
        "asset": asset, "excluded_asset": target["excluded_asset"], "deployment_id": link,
        "version": route["version"], "definition": route["definition"], "endpoint": metadata["endpoint"],
        "apim_api_id": route_id, "runtime_policy_revision": route["runtime_policy_revision"],
        "developer_id": guid(target["developer_id"]),
        "oauth_client_id": guid(target["oauth_client_id"]), "audience": guid(authorization["audience"]),
        "scope": authorization["claim"], "source_mode": preflight["source_mode"],
        "mode": mode, "catalog_observed_at": review["observed_at"],
        "preview_deferral_ref": target.get("preview_deferral_ref") if mode == "approved_portal_fallback" else None,
        "tool_configuration": {
            "type": "mcp", "server_label": target["server_label"], "server_url": metadata["endpoint"],
            "project_connection_id": target["connection_name"], "allowed_tools": [tool],
            "require_approval": target["approval_mode"],
        },
        "publication_performed": False,
    }


def verify(pilot, packet, now):
    if (
        packet["pilot_sha256"] != document_hash(pilot) or packet["source_mode"] != pilot["source_mode"]
        or packet["mode"] != pilot["mode"] or pilot["publication_performed"] is not False
    ):
        raise ValueError("Foundry observations differ from the approved pilot")
    discovery = packet["discovery"]
    projected = {field: discovery[field] for field in ("project_id", "center_id", "asset", "deployment_id", "version", "definition", "endpoint")}
    if (
        projected != {field: pilot[field] for field in projected}
        or guid(discovery["developer_id"]) != pilot["developer_id"]
        or discovery["excluded_asset"] != pilot["excluded_asset"] or discovery["excluded_asset_visible"] is not False
        or discovery["surface"] != ("foundry_tools" if pilot["mode"] == "private_catalog_preview" else "api_center_portal")
    ):
        raise ValueError("tool discovery differs from the approved curated asset or exposed the exclusion control")

    excluded = packet["excluded_asset_witness"]
    if (
        excluded["asset"] != pilot["excluded_asset"] or excluded["exists"] is not True
        or not CENTER.fullmatch(excluded["center_id"]) or excluded["center_id"].lower() == pilot["center_id"].lower()
        or not timestamp(pilot["catalog_observed_at"]) <= timestamp(excluded["observed_at"]) <= timestamp(discovery["observed_at"])
    ):
        raise ValueError("excluded asset needs a positive witness in a separate catalog")

    connection = packet["connection"]
    expected_tool = pilot["tool_configuration"]
    if (
        connection["tool_configuration"] != expected_tool or connection["project_id"] != pilot["project_id"]
        or connection["auth_mode"] != "delegated" or guid(connection["oauth_client_id"]) != pilot["oauth_client_id"]
        or guid(connection["audience"]) != pilot["audience"] or connection["scope"] != pilot["scope"]
        or connection["target"] != pilot["endpoint"]
        or expected_tool["server_url"] != pilot["endpoint"] or len(expected_tool["allowed_tools"]) != 1
    ):
        raise ValueError("Foundry connection differs from the reviewed route, tool or delegated identity")

    native, binding, runtime = (packet[key] for key in ("native", "incident_binding", "incident_packet"))
    attempt, = binding["attempts"]
    client, = runtime["client"]
    gateway, = runtime["gateway"]
    record, = runtime["backend"]
    case = guid(native["case_ref"])
    if (
        native["call_type"] != "mcp_call" or native["status"] != "completed"
        or not native["response_id"] or not native["tool_call_id"]
        or native["tool"] != expected_tool["allowed_tools"][0] or native["server_label"] != expected_tool["server_label"]
        or native["project_id"] != pilot["project_id"] or guid(native["developer_id"]) != pilot["developer_id"]
        or guid(attempt["case_ref"]) != case or attempt["expected"] != "read_result"
        or guid(attempt["actor_id"]) != pilot["developer_id"] or guid(attempt["client_id"]) != pilot["oauth_client_id"]
        or attempt["tool"] != native["tool"] or binding["run"] != pilot["run"]
        or attempt["policy_revision"] != pilot["runtime_policy_revision"]
        or guid(binding["tenant_id"]) != pilot["tenant_id"] or binding["release_sha256"] != pilot["release_sha256"]
        or binding["observation_source_mode"] != pilot["source_mode"] or client["endpoint"] != pilot["endpoint"]
        or client["credential_class"] != "runtime_granted"
        or not timestamp(pilot["catalog_observed_at"]) <= timestamp(discovery["observed_at"])
        <= timestamp(connection["observed_at"]) <= timestamp(client["sent_utc"]) <= timestamp(gateway["utc"])
        <= timestamp(record["utc"]) <= timestamp(client["utc"]) <= timestamp(native["finished_at"]) <= now
    ):
        raise ValueError("native Foundry call did not join the approved caller, endpoint and runtime timeline")
    sources = [row["source_ref"] for row in (discovery, excluded, connection, native, client, gateway, record)]
    if len(set(sources)) != 7 or any(not isinstance(ref, str) or not ref.strip() for ref in sources):
        raise ValueError("catalog, connection, Foundry, APIM and backend records must be independent")
    result = reconcile(binding, runtime, approved_source_api=pilot["apim_api_id"])
    if not result["reconciled"]:
        raise ValueError("runtime evidence did not reconcile as one allowed Foundry tool call and backend read")
    return {
        "pilot_sha256": document_hash(pilot), "source_mode": pilot["source_mode"], "mode": pilot["mode"],
        "preview_discovery_evidence_matched": pilot["mode"] == "private_catalog_preview",
        "preview_live_verified": False, "catalog_asset": pilot["asset"], "catalog_version": pilot["version"],
        "approved_endpoint": pilot["endpoint"], "excluded_asset_visible": False,
        "gateway_request_id": guid(gateway["request_id"]), "backend_calls": 1,
        "azure_collection_performed": False, "independent_source_review_required": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("prepare", "verify"))
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--reviewed-inputs-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        inputs = unique_json(bounded_file(args.inputs, 8 * 1024 * 1024, private=True))
        if document_hash(inputs) != args.reviewed_inputs_sha256:
            raise ValueError("Foundry pilot inputs differ from the approved digest")
        result = prepare(**inputs) if args.command == "prepare" else verify(**inputs, now=utc())
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Foundry catalog review failed ({type(error).__name__}). Check the private pilot inputs.\n")
    print(json.dumps({"receipt": str(args.out), "sha256": document_hash(result), "azure_collection_performed": False}))


if __name__ == "__main__":
    main()
