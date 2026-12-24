"""Render and review a staged HTTP APIM API with a deny policy before its operations."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import re

from catalog_release import APIM_ROUTE, document_hash
from guard_policy import block, check_inheritance, policy
from mcp_plan_review import PROVIDER, has_unknown
from model_policy import generate as model_policy
from receipt_signatures import bounded_file, unique_json
from scenario import ROOT, checkpoint_once, guid

API = "Microsoft.ApiManagement/service/apis@2024-05-01"
POLICY = "Microsoft.ApiManagement/service/apis/policies@2024-05-01"
OPERATION = "Microsoft.ApiManagement/service/apis/operations@2024-05-01"
HOLD = ROOT / "infra/modules/http-api/staged-policy.xml"


def render(manifest, registry, promotion, promotion_sha, route_name, policy_bytes=None, *, kind="api"):
    if (document_hash(promotion) != promotion_sha or promotion["manifest_sha256"] != document_hash(manifest)
            or promotion["review_registry_sha256"] != document_hash(registry)):
        raise ValueError("HTTP handoff requires the reviewed promotion and registry")
    if kind not in {"api", "model"}:
        raise ValueError("select a supported staged HTTP route kind")
    matches = [route for route in manifest["routes"] if route["name"] == route_name and route["kind"] == kind]
    if len(matches) != 1 or not matches[0].get("operations") or matches[0]["path"] == "/":
        raise ValueError("select one reviewed route with explicit HTTP operations and a non-root prefix")
    route, = matches
    environment, service = manifest["environment"], manifest["service"]
    gateway = registry["hosts"][route["host"]]["apim_by_environment"][environment]
    registry_section = "model_api" if kind == "model" else "http_api"
    binding = registry[registry_section][environment][service][route_name]
    api_id = f"{gateway}/apis/{binding['api_name']}"
    target = APIM_ROUTE.fullmatch(api_id)
    if not target or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", binding["api_name"]):
        raise ValueError("HTTP handoff requires an exact APIM gateway and API name")
    guid(target[1].lower())
    origin = registry["backends"][route["backend"]]["https_by_gateway"][gateway.lower()]
    url = urlsplit(origin)
    if (not re.fullmatch(r"https://[a-z0-9.-]+(?::[0-9]+)?(?:/[A-Za-z0-9_./-]*)?", origin)
            or not url.hostname or url.port == 0 or {"..", "."}.intersection(url.path.split("/"))):
        raise ValueError("HTTP backend requires a reviewed HTTPS origin and unambiguous base path")
    model = {}
    if kind == "model":
        if policy_bytes is not None or len(route["operations"]) != 1 or (
            route["operations"][0]["method"], route["operations"][0]["path"]
        ) != ("POST", "/chat/completions"):
            raise ValueError("model route requires the platform policy and exact POST /chat/completions operation")
        model = {"model_backend": binding["model_backend"]}
        xml = model_policy(route["authorization"], model["model_backend"], origin)
        policy_sha = sha256(xml.encode()).hexdigest()
    else:
        if policy_bytes is None or sha256(policy_bytes).hexdigest() != binding["policy_sha256"]:
            raise ValueError("HTTP release policy differs from the reviewed bytes")
        xml = policy_bytes.decode("utf-8")
        policy_sha = binding["policy_sha256"]
    document = policy(xml)
    check_inheritance(document)
    if any(block(node) for node in document.iter("return-response")):
        raise ValueError("team policy cannot own a gateway security block")
    asset = f"{service}-{route_name}"
    title = binding["catalog_title"]
    if not 3 <= len(asset) <= 90 or not 1 <= len(title.strip()) <= 50:
        raise ValueError("HTTP catalog asset requires a reviewed title and valid name")
    endpoint = f"https://{route['host']}{route['path']}"
    operations = {item["name"]: {"method": item["method"], "path": item["path"]} for item in route["operations"]}
    post_release = ["approved_caller_allowed", "wrong_audience_refused"]
    if model:
        post_release += ["bound_backend_and_deployment_verified", "managed_identity_role_verified",
                         "caller_backend_credentials_absent", "non_streaming_and_no_data_sources",
                         "effective_model_quota_verified"]
    return {
        "promotion_sha256": promotion_sha, "apim_api_id": api_id,
        "scope": {"service": service, "owner": manifest["owner"], "environment": environment,
                  "tenant": route["authorization"]["tenant"], "gateway": manifest["gateway"]},
        "authorization": route["authorization"],
        "terraform_inputs": {"gateway_id": gateway, "route": {"name": binding["api_name"],
                             "path": route["path"][1:], "display_name": title, "service_url": origin},
                             "operations": operations},
        "policy_sha256": policy_sha, "policy_xml": xml,
        "staged_policy_sha256": sha256(HOLD.read_bytes()).hexdigest(),
        "catalog": {asset: {"kind": "rest", "title": title, "endpoint": endpoint,
                            "owner": manifest["owner"], "support": manifest["support_queue"],
                            "publish_after_runtime_verification": True}},
        "validation_cases": [{"method": item["method"], "endpoint": endpoint + item["path"],
                              "staged_http_status": 403, "staged_backend_calls": 0,
                              "post_release_checks": post_release}
                             for item in operations.values()],
        "deployment_performed": False,
    } | model


def review(handoff, handoff_sha, plan):
    hold = HOLD.read_bytes()
    if (document_hash(handoff) != handoff_sha or handoff["deployment_performed"] is not False
            or handoff["staged_policy_sha256"] != sha256(hold).hexdigest()
            or handoff["policy_sha256"] != sha256(handoff["policy_xml"].encode()).hexdigest()):
        raise ValueError("staged HTTP handoff or policy differs from the reviewed digest")
    if (plan.get("errored") or plan.get("complete") is False or plan.get("deferred_changes")
            or plan.get("action_invocations")):
        raise ValueError("staged HTTP Terraform plan is incomplete or contains deferred work or actions")
    inputs = handoff["terraform_inputs"]
    gateway, route, operations = (inputs[key] for key in ("gateway_id", "route", "operations"))
    model = handoff.get("model_backend")
    if model is not None and (list(operations.values()) != [{"method": "POST", "path": "/chat/completions"}]
            or handoff["policy_xml"] != model_policy(handoff["authorization"], model, route["service_url"])):
        raise ValueError("model handoff differs from the generated deployment and managed-identity policy")
    api_id = f"{gateway}/apis/{route['name']}"
    if api_id.lower() != handoff["apim_api_id"].lower() or not operations:
        raise ValueError("staged HTTP inputs name a different API or contain no operations")
    expected = {
        (API, gateway.lower(), route["name"]): {"type": "http", "path": route["path"],
                                                "displayName": route["display_name"], "protocols": ["https"],
                                                "serviceUrl": route["service_url"], "subscriptionRequired": False},
        (POLICY, api_id.lower(), "policy"): {"format": "rawxml", "value": hold.decode()},
    }
    expected.update({(OPERATION, api_id.lower(), name): {"displayName": name, "method": item["method"],
                                                       "urlTemplate": item["path"]}
                     for name, item in operations.items()})
    verified = {}
    for row in plan["resource_changes"]:
        change = row["change"]
        after = change.get("after") or {}
        actions = change["actions"]
        key = (after.get("type"), (after.get("parent_id") or "").lower(), after.get("name"))
        if key not in expected and (row["mode"] == "data" and actions in (["read"], ["no-op"])
                or row["mode"] == "managed" and actions == ["no-op"] and not row.get("previous_address")):
            continue
        if (key not in expected or key in verified or row["mode"] != "managed" or row["type"] != "azapi_resource"
                or row["provider_name"] != PROVIDER or actions != ["create"] or row.get("previous_address")):
            raise ValueError("plan must only create the exact staged API, deny policy and approved operations")
        extra_fields = ("identity", "sensitive_body", "create_query_parameters", "update_query_parameters")
        if (after.get("body") != {"properties": expected[key]} or any(after.get(field) for field in extra_fields)
                or any(has_unknown(change.get("after_unknown", {}).get(field))
                       for field in ("body", "name", "parent_id", "type", *extra_fields))):
            raise ValueError("staged HTTP plan changes the approved request body, identity or parent")
        verified[key] = row["address"]
    if verified.keys() != expected.keys():
        raise ValueError("staged HTTP plan is missing the API, deny policy or an approved operation")
    result = {"handoff_sha256": handoff_sha, "apim_api_id": api_id, "operations_verified": len(operations),
              "staged_resources": sorted(verified.values()), "staged_policy_sha256": handoff["staged_policy_sha256"],
              "deployment_performed": False, "runtime_verified": False}
    if model is not None:
        result |= {"model_policy_sha256": handoff["policy_sha256"], "managed_identity_grant_created": False}
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("handoff", "plan-json", "out"):
        parser.add_argument(f"--{field}", type=Path, required=True)
    parser.add_argument("--reviewed-handoff-sha256", required=True)
    args = parser.parse_args()
    try:
        handoff = unique_json(bounded_file(args.handoff, 512 * 1024, private=True))
        raw = bounded_file(args.plan_json, 16 * 1024 * 1024, private=True)
        result = review(handoff, args.reviewed_handoff_sha256, unique_json(raw))
        checkpoint_once(args.out, result | {"terraform_plan_json_sha256": sha256(raw).hexdigest()})
        print(json.dumps({"receipt": str(args.out), "operations_verified": result["operations_verified"]}))
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
        parser.exit(2, f"Staged HTTP plan refused: {error}")


if __name__ == "__main__":
    main()
