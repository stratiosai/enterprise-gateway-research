"""Render and verify a disabled web route without changing app or API identity."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from catalog_release import document_hash
from mcp_plan_review import PROVIDER, has_unknown
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid

ROUTE = "Microsoft.Cdn/profiles/afdEndpoints/routes@2024-02-01"
SCOPE = r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}/providers/"
PROFILE = r"microsoft\.cdn/profiles/[a-z0-9-]{1,80}"
FRONT_DOOR = re.compile(f"({SCOPE}{PROFILE})/afdendpoints/[a-z0-9-]{{1,80}}", re.IGNORECASE)
APP = re.compile(SCOPE + r"microsoft\.web/sites/([a-z0-9-]{2,60})", re.IGNORECASE)
SESSION_PATHS = ("/.auth/login/aad", "/.auth/login/aad/callback", "/.auth/logout")


def same_profile(value, profile, collection):
    return re.fullmatch(rf"{re.escape(profile.lower())}/{collection}/[a-z0-9_-]{{1,90}}", value.lower()) is not None


def route_body(route):
    path = route["path"]
    patterns = ["/*"] if path == "/" else [path, f"{path}/*", *SESSION_PATHS]
    return {"properties": {"enabledState": "Disabled", "forwardingProtocol": "HttpsOnly",
                           "httpsRedirect": "Disabled", "linkToDefaultDomain": "Disabled",
                           "supportedProtocols": ["Https"], "customDomains": [{"id": route["domain_id"]}],
                           "originGroup": {"id": route["origin_group"]}, "patternsToMatch": patterns, "ruleSets": []}}


def render(manifest, registry, promotion, promotion_sha, route_name):
    if (document_hash(promotion) != promotion_sha or promotion["manifest_sha256"] != document_hash(manifest)
            or promotion["review_registry_sha256"] != document_hash(registry)):
        raise ValueError("web handoff requires the reviewed promotion and registry")
    matches = [row for row in manifest["routes"] if row["kind"] == "web" and row["name"] == route_name]
    if len(matches) != 1:
        raise ValueError("select one reviewed web-session route")
    route, = matches
    environment, service, host = manifest["environment"], manifest["service"], route["host"]
    # App Service authentication endpoints occupy a shared path on the domain.
    # Reserve that domain for one web app, even when its application path is a prefix.
    peers = [row for row in manifest["routes"] if row is not route and row["host"] == host]
    peers += [row for row in registry.get("routes", []) if row["host"] == host
              and (row["service"], row["name"]) != (service, route_name)]
    if peers:
        raise ValueError("web-session callbacks require the registered domain to belong to one web app")
    edge = registry["hosts"][host]["front_door_by_environment"][environment]
    backend = registry["backends"][route["backend"]]["front_door_by_environment"][environment]
    binding = registry["web_routes"][environment][service][route_name]
    endpoint = edge["endpoint_id"]
    scope = FRONT_DOOR.fullmatch(endpoint)
    if not scope or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", binding["route_name"]):
        raise ValueError("web handoff requires one existing Front Door endpoint and route name")
    profile, subscription = scope[1], scope[2]
    guid(subscription)
    if (edge["hostname"] != host or edge["sku"] != "Premium_AzureFrontDoor"
            or not same_profile(edge["domain_id"], profile, "customdomains")
            or not same_profile(edge["security_policy_id"], profile, "securitypolicies")
            or not same_profile(backend["origin_group"], profile, "origingroups")):
        raise ValueError("web domain, WAF association and origin group must match the approved Front Door profile")
    application = APP.fullmatch(backend["application_id"])
    session = backend["session"]
    callback = f"https://{host}/.auth/login/aad/callback"
    if (not application or backend["origin_host"] != f"{application[2].lower()}.azurewebsites.net"
            or backend["origin_isolation"] != "private-link" or session["provider"] != "entra"
            or session["redirect_uri"] != callback or session["token_store_enabled"] is not False
            or session["require_authentication"] is not True or session["forward_proxy_convention"] != "Standard"):
        raise ValueError("web route requires the reviewed private App Service origin and Entra browser callback")
    guid(application[1])
    guid(session["tenant_id"])
    guid(session["application_client_id"])
    if session["tenant_id"] != edge["tenant_id"]:
        raise ValueError("web app session tenant differs from the reviewed edge binding")
    values = {"name": binding["route_name"], "path": route["path"], "domain_id": edge["domain_id"],
              "origin_group": backend["origin_group"]}
    return {"promotion_sha256": promotion_sha, "route_id": f"{endpoint}/routes/{values['name']}",
            "scope": {"service": service, "owner": manifest["owner"], "environment": environment, "host": host},
            "endpoint": f"https://{host}{route['path']}", "terraform_inputs": {"endpoint_id": endpoint, "route": values},
            "planned_properties": route_body(values)["properties"],
            "existing_edge_security_policy_id": edge["security_policy_id"], "existing_edge_sku": edge["sku"],
            "application_id": backend["application_id"], "origin_host": backend["origin_host"],
            "application_session": session, "catalog_publication_required": False,
            "validation_cases": ["disabled_route_no_forward", "default_edge_hostname_refused",
                                 "private_origin_refuses_direct_browser", "approved_sign_in_callback",
                                 "session_cookie_only_for_web_app", "no_authenticated_cache", "api_permissions_separate"],
            "deployment_performed": False}


def review(handoff, handoff_sha, plan):
    if document_hash(handoff) != handoff_sha or handoff["deployment_performed"] is not False:
        raise ValueError("web handoff differs from the reviewed digest")
    if (plan.get("errored") or plan.get("complete") is False or plan.get("deferred_changes")
            or plan.get("action_invocations")):
        raise ValueError("web Terraform plan is incomplete or contains deferred work or actions")
    inputs = handoff["terraform_inputs"]
    endpoint, route = inputs["endpoint_id"], inputs["route"]
    scope = FRONT_DOOR.fullmatch(endpoint)
    if (not scope or not same_profile(route["domain_id"], scope[1], "customdomains")
            or not same_profile(route["origin_group"], scope[1], "origingroups")
            or not same_profile(handoff["existing_edge_security_policy_id"], scope[1], "securitypolicies")):
        raise ValueError("web plan review requires one Front Door profile for the domain, origin and WAF policy")
    body = route_body(route)
    if (handoff["route_id"].lower() != f"{endpoint}/routes/{route['name']}".lower()
            or handoff["planned_properties"] != body["properties"]):
        raise ValueError("web handoff does not match the disabled route inputs")
    matches = []
    for row in plan["resource_changes"]:
        actions = row["change"]["actions"]
        if (row["mode"] == "data" and actions in (["read"], ["no-op"])
                or row["mode"] == "managed" and actions == ["no-op"] and not row.get("previous_address")):
            continue
        after = row["change"].get("after") or {}
        if (row["mode"] != "managed" or row["type"] != "azapi_resource" or row["provider_name"] != PROVIDER
                or actions != ["create"] or row.get("previous_address")
                or after.get("type") != ROUTE or (after.get("parent_id") or "").lower() != endpoint.lower()
                or after.get("name") != route["name"]):
            raise ValueError("web plan must only create the exact Front Door route")
        extra = ("identity", "sensitive_body", "create_query_parameters", "update_query_parameters")
        if (after.get("body") != body or any(after.get(field) for field in extra)
                or any(has_unknown(row["change"].get("after_unknown", {}).get(field))
                       for field in ("body", "name", "parent_id", "type", *extra))):
            raise ValueError("web plan changes the disabled route, approved resources or cache controls")
        matches.append(row["address"])
    if len(matches) != 1:
        raise ValueError("web plan must create one disabled route")
    return {"handoff_sha256": handoff_sha, "front_door_route_id": handoff["route_id"], "terraform_address": matches[0],
            "staged_route_enabled": False, "cache_configured": False, "default_hostname_linked": False,
            "application_session_changed": False, "deployment_performed": False, "runtime_verified": False}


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
        receipt = review(handoff, args.reviewed_handoff_sha256, unique_json(raw))
        checkpoint_once(args.out, receipt | {"terraform_plan_json_sha256": sha256(raw).hexdigest()})
        print(json.dumps({"receipt": str(args.out), "staged_route_enabled": False}))
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as error:
        parser.exit(2, f"Staged web plan refused: {error}")


if __name__ == "__main__":
    main()
