"""Validate team declarations and prepare reviewed promotion and retirement artifacts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from uuid import UUID
from xml.etree.ElementTree import ParseError

from jsonschema import Draft202012Validator, ValidationError
import yaml

from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc, write_once
from tool_contract import complete_tool_list, verify_tool_list

ROOT = Path(__file__).resolve().parents[1]
SIZE_LIMIT = 256 * 1024
TRANSPORTS = {
    "web": {"web-session"}, "api": {"https-json"}, "model": {"https-json", "streamable-http-sse"},
    "mcp": {"streamable-http", "streamable-http-sse"},
}


class UniqueYaml(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise ValueError("YAML mapping keys must be unique strings")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def load(path):
    with path.open("rb") as stream:
        data = stream.read(SIZE_LIMIT + 1)
    if len(data) > SIZE_LIMIT:
        raise ValueError("manifest is larger than 256 KiB")
    source = data.decode("utf-8")
    if any(isinstance(token, (yaml.tokens.AnchorToken, yaml.tokens.AliasToken)) for token in yaml.scan(source)):
        raise ValueError("inline the manifest values instead of using YAML anchors")
    return yaml.load(source, Loader=UniqueYaml)


def canonical(document):
    return json.dumps(document, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(document):
    return hashlib.sha256(canonical(document)).hexdigest()


def overlaps(left, right):
    if left["host"] != right["host"]:
        return False
    a, b = left["path"], right["path"]
    return a == b or a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/")


def validate_declaration(manifest):
    schema = json.loads((ROOT / "schemas/catalog.schema.json").read_text())
    Draft202012Validator(schema).validate(manifest)
    names = set()
    routes = []
    for route in manifest["routes"]:
        name = route["name"]
        kind = route["kind"]
        auth = route["authorization"]
        if name in names or any(overlaps(route, existing) for existing in routes):
            raise ValueError(f"{name}: duplicate route or overlapping host and path")
        names.add(name)
        routes.append(route)
        if route["transport"] not in TRANSPORTS[kind] or (kind == "web") != (auth["mode"] == "application-session"):
            raise ValueError(f"{name}: incompatible transport or authorization mode")
        if (kind == "mcp") != ("tools" in route):
            raise ValueError(f"{name}: an MCP route requires a tool inventory")
        if "downstream_audience" in auth and (
            auth["mode"] != "delegated" or auth["audience"] == auth["downstream_audience"]
        ):
            raise ValueError(f"{name}: downstream delegation requires a separate audience")
        if kind == "mcp" and auth["mode"] == "delegated" and "downstream_audience" not in auth:
            raise ValueError(f"{name}: declare the separate MCP downstream audience")
        operations = route.get("operations")
        if operations is not None and (kind not in {"api", "model"} or route["transport"] != "https-json"
                or len({item["name"] for item in operations}) != len(operations)
                or len({(item["method"], item["path"]) for item in operations}) != len(operations)):
            raise ValueError(f"{name}: HTTP operations require unique names and method/path bindings")
        tools = route.get("tools", [])
        if len({tool["name"] for tool in tools}) != len(tools):
            raise ValueError(f"{name}: duplicate tool")
    return manifest


def promotion(manifest, registry):
    lifecycle = manifest["lifecycle"]
    if manifest["open_decisions"] or lifecycle not in {"preview", "production", "retired"}:
        raise ValueError("resolve open controls and select preview, production or retired before review")
    if lifecycle != "retired" and (manifest["environment"] == "production") != (lifecycle == "production"):
        raise ValueError("production lifecycle and environment must agree")
    owner = manifest["owner"]
    policy = registry["owners"][owner]
    if (policy["support_queue"] != manifest["support_queue"]
            or policy["grant_owner"] != manifest["grant_owner"]
            or policy["suspension_contact"] != manifest["suspension_contact"]):
        raise ValueError("owner, support, grant or suspension contacts differ from the approved registry")
    workspace = registry["workspaces"][manifest["audit"]["destination"]]
    if (workspace["owner"] != owner or workspace["region"] not in manifest["residency"]["logs"]
            or manifest["audit"]["retention_days"] > workspace["max_retention_days"]):
        raise ValueError("audit location or retention is not approved")
    if not set(manifest["residency"]["processing"]) <= set(policy["processing_regions"]):
        raise ValueError("the owner has not approved all requested processing regions")
    if any(manifest["budget"][key] > policy["limits"][key] for key in manifest["budget"]):
        raise ValueError("the requested budget, concurrency or rate exceeds the approved limit")
    for route in manifest["routes"]:
        hostname = route["host"]
        domain = hostname.rsplit(".", 1)[-1]
        if domain in {"invalid", "test", "localhost", "example"}:
            raise ValueError(f"{route['name']}: placeholder hostname")
        host = registry["hosts"][hostname]
        backend = registry["backends"][route["backend"]]
        if (host["owner"] != owner or host["gateway"] != manifest["gateway"]
                or route["exposure"] not in host["exposure"]
                or route["transport"] not in host["transports"]):
            raise ValueError(f"{route['name']}: host, exposure or transport is not approved")
        if (backend["owner"] != owner or backend["kind"] != route["kind"]
                or not set(backend["regions"]) or not set(backend["regions"]) <= set(manifest["residency"]["processing"])):
            raise ValueError(f"{route['name']}: backend ownership, type or region is not approved")
        classification = manifest.get("data_classification")
        if classification is not None and classification != backend.get("data_classification"):
            raise ValueError(f"{route['name']}: data classification differs from the approved backend")
        auth = route["authorization"]
        if auth["mode"] != "application-session":
            ids = [auth["tenant"], auth["audience"], *auth["clients"]]
            if "downstream_audience" in auth:
                ids.append(auth["downstream_audience"])
            if any(len(set(UUID(value).hex)) < 3 for value in ids):
                raise ValueError(f"{route['name']}: placeholder identity")
        if auth != backend["authorization"]:
            raise ValueError(f"{route['name']}: identity or permission differs from the approved backend")
        if "operations" in route and route["operations"] != backend.get("operations"):
            raise ValueError(f"{route['name']}: HTTP operations differ from the approved backend")
        for tool in route.get("tools", []):
            reviewed = backend.get("tools", {}).get(tool["name"])
            fingerprints = (value for key, value in tool.items() if key.endswith("schema_sha256"))
            if reviewed != tool or any(len(set(value)) < 3 for value in fingerprints):
                raise ValueError(f"{route['name']}: tool contract has no matching approval")
        for installed in registry.get("routes", []):
            same_route = installed["service"] == manifest["service"] and installed["name"] == route["name"]
            if not same_route and overlaps(route, installed):
                raise ValueError(f"{route['name']}: route overlaps another installed route")


def proposal(manifest, registry):
    validate_declaration(manifest)
    promotion(manifest, registry)
    routes = [{
        "name": route["name"], "kind": route["kind"], "endpoint": "https://" + route["host"] + route["path"],
        "backend": route["backend"], "authorization": route["authorization"],
        "transport": route["transport"], "exposure": route["exposure"], "tools": route.get("tools", []),
    } | ({"operations": route["operations"]} if "operations" in route else {}) for route in manifest["routes"]]
    return {
        "manifest_sha256": digest(manifest), "review_registry_sha256": digest(registry),
        "service": manifest["service"], "owner": manifest["owner"], "support_queue": manifest["support_queue"],
        "lifecycle": manifest["lifecycle"], "gateway": manifest["gateway"],
        "routes": routes, "audit": manifest["audit"], "residency": manifest["residency"],
        "budget": manifest["budget"], "recovery": manifest["recovery"],
        "grant_owner": manifest["grant_owner"], "suspension_contact": manifest["suspension_contact"],
        "retirement_days": manifest["retirement_days"],
    }


def changes(before, after):
    old, new = set(before), set(after)
    return {
        "added": {key: after[key] for key in sorted(new - old)},
        "changed": {key: {"before": before[key], "after": after[key]}
                    for key in sorted(old & new) if before[key] != after[key]},
        "removed": {key: before[key] for key in sorted(old - new)},
    }


def release_diff(previous_manifest, previous, previous_sha, manifest, proposed, reviewed_sha):
    from catalog_release import promotion_metadata

    if digest(previous) != previous_sha or digest(proposed) != reviewed_sha:
        raise ValueError("release diff requires both independently reviewed promotion digests")
    scope = ("service", "owner", "gateway", "environment")
    if any(previous_manifest[key] != manifest[key] for key in scope):
        raise ValueError("release diff requires the same service, owner, gateway and environment")
    if (previous["manifest_sha256"] != digest(previous_manifest) or proposed["manifest_sha256"] != digest(manifest)
            or any(plan[key] != manifest[key] for plan in (previous, proposed) for key in scope[:-1])):
        raise ValueError("release diff plan does not match its reviewed manifest")
    former_routes = {row["name"]: row for row in previous["routes"]}
    next_routes = {row["name"]: row for row in proposed["routes"]}
    governed_fields = ("lifecycle", "support_queue", "grant_owner", "suspension_contact", "retirement_days",
                       "audit", "residency", "budget", "recovery")
    controls = {key: {"before": previous[key], "after": proposed[key]} for key in governed_fields
                if previous[key] != proposed[key]}
    prior_inventory = promotion_metadata(previous, allow_empty=True)["assets"]
    intended_inventory = promotion_metadata(proposed, allow_empty=True)["assets"]
    return {"scope": {key: manifest[key] for key in scope}, "previous_promotion_sha256": previous_sha,
            "proposed_promotion_sha256": reviewed_sha, "routes": changes(former_routes, next_routes),
            "governance_changes": controls, "catalog_changes": changes(prior_inventory, intended_inventory),
            "catalog_inventory": intended_inventory, "deployment_performed": False}


def retirement_intent(diff, route_name):
    routes = diff["routes"]
    governance = diff["governance_changes"]
    lifecycle = governance.get("lifecycle", {})
    final_route = set(governance) == {"lifecycle"} and lifecycle.get("after") == "retired"
    if (set(routes["removed"]) != {route_name} or routes["added"] or routes["changed"]
            or (governance and not final_route)):
        raise ValueError("withdraw requires one selected route removal and no other release changes")
    route = routes["removed"][route_name]
    catalog = diff["catalog_changes"]
    expected_removed = {f"{diff['scope']['service']}-{route_name}"} if route["kind"] == "mcp" else set()
    if set(catalog["removed"]) != expected_removed or catalog["added"] or catalog["changed"]:
        raise ValueError("catalog changes do not match the selected route retirement")
    return {
        "scope": diff["scope"],
        "previous_promotion_sha256": diff["previous_promotion_sha256"],
        "proposed_promotion_sha256": diff["proposed_promotion_sha256"],
        "release_diff_sha256": digest(diff),
        "retiring_route": route,
        "service_retired": final_route,
        "catalog_assets_to_withdraw": catalog["removed"],
        "catalog_assets_to_preserve": diff["catalog_inventory"],
        "required_live_checks": [
            "Match the reviewed installed route and any catalog deployment.",
            "Block new and active requests at the gateway and backend and verify zero downstream effects.",
            "Remove only the selected route through its owning pipeline.",
            "Verify catalog convergence and surviving route discovery and invocation.",
            "Retain the audit and rollback evidence.",
        ],
        "deployment_performed": False,
    }


def render_mcp(manifest, registry, plan, reviewed_digest, route_name, policy_bytes):
    from catalog_release import APIM_ROUTE, promotion_metadata
    from guard_policy import block, check_inheritance, policy

    if (digest(plan) != reviewed_digest or plan["manifest_sha256"] != digest(manifest)
            or plan["review_registry_sha256"] != digest(registry)):
        raise ValueError("MCP handoff requires the reviewed promotion and registry")
    routes = [item for item in manifest["routes"] if item["kind"] == "mcp" and item["name"] == route_name]
    if len(routes) != 1:
        raise ValueError("select one reviewed MCP route")
    route = routes[0]
    if route["transport"] != "streamable-http" or route["path"] == "/mcp" or not route["path"].endswith("/mcp"):
        raise ValueError("native MCP handoff requires streamable HTTP and an API path ending in /mcp")
    environment = manifest["environment"]
    service = manifest["service"]
    gateway_id = registry["hosts"][route["host"]]["apim_by_environment"][environment]
    backend = registry["backends"][route["backend"]]["apim_backends"][gateway_id.lower()]
    binding = registry["native_mcp"][environment][service][route_name]
    api_name = binding["api_name"]
    api_id = f"{gateway_id}/apis/{api_name}"
    target = APIM_ROUTE.fullmatch(api_id)
    if (not target or not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", api_name)
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", backend)):
        raise ValueError("MCP handoff requires an exact APIM service, API name and existing backend name")
    guid(target[1].lower())
    policy_sha = hashlib.sha256(policy_bytes).hexdigest()
    if policy_sha != binding["policy_sha256"]:
        raise ValueError("MCP policy bytes differ from the reviewed policy")
    xml = policy_bytes.decode("utf-8")
    document = policy(xml)
    check_inheritance(document)
    if any(block(node) for node in document.iter("return-response")):
        raise ValueError("team-authored policy cannot define a security-owned block")
    catalog_asset = f"{service}-{route_name}"
    return {
        "promotion_sha256": reviewed_digest,
        "scope": {"service": service, "owner": manifest["owner"], "environment": environment,
                  "gateway": manifest["gateway"], "tenant": route["authorization"]["tenant"]},
        "apim_api_id": api_id,
        "terraform_inputs": {
            "gateway_id": gateway_id,
            "route": {"name": api_name, "path": route["path"][1:-4], "display_name": catalog_asset,
                      "backend": backend},
        },
        "authorization": route["authorization"],
        "policy_sha256": policy_sha,
        "policy_xml": xml,
        "catalog": {catalog_asset: promotion_metadata(plan)["assets"][catalog_asset]},
        "deployment_performed": False,
    }


def bind_submission_review(handoff, path, reviewed_sha):
    raw = bounded_file(path, SIZE_LIMIT, private=True)
    if hashlib.sha256(raw).hexdigest() != reviewed_sha:
        raise ValueError("team submission receipt differs from the approved digest")
    receipt = unique_json(raw)
    scope = handoff["scope"]
    if (receipt["promotion_sha256"] != handoff["promotion_sha256"]
            or any(receipt[key] != scope[key] for key in ("service", "owner"))
            or set(handoff["catalog"]) != {receipt["catalog_asset"]}
            or receipt["synthetic_read_and_withdrawal_verified"] is not True or receipt["cloud_evidence"] is not False
            or not re.fullmatch(r"eg-[a-f0-9]{12}", receipt["run"])
            or not re.fullmatch(r"[a-f0-9]{64}", receipt["rehearsal_plan_sha256"])):
        raise ValueError("team submission receipt is for a different promotion, asset or scope")
    return handoff | {"team_submission_review": {"receipt_sha256": reviewed_sha, "run": receipt["run"],
                                                  "rehearsal_plan_sha256": receipt["rehearsal_plan_sha256"]}}


def verify_discovery(plan, route_name, reviewed_digest, observation, released_at, now):
    if digest(plan) != reviewed_digest:
        raise ValueError("promotion does not match the reviewed plan digest")
    routes = [route for route in plan["routes"] if route["name"] == route_name and route["kind"] == "mcp"]
    if len(routes) != 1:
        raise ValueError("select one reviewed MCP route")
    route = routes[0]
    if set(observation) != {"endpoint", "observed_at", "pages"}:
        raise ValueError("discovery evidence requires endpoint, timestamp and captured pages")
    observed_at = timestamp(observation["observed_at"])
    if observation["endpoint"] != route["endpoint"] or not released_at <= observed_at <= now:
        raise ValueError("discovery evidence is outside the reviewed route or release window")
    return {
        "promotion_sha256": reviewed_digest, "route": route_name, "endpoint": route["endpoint"],
        "observed_at": observed_at.isoformat(),
        "tool_schemas": verify_tool_list(route["tools"], complete_tool_list(observation["pages"])),
    }


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["validate", "plan", "diff", "withdraw", "verify-tools", "render-mcp",
                                            "verify-submission", "render-http", "render-model", "render-web", "review-change"])
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--phase", choices=["design", "promotion"], default="design")
    parser.add_argument("--registry", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--route")
    parser.add_argument("--observation", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--reviewed-plan-sha256")
    parser.add_argument("--released-at")
    parser.add_argument("--previous-manifest", type=Path)
    parser.add_argument("--previous-registry", type=Path)
    parser.add_argument("--previous-plan-sha256")
    parser.add_argument("--rehearsal", type=Path)
    parser.add_argument("--rehearsal-plan-sha256")
    parser.add_argument("--submission-review", type=Path)
    parser.add_argument("--submission-review-sha256")
    args = parser.parse_args()
    if ((args.submission_review or args.submission_review_sha256) and
            (args.command != "render-mcp" or not (args.submission_review and args.submission_review_sha256))):
        parser.error("supply the team submission review and its approved digest together with render-mcp")
    try:
        manifest = validate_declaration(load(args.manifest))
        if args.phase == "promotion" or args.command != "validate":
            if not args.registry:
                raise ValueError("promotion requires the separately maintained approved registry")
            registry = load(args.registry)
            result = proposal(manifest, registry)
        else:
            result = {"manifest_sha256": digest(manifest), "design_valid": True,
                      "open_decisions": manifest["open_decisions"]}
        if args.command == "verify-submission":
            from governance_replay import verify_team_submission

            if not all((args.reviewed_plan_sha256, args.rehearsal, args.rehearsal_plan_sha256, args.out)):
                raise ValueError("submission verification requires both approved digests, rehearsal files and output")
            receipt = verify_team_submission(result, args.reviewed_plan_sha256, args.rehearsal, args.rehearsal_plan_sha256)
            checkpoint_once(args.out, receipt)
            print(json.dumps({"submission_review": str(args.out), "cloud_evidence": False}))
        elif args.command in {"diff", "withdraw", "review-change"}:
            if not all((args.previous_manifest, args.previous_registry, args.previous_plan_sha256,
                        args.reviewed_plan_sha256, args.out)):
                raise ValueError("release review requires both manifests, both registries, both reviewed digests and output")
            former = load(args.previous_manifest)
            former_registry = load(args.previous_registry)
            previous = proposal(former, former_registry)
            report = release_diff(former, previous, args.previous_plan_sha256,
                                  manifest, result, args.reviewed_plan_sha256)
            output_key = "diff"
            if args.command == "withdraw":
                if not args.route:
                    raise ValueError("withdraw requires an explicit route")
                report = retirement_intent(report, args.route)
                output_key = "retirement_intent"
            elif args.command == "review-change":
                from release_review import classify

                report = classify(former, former_registry, manifest, registry, report)
                output_key = "change_review"
            write_once(args.out, report)
            print(json.dumps({output_key: str(args.out), "sha256": digest(report), "deployment_performed": False}))
        elif args.command == "render-web":
            from web_release import render

            if not all((args.route, args.reviewed_plan_sha256, args.out)) or args.policy:
                raise ValueError("render-web requires a route, reviewed digest and output")
            report = render(manifest, registry, result, args.reviewed_plan_sha256, args.route)
            checkpoint_once(args.out, report)
            print(json.dumps({"handoff": str(args.out), "sha256": digest(report), "deployment_performed": False}))
        elif args.command in {"render-http", "render-model"}:
            from http_release import render

            kind = "model" if args.command == "render-model" else "api"
            if not all((args.route, args.reviewed_plan_sha256, args.out)) or bool(args.policy) != (kind == "api"):
                raise ValueError("provide the route, reviewed digest and output, with team XML only for render-http")
            policy_bytes = bounded_file(args.policy, SIZE_LIMIT) if args.policy else None
            report = render(manifest, registry, result, args.reviewed_plan_sha256, args.route, policy_bytes, kind=kind)
            checkpoint_once(args.out, report)
            print(json.dumps({"handoff": str(args.out), "sha256": digest(report), "deployment_performed": False}))
        elif args.command == "render-mcp":
            if not all((args.route, args.policy, args.reviewed_plan_sha256, args.out)):
                raise ValueError("render-mcp requires a route, policy, reviewed digest and output")
            report = render_mcp(manifest, registry, result, args.reviewed_plan_sha256, args.route,
                                bounded_file(args.policy, SIZE_LIMIT))
            if args.submission_review:
                report = bind_submission_review(report, args.submission_review, args.submission_review_sha256)
            checkpoint_once(args.out, report)
            print(json.dumps({"handoff": str(args.out), "sha256": digest(report), "deployment_performed": False}))
        elif args.command == "verify-tools":
            if not all((args.route, args.observation, args.reviewed_plan_sha256, args.released_at, args.out)):
                raise ValueError("verify-tools requires a route, observation, reviewed digest, release time and output")
            payload = bounded_file(args.observation, SIZE_LIMIT)
            receipt = verify_discovery(result, args.route, args.reviewed_plan_sha256, unique_json(payload),
                                       timestamp(args.released_at), utc())
            write_once(args.out, receipt | {"observation_sha256": hashlib.sha256(payload).hexdigest()})
            print(json.dumps({"receipt": str(args.out), "verified_tools": len(receipt["tool_schemas"])}))
        elif args.command == "plan":
            if not args.out:
                raise ValueError("plan requires a private --out path")
            write_once(args.out, result)
            print(json.dumps({"plan": str(args.out), "manifest_sha256": result["manifest_sha256"],
                              "promotion_sha256": digest(result)}))
        else:
            print(json.dumps({"manifest_sha256": result["manifest_sha256"], "phase": args.phase}))
    except ValidationError as error:
        field = ".".join(map(str, error.absolute_path))
        parser.exit(2, f"Manifest schema rejected {field or 'document'} ({error.validator})\n")
    except (RecursionError, OSError, ValueError, KeyError, TypeError, OverflowError, ParseError, yaml.YAMLError) as error:
        parser.exit(2, f"Manifest refused: {error}\n")


if __name__ == "__main__":
    main()
