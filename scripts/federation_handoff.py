"""Bind the two live Terraform runs to one federation matrix and bounded collection."""
import argparse
from contextlib import ExitStack
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import subprocess
import xml.etree.ElementTree as ET

from agent_audit import load_private
from federation import CLIENTS, GATEWAYS, guid, make_plan, read as read_with_hash, reconcile, require, timestamp
from guard_policy import policy
from protected_stage import STAGES, cloud_preflight, cost_check, federation_boundary, outputs, terraform_state
from scenario import RUNS, az, digest, https_status, provider_override, read, rg_scope, run_lock, run_tags, utc, write_once
from tenant_preflight import ARM, read_list
from verify_federation_identity import verify as verify_identity

POLICY_ADDRESS = "azurerm_api_management_api_policy.federation[0]"


def route_details(manifest, identity, route, backend, connections):
    run = manifest["run"]
    scope = rg_scope(manifest).lower()
    prefix = scope + "/providers/"
    gateway = prefix + f"microsoft.apimanagement/service/{run}-apim"
    endpoint = f"https://{run}-apim.azure-api.net/hf-lab/mcp"
    workspace = prefix + f"microsoft.operationalinsights/workspaces/{run}-logs"
    insights = prefix + f"microsoft.insights/components/{run}-insights"
    table = prefix + f"microsoft.storage/storageaccounts/eg{run[3:]}audit/tableservices/default/tables/federationcalls"
    require(route["gateway_id"].lower() == gateway and route["endpoint"] == endpoint
            and route["workspace_id"].lower() == workspace and route["insights_id"].lower() == insights
            and backend["table_id"].lower() == table, "Terraform outputs identify different Azure resources")
    require(route["audience"] == identity["catalog_app_id"] and identity["tenant_id"] == manifest["tenant_id"],
            "route audience or tenant disagrees with the identity output")
    require(set(identity["clients"]) == set(connections) == set(CLIENTS), "supply all three client connections")
    approved = {}
    for client in CLIENTS:
        actual = connections[client]
        expected = guid(identity["clients"][client]["client_id"])
        require(guid(actual["client_id"]) == expected, f"{client}: connection uses an unexpected OAuth client")
        approved[client] = {"client_id": expected, "connection_ref": actual["connection_ref"]}
    return {
        "gateway_id": gateway, "endpoint": endpoint, "workspace_id": workspace, "insights_id": insights,
        "table_id": table, "counter_source": table, "connections": approved,
        "policy_revision": route["policy_revision"], "audience": route["audience"], "origin": backend["origin"],
    }


def policy_hash(xml):
    require(len(xml) <= 64_000 and "<!DOCTYPE" not in xml.upper(), "unexpected APIM policy XML")
    try:
        canonical = ET.canonicalize(xml, strip_text=True)
    except ET.ParseError as error:
        raise ValueError("APIM policy XML could not be parsed") from error
    return sha256(canonical.encode()).hexdigest()


def arm_get(manifest, resource, parameters):
    row = az(manifest, "rest", "--method", "get", "--headers", "Accept=application/json",
             "--url", f"{ARM}{resource}?{parameters}")
    require(row["id"].lower() == resource, "Azure readback returned a different resource")
    return row


def probe_anonymous(run):
    status = https_status(f"https://{run}-apim.azure-api.net/hf-lab/mcp",
                          '{"jsonrpc":"2.0","id":1,"method":"initialize"}')
    require(status == 401, "anonymous MCP request did not return 401")
    return status


def probe_backend(origin):
    require(re.fullmatch(r"https://[a-z0-9.-]+\.azurecontainerapps\.io", origin),
            "expected the verified Container Apps origin")
    status = https_status(f"{origin}/healthz")
    require(status == 200, "federation backend readiness check failed")
    return status


def verify_telemetry(manifest, route, fetch=az):
    gateway, workspace, insights = (route[key].lower() for key in ("gateway_id", "workspace_id", "insights_id"))
    logger = gateway + "/loggers/protected-read"
    route_diagnostic = gateway + "/apis/hf-lab/diagnostics/applicationinsights"

    def get(resource, version):
        row = fetch(manifest, "rest", "--method", "get", "--url", f"{ARM}{resource}?api-version={version}")
        require(row["id"].lower() == resource, "telemetry read returned a different Azure resource")
        return row

    def listing(resource, version):
        def read_page(url):
            return fetch(manifest, "rest", "--method", "get", "--url", url)

        return list(read_list(read_page, f"{ARM}{resource}?api-version={version}"))

    store = get(workspace, "2023-09-01")
    require(store["location"].replace(" ", "").lower() == manifest["region"], "workspace region differs from the approved route")
    component = get(insights, "2020-02-02")
    require(component["properties"]["WorkspaceResourceId"].lower() == workspace,
            "Application Insights routes to an unexpected workspace")
    target = get(logger, "2024-05-01")["properties"]
    require(target["resourceId"].lower() == insights and target["loggerType"].lower() == "applicationinsights",
            "APIM logger points to an unexpected telemetry component")

    api_diagnostics = listing(route_diagnostic.rsplit("/", 1)[0], "2024-05-01")
    require([row["id"].lower() for row in api_diagnostics] == [route_diagnostic]
            and not listing(gateway + "/diagnostics", "2024-05-01"),
            "unreviewed API-level or service-level APIM diagnostics")
    settings = api_diagnostics[0]["properties"]
    require(settings["loggerId"].lower() == logger and settings["httpCorrelationProtocol"].lower() == "w3c"
            and settings["sampling"]["percentage"] == 100 and settings["sampling"]["samplingType"].lower() == "fixed"
            and settings["logClientIp"] is False,
            "APIM API diagnostics differ in logger, correlation, sampling or IP capture")
    for endpoint in ("frontend", "backend"):
        for direction in ("request", "response"):
            capture = (settings.get(endpoint) or {}).get(direction) or {}
            require(not capture.get("headers") and (capture.get("body") or {}).get("bytes", 0) == 0,
                    "APIM API diagnostics expose header or payload bytes")

    diagnostic_parent = gateway + "/providers/microsoft.insights/diagnosticsettings"
    routes = listing(diagnostic_parent, "2021-05-01-preview")
    require([row["id"].lower() for row in routes] == [diagnostic_parent + "/protected-read"],
            "gateway has an unexpected Azure Monitor diagnostic destination")
    diagnostics = routes[0]["properties"]
    categories = [item.get("category") for item in diagnostics["logs"] if item["enabled"]]
    require(diagnostics["workspaceId"].lower() == workspace and diagnostics["logAnalyticsDestinationType"] == "Dedicated"
            and categories == ["GatewayLogs"] and not any(diagnostics.get(key) for key in
                  ("storageAccountId", "eventHubName", "eventHubAuthorizationRuleId", "marketplacePartnerId", "serviceBusRuleId")),
            "gateway diagnostics do not identify exactly the approved resource-specific log sink")
    return {"workspace_id": workspace, "insights_id": insights, "gateway_category": "GatewayLogs",
            "raw_payload_capture": False, "configuration_verified": True}


def guarded_revision(resource, deployed, reviewed):
    plan, receipt, plan_digest = reviewed
    sections = policy(plan["publish_xml"])
    fields = (*sections[0].iterfind(".//set-variable[@name='federation-decision']"),
              *sections[3].iterfind(".//metadata[@name='audit']"))
    fingerprints = [re.findall(r'audit\["policyVersion"\]\s*=\s*"([a-f0-9]{64})"\s*;', entry["value"])
                    for entry in (node.attrib for node in fields)]
    matched = {digest for result in fingerprints for digest in result}
    expected = receipt.get("observed") or {}
    require(plan["resource"].lower() == receipt["resource"].lower() == resource.lower()
            and receipt["plan_sha256"] == plan_digest and receipt["outcome"] == "applied"
            and receipt.get("refusal_stage") is None and expected.get("policy_sha256") == sha256(deployed.encode()).hexdigest()
            and policy_hash(plan["publish_xml"]) == policy_hash(deployed)
            and len(fingerprints) == 2 and all(len(result) == 1 for result in fingerprints) and len(matched) == 1,
            "live policy does not match the reviewed guarded publication or its audit revision")
    return matched.pop()


def verify_live(directory, manifest, route, identity, actors, *, guarded=None):
    gateway = outputs(directory, "federation-gateway")["catalog"]
    gateway_principal, gateway_client = [guid(gateway[key]) for key in ("gateway_principal_id", "gateway_client_id")]
    service = arm_get(manifest, route["gateway_id"], "api-version=2024-05-01")
    properties = service["properties"]
    expected_mi = rg_scope(manifest).lower() + f"/providers/microsoft.managedidentity/userassignedidentities/{manifest['run']}-gateway"
    managed = {key.lower(): value for key, value in service["identity"]["userAssignedIdentities"].items()}
    require(service["sku"]["name"] == "Developer" and service["sku"]["capacity"] == 1
            and service["location"].replace(" ", "").lower() == manifest["region"] and service["tags"] == run_tags(manifest)
            and properties["provisioningState"] == "Succeeded"
            and properties["gatewayUrl"].rstrip("/") + "/hf-lab/mcp" == route["endpoint"],
            "live gateway differs from the reviewed Developer lab service")
    require(service["identity"]["type"] == "UserAssigned" and set(managed) == {expected_mi}
            and guid(managed[expected_mi]["principalId"]) == gateway_principal
            and guid(managed[expected_mi]["clientId"]) == gateway_client,
            "live APIM service is missing its dedicated forwarding identity")

    def fetch(url):
        return az(manifest, "rest", "--method", "get", "--url", url)

    roles = verify_identity(identity, actors, gateway_principal, fetch)
    resource = route["gateway_id"] + "/apis/hf-lab"
    api = arm_get(manifest, resource, "api-version=2025-09-01-preview")["properties"]
    backend = arm_get(manifest, route["gateway_id"] + "/backends/hf-lab", "api-version=2024-05-01")["properties"]
    kinds = {api[key].lower() for key in ("type", "apiType") if api.get(key)}
    require(kinds == {"mcp"} and api["path"] == "hf-lab" and api["backendId"] == "hf-lab"
            and backend["url"].rstrip("/") == route["origin"].rstrip("/")
            and api["subscriptionRequired"] is False
            and api["mcpProperties"]["endpoints"] == {"mcp": {"uriTemplate": "/mcp"}},
            "live APIM route differs from the approved MCP origin and endpoint")
    deployed = arm_get(manifest, resource + "/policies/policy", "format=rawxml&api-version=2024-05-01")["properties"]["value"]
    if guarded is None:
        expected = terraform_state(directory / STAGES["federation-publish-gateway"])[POLICY_ADDRESS]["values"]["xml_content"]
        revision = route["policy_revision"]
        require(re.fullmatch(r"[0-9a-f]{64}", revision) and revision in expected
                and policy_hash(deployed) == policy_hash(expected), "live APIM policy differs from the reviewed route")
    else:
        revision = guarded_revision(resource + "/policies/policy", deployed, guarded)
    container_id = rg_scope(manifest).lower() + f"/providers/microsoft.app/containerapps/{manifest['run']}-federation"
    origin = arm_get(manifest, container_id, "api-version=2025-01-01")
    require(origin["tags"] == run_tags(manifest)
            and "https://" + origin["properties"]["configuration"]["ingress"]["fqdn"] == route["origin"],
            "live origin differs from the leased federation Container App")
    arm_get(manifest, route["table_id"], "api-version=2023-05-01")
    return {"identity": roles["state"], "gateway_principal_id": gateway_principal,
            "policy_revision": revision,
            "telemetry_routing": verify_telemetry(manifest, route),
            "anonymous_status": probe_anonymous(manifest["run"]), "origin_health_status": probe_backend(route["origin"]),
            "policy_xml_sha256": policy_hash(deployed), "policy_raw_sha256": sha256(deployed.encode()).hexdigest()}


def prepare(root, runs, connections, guarded=None):
    require(set(runs) == set(connections) == set(GATEWAYS), "supply the platform and domain run and connection entries")
    require(all(re.fullmatch(r"eg-[0-9a-f]{12}", run) for run in runs.values())
            and len(set(runs.values())) == 2, "use two distinct disposable run aliases")
    approved_subs = {route: guid(os.environ[f"LAB_{route.upper()}_SUBSCRIPTION"]) for route in GATEWAYS}
    require(len(set(approved_subs.values())) == 2, "use different approved subscriptions")
    tenant = guid(os.environ["LAB_TENANT"])
    started = utc()
    binding = {"environment": "lab", "tenant_id": tenant, "gateways": {}}
    pair = {"environment": "lab", "prepared_at": started.isoformat(), "routes": {}}
    expiry = []
    with ExitStack() as locks:
        for run in sorted(runs.values()):
            locks.enter_context(run_lock(root / run))
        for name in GATEWAYS:
            directory = root / runs[name]
            manifest = read(directory / "binding.json")
            federation_boundary(manifest)
            require(manifest["run"] == runs[name] and manifest["subscription_id"] == approved_subs[name]
                    and not (directory / "cleanup.json").exists(),
                    f"{name}: run is expired, cleaned or assigned to the wrong subscription")
            lease_end = timestamp(manifest["expires_at"])
            require(lease_end > utc() + timedelta(minutes=5), f"{name}: insufficient time remains in the lease")
            expiry.append(lease_end)
            cost_check(directory, manifest)
            cloud_preflight(manifest)
            actor_input = read(directory / "federation-identity.inputs.json")
            actors = {role: guid(actor_input["actors"][role]) for role in ("reader", "analyst")}
            require(binding.setdefault("actors", actors) == actors, "both routes must use the same approved test actors")
            identity = outputs(directory, "federation-identity")["federation_identity"]
            route = outputs(directory, "federation-publish-gateway")["federation_route"]
            backend = outputs(directory, "federation-publish-runtime")["federation_backend"]
            details = route_details(manifest, identity, route, backend, connections[name])
            check = verify_live(directory, manifest, details, identity, actors, guarded=(guarded or {}).get(name))
            details["policy_revision"] = check.get("policy_revision", details["policy_revision"])
            binding["gateways"][name] = {
                "subscription_id": approved_subs[name], "resource_id": details["gateway_id"],
                **{key: details[key] for key in ("audience", "policy_revision", "counter_source", "connections")},
            }
            pair["routes"][name] = {
                "run": runs[name], "subscription_id": approved_subs[name], **check,
                **{key: details[key] for key in ("endpoint", "insights_id", "workspace_id", "table_id", "counter_source",
                                                  "policy_revision", "origin")},
            }
        require(len({row["gateway_principal_id"] for row in pair["routes"].values()}) == 2
                and len({row["audience"] for row in binding["gateways"].values()}) == 2
                and len({conn["client_id"] for row in binding["gateways"].values()
                         for conn in row["connections"].values()}) == 6,
                "the two run-owned gateway identities, audiences and client registrations must be distinct")
        require(min(expiry) > utc() + timedelta(minutes=5), "insufficient time remains after live verification")
        pair["verified_at"] = utc().isoformat()
    pair["expires_at"] = min(expiry).isoformat()
    make_plan(binding)
    return binding, pair


def windows(pair, start, end, now):
    first, last = timestamp(start), timestamp(end)
    require(pair["environment"] == "lab" and set(pair["routes"]) == set(GATEWAYS), "invalid lab pair receipt")
    require(first.utcoffset() == last.utcoffset() == timedelta() and timedelta() < last - first <= timedelta(hours=2)
            and timestamp(pair["verified_at"]) <= first < last <= min(now, timestamp(pair["expires_at"])),
            "collection window must fall after live verification, within the lease and entirely in the past")
    return {
        kind: {"start": first.isoformat(), "end": last.isoformat(),
               "routes": {name: {field: route[field] for field in fields} for name, route in pair["routes"].items()}}
        for kind, fields in (("azure", ("insights_id", "workspace_id")), ("backend", ("table_id", "counter_source")))
    }


def assemble(binding_file, attempts_file, azure_file, backend_file, *, selected_slots=None, progress=False,
             load=read_with_hash):
    binding, binding_hash = load(binding_file)
    attempts, attempts_hash = load(attempts_file)
    azure, azure_hash = load(azure_file)
    backend, backend_hash = load(backend_file)
    checks = {"environment": "lab", "bindings_sha256": binding_hash, "bundle_sha256": attempts_hash}
    require(attempts["environment"] == "lab", "assembly is limited to the lab")
    for label, receipt in (("Azure", azure), ("backend", backend)):
        require(not receipt["gaps"] and all(receipt[key] == value for key, value in checks.items()),
                f"{label}: incomplete or different binding or attempt receipts")
    require(backend["azure_receipt_sha256"] == azure_hash, "backend was collected from a different Azure receipt")
    bundle = {"environment": "lab", "attempts": attempts["attempts"],
              "gateway": azure["gateway"], "backend": backend["backend"]}
    plan = make_plan(binding)
    require(progress == (attempts.get("review_mode") == "progress"),
            "progress collection must remain marked as progress through assembly")
    if progress:
        require(selected_slots is None, "derive progress scope from the journal primary selection")
        selected_slots = {row["slot"] for row in bundle["attempts"] if row["primary"]}
        bundle |= {"review_mode": "progress", "missing_primary_slots": attempts["missing_primary_slots"],
                   "pending_attempt_ids": attempts["pending_attempt_ids"]}
        require(set(attempts["missing_primary_slots"]) == set(plan["cases"]) - selected_slots,
                "progress journal omits or changes its missing-primary roster")
    if selected_slots is not None:
        require(bool(selected_slots), "select at least one planned case")
        plan["cases"] = {slot: plan["cases"][slot] for slot in selected_slots}
    reconcile(plan, bundle)
    return bundle | {"receipt_digests": {
        "bindings": binding_hash, "attempts": attempts_hash, "azure": azure_hash, "backend": backend_hash,
    }}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    ready = actions.add_parser("prepare")
    for route in GATEWAYS:
        ready.add_argument(f"--{route}-run", required=True)
        ready.add_argument(f"--{route}-policy-plan", type=Path)
        ready.add_argument(f"--{route}-policy-receipt", type=Path)
    ready.add_argument("--connections", required=True, type=Path)
    ready.add_argument("--out-dir", required=True, type=Path)
    window = actions.add_parser("window")
    window.add_argument("--pair-dir", required=True, type=Path)
    window.add_argument("--out-dir", required=True, type=Path)
    window.add_argument("--start", required=True)
    window.add_argument("--end", required=True)
    assembled = actions.add_parser("assemble")
    for name in ("bindings", "attempts", "azure", "backend", "out"):
        assembled.add_argument(f"--{name}", type=Path, required=True)
    assembled.add_argument("--progress", action="store_true")
    args = parser.parse_args()
    try:
        if args.action == "prepare":
            require(not provider_override(), "unset alternate provider credentials before reading the live lab")
            require(not args.out_dir.exists(), "use a new private output directory")
            runs = {name: getattr(args, name + "_run") for name in GATEWAYS}
            guarded = {}
            for side in GATEWAYS:
                path = getattr(args, side + "_policy_plan")
                receipt = getattr(args, side + "_policy_receipt")
                require(bool(path) == bool(receipt), "supply both the guarded policy plan and apply receipt")
                if path:
                    policy_plan, plan_digest = load_private(path)
                    guarded[side] = policy_plan, load_private(receipt)[0], plan_digest
            binding, pair = prepare(RUNS, runs, read(args.connections), guarded)
            args.out_dir.mkdir(mode=0o700)
            binding_file = args.out_dir / "bindings.json"
            write_once(binding_file, binding)
            write_once(args.out_dir / "pair.json", pair | {"bindings_sha256": digest(binding_file)})
        elif args.action == "window":
            pair = read(args.pair_dir / "pair.json")
            require(pair["bindings_sha256"] == digest(args.pair_dir / "bindings.json"), "binding differs from the prepared pair")
            configs = windows(pair, args.start, args.end, utc())
            args.out_dir.mkdir(mode=0o700)
            for kind, config in configs.items():
                write_once(args.out_dir / f"{kind}.json", config)
        else:
            write_once(args.out, assemble(args.bindings, args.attempts, args.azure, args.backend, progress=args.progress))
        destination = args.out if args.action == "assemble" else args.out_dir
        print(json.dumps({"result": args.action, "output": str(destination)}))
    except (ValueError, OSError, KeyError, TypeError, AttributeError,
            subprocess.SubprocessError) as error:
        parser.exit(2, f"Federation handoff stopped: {error}\n")


if __name__ == "__main__":
    main()
