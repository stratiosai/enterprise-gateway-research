"""Read Azure diagnostic categories, existing routes and missing regional log destinations."""
import argparse
import os
from pathlib import Path
import re

from agent_audit import load_private
from scenario import guid, utc, verify_account, write_once
from tenant_preflight import ARM, ReadFailure, WORKSPACE, call, read_list

API_VERSION = "2021-05-01-preview"
CONTAINER_ENVIRONMENT = "microsoft.app/managedenvironments"
CONTAINER_LOGS = ("ContainerAppConsoleLogs", "ContainerAppSystemLogs")
RESOURCE = re.compile(r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}"
                      r"/providers/([a-z.]+/[a-z0-9]+/[a-z0-9_.()-]{1,90})(/(?:table|blob)services/default)?")
PROFILES = {
    "microsoft.apimanagement/service": ("Dedicated", {"GatewayLogs"}),
    "microsoft.network/applicationgateways": ("Dedicated", {"ApplicationGatewayAccessLog", "ApplicationGatewayFirewallLog"}),
    "microsoft.network/azurefirewalls": ("Dedicated", {"AZFWApplicationRule", "AZFWNetworkRule", "AZFWDnsQuery"}),
    CONTAINER_ENVIRONMENT: ("Dedicated", set(CONTAINER_LOGS)),
    "microsoft.keyvault/vaults": ("AzureDiagnostics", {"AuditEvent"}),
    "microsoft.cognitiveservices/accounts": ("AzureDiagnostics", {"Audit", "AzureOpenAIRequestUsage"}),
    "microsoft.storage/storageaccounts/tableservices/default": ("AzureDiagnostics", {"StorageWrite", "StorageDelete"}),
    "microsoft.storage/storageaccounts/blobservices/default": ("Dedicated", {"StorageRead", "StorageWrite", "StorageDelete"}),
}


def target_scope(resource):
    resource = resource.lower()
    match = RESOURCE.fullmatch(resource)
    if not match:
        raise ValueError("target is outside the supported Azure resource ID shapes")
    kind = match[2].rsplit("/", 1)[0] + (match[3] or "")
    if kind not in PROFILES:
        raise ValueError("target resource type has no reviewed diagnostic profile")
    subscription = guid(match[1])
    destination, requested = PROFILES[kind]
    return resource, subscription, destination, requested


def routing(categories, settings, workspace, destination, requested):
    available = {row["name"]: set(row["properties"].get("categoryGroups") or ())
                 for row in categories if row["properties"]["categoryType"] == "Logs"}
    enabled = {name: [] for name in available}
    unknown_groups = set()
    for setting in settings:
        properties = setting["properties"]
        route = {"name": setting["name"], "workspace": (properties.get("workspaceId") or "").lower(),
                 "mode": properties.get("logAnalyticsDestinationType") or "AzureDiagnostics",
                 "other_sink": any(properties.get(key) for key in (
                     "storageAccountId", "eventHubAuthorizationRuleId", "marketplacePartnerId"))}
        for log in properties.get("logs", ()):
            if not log["enabled"]:
                continue
            category, group = log.get("category"), log.get("categoryGroup")
            matches = ({category} if category in enabled else set()) | {
                name for name, groups in available.items() if group == "allLogs" or group in groups}
            if group and not matches:
                unknown_groups.add(group)
            for name in matches:
                if route not in enabled[name]:
                    enabled[name].append(route)

    result = {}
    for name in sorted(requested):
        routes = enabled.get(name, [])
        expected = [route for route in routes if route["workspace"] == workspace and route["mode"] == destination]
        if name not in available:
            state = "unsupported"
        elif len(routes) > 1 or any(route["other_sink"] for route in routes):
            state = "multiple_or_external_sinks"
        elif unknown_groups:
            state = "unresolved_category_group"
        elif expected:
            state = "configured"
        elif routes:
            state = "different_destination_or_mode"
        else:
            state = "missing"
        result[name] = {"state": state, "routes": routes}
    return {"advertised_log_categories": sorted(available), "requested": result,
            "unknown_category_groups": sorted(unknown_groups)}


def container_log_route(resource, environment, workspace_customer_id):
    if environment["id"].lower() != resource:
        raise ValueError("Container Apps environment readback differs from the approved resource")
    logs = environment["properties"].get("appLogsConfiguration") or {}
    mode = logs.get("destination")
    if mode == "log-analytics":
        target = (logs.get("logAnalyticsConfiguration") or {}).get("customerId")
        return {"mode": mode,
                "state": ("configured_direct_workspace" if target and guid(target) == workspace_customer_id
                          else "different_or_unverified_direct_workspace"),
                "tables": [name + "_CL" for name in CONTAINER_LOGS]}
    if mode == "azure-monitor":
        return {"mode": mode, "state": "inspect_diagnostic_routes", "tables": list(CONTAINER_LOGS)}
    return {"mode": mode if mode == "none" else None,
            "state": "disabled" if mode == "none" else "unverified", "tables": []}


def inspect(config, query=call):
    workspace = config["workspace_id"].lower()
    match = WORKSPACE.fullmatch(workspace)
    if not match or not re.fullmatch(r"[a-z][a-z0-9]{1,30}", config["workspace_region"]):
        raise ValueError("supply the approved regional workspace ARM ID")
    workspace_subscription = guid(match[1])
    tenant = guid(config["tenant_id"])
    resources = config["resource_ids"]
    targets = [target_scope(resource) for resource in resources]
    if not 1 <= len(targets) <= 25 or len({row[0] for row in targets}) != len(targets):
        raise ValueError("provide one to 25 distinct resource IDs")
    for subscription in sorted({row[1] for row in targets} | {workspace_subscription}):
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       query("account", "show", "--subscription", subscription))
    metadata = query("resource", "show", "--ids", workspace, "--subscription", workspace_subscription)
    if metadata["id"].lower() != workspace or metadata["location"].lower() != config["workspace_region"]:
        raise ValueError("workspace readback differs from the approved regional destination")

    reports = {}
    for resource, subscription, destination, requested in targets:
        def fetch(url):
            return query("rest", "--method", "get", "--url", url, "--subscription", subscription)

        report = {"destination_mode": destination}
        if f"/providers/{CONTAINER_ENVIRONMENT}/" in resource:
            try:
                environment = fetch(ARM + resource + "?api-version=2025-07-01")
                report["container_apps_log_route"] = container_log_route(
                    resource, environment, guid(metadata["properties"]["customerId"]))
            except ReadFailure as error:
                report["container_apps_log_route"] = {"state": error.state}
        base = ARM + resource + "/providers/Microsoft.Insights/"
        try:
            categories = list(read_list(fetch, base + "diagnosticSettingsCategories?api-version=" + API_VERSION))
            settings = list(read_list(fetch, base + "diagnosticSettings?api-version=" + API_VERSION))
            result = routing(categories, settings, workspace, destination, requested)
        except ReadFailure as error:
            reports[resource] = report | {"state": error.state}
            continue
        reports[resource] = report | {"state": "inventory_read"} | result
    return {"workspace_id": workspace, "workspace_region": config["workspace_region"], "resources": reports,
            "owner_review_required": True, "native_mcp_source": "AppRequests via the per-API Application Insights logger"}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        config, digest = load_private(args.binding)
        report = inspect(config) | {"collected_utc": utc().isoformat(), "binding_sha256": digest}
        write_once(args.out, report)
        print(args.out)
    except ReadFailure as error:
        parser.exit(2, f"Diagnostic inventory stopped ({error.state}).\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Diagnostic inventory stopped: {error}\n")


if __name__ == "__main__":
    main()
