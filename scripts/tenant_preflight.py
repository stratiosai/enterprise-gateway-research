"""Inventory existing Azure and Microsoft 365 prerequisites using read-only requests."""

import argparse
import json
import os
import re
import shutil
import subprocess
from urllib.parse import urlencode, urlsplit

from scenario import ROOT, guid, run_lock, utc, verify_account, write_once

ARM = "https://management.azure.com"
GRAPH = "https://graph.microsoft.com/v1.0"
WORKSPACE = re.compile(
    r"/subscriptions/([a-f0-9-]{36})/resourceGroups/[a-z0-9_.()-]{1,90}"
    r"/providers/Microsoft\.OperationalInsights/workspaces/[a-z0-9][a-z0-9-]{2,61}[a-z0-9]",
    re.IGNORECASE,
)
OWNER_CHECKS = {
    "purview_auditing": "Exchange Online audit owner confirms unified audit ingestion and search role",
    "agent365": "AI Administrator confirms enrollment, supported client, licensing and telemetry access",
    "defender_xdr": "SOC confirms access and deployed products in Microsoft Defender",
    "defender_endpoint": "Endpoint owner confirms a licensed and onboarded test device with recent health",
    "defender_cloud_apps": "SOC confirms data source and licensed test identity",
    "m365_data_location": "Microsoft 365 administrator confirms workload-specific data locations",
    "test_user_eligibility": "Identity owner confirms the two test principals and their required licenses",
    "billing": "Subscription and tenant billing owners confirm effective offers, estimates and retention",
}
EDGE_RESOURCE_TYPES = frozenset({
    "microsoft.apimanagement/service", "microsoft.cdn/profiles", "microsoft.keyvault/vaults",
    "microsoft.network/applicationgateways", "microsoft.network/applicationgatewaywebapplicationfirewallpolicies",
    "microsoft.network/azurefirewalls", "microsoft.network/dnsforwardingrulesets",
    "microsoft.network/dnsresolvers", "microsoft.network/dnszones", "microsoft.network/firewallpolicies",
    "microsoft.network/frontdoors", "microsoft.network/frontdoorwebapplicationfirewallpolicies",
    "microsoft.network/networksecuritygroups", "microsoft.network/privatednszones",
    "microsoft.network/privateendpoints", "microsoft.network/publicipaddresses",
    "microsoft.network/routetables", "microsoft.network/trafficmanagerprofiles", "microsoft.network/virtualnetworks",
    "microsoft.web/certificates",
})


class ReadFailure(Exception):
    def __init__(self, state):
        self.state = state


def error_state(stderr):
    error = stderr.lower()
    # Ignore the accompanying message. Only known service codes or an HTTP status are evidence.
    codes = re.findall(r'(?:"code"\s*:\s*"|\bcode:\s*|error:\s*\()([a-z0-9_.-]+)', error)
    if any(code in codes for code in ("missingsubscriptionregistration", "missing_subscription_registration")) or (
        re.search(r'"code"\s*:\s*"subscription not registered"', error)
    ):
        return "provider_not_registered"
    if any(code in codes for code in ("licenseexception", "licenserequired", "subscriptionnotlicensed")):
        return "license_required"
    if any(code in codes for code in ("invalidapiversionparameter", "noregisteredproviderfound",
                                     "unsupportedapiversion", "request_unsupportedquery")):
        return "unsupported_request"
    if any(code in codes for code in ("authorizationfailed", "authorization_requestdenied",
                                     "accessdenied", "forbidden", "insufficientprivileges")) or (
        "error: forbidden" in error or "status code: 403" in error
    ):
        return "permission_denied"
    if "status code: 401" in error or "error: unauthorized" in error or "aadsts" in error:
        return "authentication_required"
    if "toomanyrequests" in codes or "status code: 429" in error:
        return "throttled"
    if any(code in codes for code in ("serviceunavailable", "gatewaytimeout")) or re.search(
        r"status code: (502|503|504)\b", error
    ):
        return "transient_service"
    if any(code in codes for code in ("resourcenotfound", "resourcegroupnotfound",
                                     "request_resourcenotfound")):
        return "target_unavailable"
    return "read_failed"


def call(*args):
    try:
        result = subprocess.run(["az", *args, "--only-show-errors", "-o", "json"],
                                capture_output=True, text=True, timeout=40, check=False)
    except subprocess.TimeoutExpired:
        raise ReadFailure("timeout") from None
    if result.returncode:
        raise ReadFailure(error_state(result.stderr))
    return json.loads(result.stdout)


def read_list(fetch, start):
    target = urlsplit(start)
    seen = set()
    url = start
    for _ in range(12):
        current = urlsplit(url)
        if (current.scheme, current.netloc, current.path) != (
            target.scheme, target.netloc, target.path
        ) or current.fragment or url in seen:
            raise ReadFailure("unexpected_pagination")
        seen.add(url)
        result = fetch(url)
        yield from result["value"]
        url = result.get("@odata.nextLink") or result.get("nextLink")
        if not url:
            return
    raise ReadFailure("pagination_limit")


def collection(fetch, url, summarize):
    try:
        rows = list(read_list(fetch, url))
        return {"state": "inventory_read" if rows else "empty_inventory", **summarize(rows)}
    except ReadFailure as error:
        return {"state": error.state}
    except (KeyError, ValueError, TypeError):
        return {"state": "invalid_response"}


def workspace_details(fetch, workspace):
    try:
        row = fetch(f"{ARM}{workspace}?api-version=2023-09-01")
        if row["id"].lower() != workspace.lower():
            return {"state": "unexpected_scope"}
        return {"state": "inventory_read", "region": row["location"],
                "retention_days": row["properties"].get("retentionInDays")}
    except ReadFailure as error:
        return {"state": error.state}
    except (KeyError, ValueError, TypeError):
        return {"state": "invalid_response"}


def defender_plans(rows):
    return {"plans": [
        {"name": row["name"], "tier": row["properties"]["pricingTier"],
         "subplan": row["properties"].get("subPlan"),
         "coverage": row["properties"].get("resourcesCoverageStatus")}
        for row in rows
    ]}


def service_plans(rows):
    return {"plans": [
        {"sku": row["skuPartNumber"], "capability": row["capabilityStatus"],
         "enabled_plans": sorted(plan["servicePlanName"] for plan in row["servicePlans"]
                                 if plan["provisioningStatus"] == "Success")}
        for row in rows
    ]}


def azure_assignments(rows):
    return {"assignments": [
        {"role_definition_alias": row["properties"]["roleDefinitionId"].split("/")[-1],
         "scope_type": row["properties"]["scope"].strip("/").split("/")[0],
         "member_type": row["properties"].get("memberType"),
         "expires_utc": row["properties"].get("endDateTime")}
        for row in rows
    ]}


def directory_assignments(rows):
    return {"assignments": [{"role_definition_alias": row["roleDefinitionId"],
                             "tenant_wide": row["directoryScopeId"] == "/",
                             "expires_utc": row.get("endDateTime")} for row in rows]}


def validate_targets(tenant, subscriptions, workspaces):
    bound = [guid(subscription) for subscription in subscriptions]
    if len(bound) != len(set(bound)):
        raise ValueError("subscriptions must be distinct")
    for workspace in workspaces:
        match = WORKSPACE.fullmatch(workspace)
        if not match or match[1].lower() not in bound:
            raise ValueError("workspace must be an ARM ID within a bound subscription")
    return guid(tenant), bound


def edge_inventory(query, subscription):
    try:
        rows = query("resource", "list", "--subscription", subscription,
                     "--query", "[].{id:id, type:type, region:location}")
    except ReadFailure as error:
        return {"state": error.state}
    if not isinstance(rows, list):
        raise ValueError("unexpected resource inventory response")
    resources = {}
    for row in rows:
        kind = row["type"].lower()
        if kind not in EDGE_RESOURCE_TYPES:
            continue
        resource_id = row["id"]
        normalized = resource_id.lower()
        if not re.fullmatch(rf"/subscriptions/{subscription}/resourcegroups/[^/]+/providers/"
                            rf"{re.escape(kind)}/[^/]+", normalized) or normalized in resources:
            raise ValueError("edge resource differs from the approved scope or is duplicated")
        resources[normalized] = {"id": resource_id, "type": kind, "region": row["region"]}
    visible_types = {row["type"] for row in resources.values()}
    return {
        "state": "inventory_read" if resources else "no_visible_edge_resources",
        "resources": [resources[key] for key in sorted(resources)],
        "types_without_visible_resources": sorted(EDGE_RESOURCE_TYPES - visible_types),
    }


def local_endpoint_health(find=shutil.which, run=subprocess.run):
    executable = find("mdatp")
    if executable is None:
        return {"state": "cli_unavailable"}
    fields = ("healthy", "licensed", "real_time_protection_enabled")
    values = {}
    try:
        for field in fields:
            checked = run([executable, "health", "--field", field], check=True,
                          capture_output=True, text=True, timeout=10)
            value = json.loads(checked.stdout)
            if type(value) is not bool:
                return {"state": "invalid_health_response"}
            values[field] = value
    except (OSError, ValueError, subprocess.SubprocessError):
        return {"state": "health_read_failed"}
    return {"state": "local_health_read", **values}


def inventory(tenant, subscriptions, workspaces, applications, query, directory, principal=None, *, edge=False):
    accounts = [query("account", "show", "--subscription", subscription) for subscription in subscriptions]
    for subscription, account in zip(subscriptions, accounts, strict=True):
        verify_account({"subscription_id": subscription, "tenant_id": tenant}, account)

    def fetch(subscription):
        return lambda url: query("rest", "--method", "get", "--url", url, "--subscription", subscription)

    reports = {key: {"state": "owner_evidence_required", "check": check} for key, check in OWNER_CHECKS.items()}
    azure = []
    for index, subscription in enumerate(subscriptions, 1):
        reader = fetch(subscription)
        row = {"alias": f"subscription-{index}", "state": "verified"}
        pricing = f"{ARM}/subscriptions/{subscription}/providers/Microsoft.Security/pricings?api-version=2024-01-01"
        row["defender_cloud_pricing"] = collection(reader, pricing, defender_plans)
        if edge:
            row["edge_inventory"] = edge_inventory(query, subscription)
        if principal:
            parameters = urlencode({"api-version": "2020-10-01", "$filter": f"assignedTo('{principal}')"})
            url = f"{ARM}/subscriptions/{subscription}/providers/Microsoft.Authorization/roleAssignmentScheduleInstances?{parameters}"
            row["active_azure_role_schedules"] = collection(reader, url, azure_assignments)
        azure.append(row)
    reports["subscriptions"] = azure
    sentinel = []
    for index, workspace in enumerate(workspaces, 1):
        reader = fetch(WORKSPACE.fullmatch(workspace)[1].lower())
        sentinel.append({
            "alias": f"workspace-{index}",
            "workspace": workspace_details(reader, workspace),
            "connectors": collection(
                reader, f"{ARM}{workspace}/providers/Microsoft.SecurityInsights/dataConnectors?api-version=2025-09-01",
                lambda rows: {"connector_kinds": sorted({row["kind"] for row in rows}), "count": len(rows)},
            ),
        })
    reports["sentinel"] = sentinel or {
        "state": "owner_evidence_required", "check": "SOC supplies the existing approved Sentinel workspace",
    }

    if directory:
        reader = fetch(subscriptions[0])
        reports["licensed_service_plans"] = collection(reader, f"{GRAPH}/subscribedSkus", service_plans)
        reports["application_ownership"] = [
            {"alias": f"app-{index}", **collection(reader, f"{GRAPH}/applications/{app}/owners?$select=id",
                                                   lambda rows: {"owner_count": len(rows)})}
            for index, app in enumerate(applications, 1)
        ] or {"state": "owner_evidence_required", "check": "Supply the approved application object ID"}
        if principal:
            parameters = urlencode({"$filter": f"principalId eq '{principal}'"})
            url = f"{GRAPH}/roleManagement/directory/roleAssignmentScheduleInstances?{parameters}"
            reports["active_directory_role_schedules"] = collection(reader, url, directory_assignments)
    else:
        reports["m365_directory"] = {"state": "not_requested", "check": "Use --directory with approved read access"}
    return reports


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--lane", choices=("lab", "corporate"), required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--subscription", action="append", required=True)
    parser.add_argument("--workspace", action="append", default=[])
    parser.add_argument("--directory", action="store_true")
    parser.add_argument("--defender-local", action="store_true", help="Read Defender health on this approved test device")
    parser.add_argument("--edge-inventory", action="store_true", help="Inventory visible Azure edge resource metadata")
    parser.add_argument("--application", action="append", default=[], help="Approved application object ID")
    parser.add_argument("--principal", help="Approved principal object ID for role schedule checks")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,59}", args.run):
        parser.error("invalid run alias")
    if args.application and not args.directory:
        parser.error("--application requires --directory")
    try:
        tenant, subscriptions = validate_targets(args.tenant, args.subscription, args.workspace)
        principal = guid(args.principal) if args.principal else None
        applications = [guid(app) for app in args.application]
        directory = ROOT / ".local" / "tenant-preflight" / args.run
        with run_lock(directory):
            reports = inventory(tenant, subscriptions, args.workspace, applications, call, args.directory, principal,
                                edge=args.edge_inventory)
            if args.defender_local:
                reports["defender_endpoint"]["local_health"] = local_endpoint_health()
            receipt = {"lane": args.lane, "utc": utc().isoformat(),
                       "azure_cli": call("version")["azure-cli"],
                       "targets": {"tenant": tenant, "subscriptions": subscriptions,
                                   "sentinel_workspaces": args.workspace, "application_objects": applications},
                       "checks": reports}
            write_once(directory / "inventory.json", receipt)
        print(directory.relative_to(ROOT) / "inventory.json")
    except ReadFailure as error:
        parser.exit(2, f"Tenant preflight stopped ({error.state})\n")
    except (OSError, KeyError, ValueError, TypeError):
        parser.exit(2, "Tenant preflight stopped (invalid target, response, or output path)\n")


if __name__ == "__main__":
    main()
