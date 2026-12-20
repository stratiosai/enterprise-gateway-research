"""Read scoped Agent 365 licensing, catalog and Observability consent prerequisites."""

import argparse
import json
import os
import re
import shutil
from urllib.parse import urlencode

from scenario import ROOT, guid, run_lock, utc, verify_account, write_once
from tenant_preflight import GRAPH, ReadFailure, call, read_list

OBSERVABILITY = "9b975845-388f-4429-889e-eab1ef63949c"
MICROSOFT_CLI = "f54280f4-395e-4ea8-9e48-bf2d4952aa14"
TOOLING_GATEWAY = "ea9ffc3e-8a23-4a7d-836d-234d7c7565c1"
WRITE = "Agent365.Observability.OtelWrite"
SKU_NAMES = {"AGENT_365", "MICROSOFT_365_E7"}
AGENT_PLAN = "d0ce5ebb-9db0-491f-b780-8973a1d815fe"
CATALOG = "/copilot/admin/catalog/packages"
ROUTES = ("registered-s2s", "standard-s2s", "delegated")


def endpoint(path, **parameters):
    return GRAPH + path + ("?" + urlencode(parameters) if parameters else "")


def service_principal(fetch, app, *, permissions=False):
    query = "id,appId,accountEnabled,appOwnerOrganizationId"
    if permissions:
        query += ",appRoles,oauth2PermissionScopes"
    row = fetch(endpoint(f"/servicePrincipals(appId='{guid(app)}')", **{"$select": query}))
    if row["appId"].lower() != app:
        raise ValueError("service principal returned the wrong app ID")
    guid(row["id"])
    return row


def inspect(operation):
    try:
        return operation()
    except ReadFailure as error:
        return {"state": error.state}
    except (AttributeError, KeyError, TypeError, ValueError):
        return {"state": "invalid_response"}


def entitlement(fetch):
    evidence = []
    url = endpoint("/subscribedSkus", **{"$select": "skuPartNumber,capabilityStatus,consumedUnits,servicePlans"})
    for sku in read_list(fetch, url):
        plans = [plan for plan in sku["servicePlans"] if plan["servicePlanId"].lower() == AGENT_PLAN]
        if sku["skuPartNumber"] in SKU_NAMES or plans:
            evidence.append({"sku": sku["skuPartNumber"], "assigned_units": int(sku["consumedUnits"]),
                             "capability": sku["capabilityStatus"],
                             "agent_plan_enabled": any(plan["provisioningStatus"] == "Success" for plan in plans)})
    assigned = any(row["capability"] == "Enabled" and row["assigned_units"] > 0
                   and row["agent_plan_enabled"] for row in evidence)
    return {"state": "assignment_reported" if assigned else "no_active_assignment_visible", "skus": evidence}


def package_id(value):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{2,199}", value):
        raise ValueError("provide the exact approved package ID")
    return value


def catalog(fetch, package=None):
    if package:
        row = fetch(endpoint(f"{CATALOG}/{package_id(package)}"))
        if row["id"] != package:
            raise ValueError("the catalog returned a different package")
        return {"state": "package_read", "blocked": row.get("isBlocked"),
                "catalog_status": row.get("catalogStatus"), "element_types": row.get("elementTypes", [])}
    page = fetch(endpoint(CATALOG, **{"$top": 1}))
    return {"state": "catalog_accessible", "first_page_count": len(page["value"]),
            "has_more": bool(page.get("@odata.nextLink"))}


def permission_diff(fetch, route, caller, resource):
    if route == "registered-s2s":
        return {"state": "owner_registration_evidence_required",
                "required_export_permission": None}
    if not caller["accountEnabled"] or not resource["accountEnabled"]:
        return {"state": "service_principal_disabled"}
    client_object = guid(caller["id"])
    resource_object = guid(resource["id"])
    base = f"/servicePrincipals/{client_object}"

    if route == "standard-s2s":
        role = [row for row in resource["appRoles"] if row["value"] == WRITE and row["isEnabled"]
                and "Application" in row["allowedMemberTypes"]]
        if len(role) != 1:
            return {"state": "observability_role_definition_missing"}
        role_id = guid(role[0]["id"])
        assignments = [row for row in read_list(fetch, endpoint(base + "/appRoleAssignments"))
                       if row["resourceId"].lower() == resource_object]
        if any(row["principalId"].lower() != client_object for row in assignments):
            raise ValueError("app role assignment escaped the intended client")
        granted = {guid(row["appRoleId"]) for row in assignments}
        return {"state": "required_grant_present" if role_id in granted else "required_grant_missing",
                "required_export_permission": WRITE, "additional_resource_permissions": len(granted - {role_id})}

    if not any(row["value"] == WRITE and row["isEnabled"] for row in resource["oauth2PermissionScopes"]):
        return {"state": "observability_scope_definition_missing"}
    grants = [row for row in read_list(fetch, endpoint(base + "/oauth2PermissionGrants"))
              if row["resourceId"].lower() == resource_object]
    if any(row["clientId"].lower() != client_object for row in grants):
        raise ValueError("delegated grant escaped the intended client")
    scopes = {scope for grant in grants for scope in grant["scope"].split()}
    covering = [grant for grant in grants if WRITE in grant["scope"].split()]
    tenant_wide = any(grant["consentType"] == "AllPrincipals" and grant.get("principalId") is None
                      for grant in covering)
    users = {grant["principalId"] for grant in covering if grant["consentType"] == "Principal" and grant.get("principalId")}
    status = "required_grant_present" if tenant_wide else "user_specific_grant_only" if users else "required_grant_missing"
    return {"state": status, "required_export_permission": WRITE, "delegated_tenant_consent": tenant_wide,
            "user_specific_grants": len(users), "additional_resource_permissions": len(scopes - {WRITE})}


def inventory(fetch, tenant, *, app=None, route=None, package=None, check_catalog=False, check_tooling_gateway=False):
    results = {"entitlement": inspect(lambda: entitlement(fetch)),
               "local_agent365_cli": {"state": "installed" if shutil.which("a365") else "not_installed"},
               "telemetry": {"state": "fresh_invocation_and_destination_readback_required"}}

    def visible(service):
        row = service_principal(fetch, service)
        return {"state": "principal_read", "account_enabled": row["accountEnabled"]}

    results["microsoft_managed_cli_principal"] = inspect(lambda: visible(MICROSOFT_CLI))
    results["observability_resource"] = inspect(lambda: visible(OBSERVABILITY))
    if check_tooling_gateway:
        results["tooling_gateway_principal"] = inspect(lambda: visible(TOOLING_GATEWAY))
    if check_catalog or package:
        results["catalog"] = inspect(lambda: catalog(fetch, package))

    if app:
        def check():
            caller = service_principal(fetch, app)
            if not caller["accountEnabled"]:
                return {"state": "service_principal_disabled"}
            if caller.get("appOwnerOrganizationId") != tenant:
                return {"state": "app_owner_evidence_required", "reason": "owner_tenant_not_verified"}
            resource = service_principal(fetch, OBSERVABILITY, permissions=True)
            return permission_diff(fetch, route, caller, resource)

        results["permission_diff"] = inspect(check)
    return results


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--lane", choices=("lab", "corporate"), required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--subscription", required=True)
    parser.add_argument("--app-id", help="Approved tenant-owned agent app ID; never a client secret")
    parser.add_argument("--route", choices=ROUTES)
    parser.add_argument("--package-id")
    parser.add_argument("--check-catalog", action="store_true")
    parser.add_argument("--check-tooling-gateway", action="store_true", help="read the exact Microsoft BYO service principal")
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,59}", args.run) or bool(args.app_id) != bool(args.route):
        parser.error("provide a run alias and supply the app ID and telemetry route together")
    try:
        tenant, subscription = guid(args.tenant), guid(args.subscription)
        app = guid(args.app_id) if args.app_id else None
        package = package_id(args.package_id) if args.package_id else None
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       call("account", "show", "--subscription", subscription))

        def fetch(url):
            return call("rest", "--method", "get", "--url", url, "--subscription", subscription)

        directory = ROOT / ".local" / "agent365" / args.run
        with run_lock(directory):
            checks = inventory(fetch, tenant, app=app, route=args.route, package=package,
                               check_catalog=args.check_catalog, check_tooling_gateway=args.check_tooling_gateway)
            receipt = directory / "readback.json"
            write_once(receipt, {"lane": args.lane, "utc": utc().isoformat(),
                                 "tenant": tenant, "subscription": subscription, "app_id": app,
                                 "route": args.route, "package_id": package, "checks": checks})
        print(json.dumps({"receipt": str(receipt.relative_to(ROOT)),
                          "states": {key: row["state"] for key, row in checks.items()}}))
    except ReadFailure as error:
        parser.exit(2, f"Agent 365 inventory stopped ({error.state})\n")
    except (OSError, ValueError, KeyError, TypeError):
        parser.exit(2, "Agent 365 inventory stopped (invalid target or output).\n")


if __name__ == "__main__":
    main()
