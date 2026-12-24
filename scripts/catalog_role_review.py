"""Read the exact catalog identity grant and check visible APIM policy permissions."""

import argparse
import json
from pathlib import Path
import re
from subprocess import SubprocessError

from catalog import API
from catalog_preflight import APIM, CENTER, read_arm, scoped_id
from catalog_release import document_hash
from federation_access import RBAC_VERSION, review_access
from scenario import az, checkpoint_once, guid, utc, verify_account

ROLE = "71522526-b88f-4d52-b57f-d31fc3546d0d"
SENSITIVE_CHECKS = {
    "read_api": ("actions", "microsoft.apimanagement/service/apis/read"),
    "write_global_policy": ("actions", "microsoft.apimanagement/service/policies/write"),
    "delete_global_policy": ("actions", "microsoft.apimanagement/service/policies/delete"),
    "write_api_policy": ("actions", "microsoft.apimanagement/service/apis/policies/write"),
    "delete_api_policy": ("actions", "microsoft.apimanagement/service/apis/policies/delete"),
    "write_operation_policy": ("actions", "microsoft.apimanagement/service/apis/operations/policies/write"),
    "delete_operation_policy": ("actions", "microsoft.apimanagement/service/apis/operations/policies/delete"),
    "write_role_assignment": ("actions", "microsoft.authorization/roleassignments/write"),
}


def collect(tenant, subscriptions, catalog, apim, assignment, api_name, operation_name, fetch=az):
    tenant = guid(tenant)
    approved = {guid(value) for value in subscriptions}
    catalog_sub = scoped_id(catalog, CENTER, approved)
    source_sub = scoped_id(apim, APIM, approved)
    if not all(re.fullmatch(r"[a-z0-9_-]{1,80}", name) for name in (api_name, operation_name)):
        raise ValueError("supply exact APIM API and operation names")
    assignment = guid(assignment)
    scopes = {sub: {"tenant_id": tenant, "subscription_id": sub} for sub in sorted({catalog_sub, source_sub})}
    for scope in scopes.values():
        verify_account(scope, fetch(scope, "account", "show"))

    catalog_state = read_arm(scopes[catalog_sub], catalog, API, fetch)["identity"]
    principal = guid(catalog_state["principalId"])
    if guid(catalog_state["tenantId"]) != tenant or "SystemAssigned" not in {
        kind.strip() for kind in catalog_state["type"].split(",")
    }:
        raise ValueError("catalog system-assigned identity is outside the approved tenant")
    scope = scopes[source_sub]
    assignment_id = f"{apim}/providers/Microsoft.Authorization/roleAssignments/{assignment}"
    grant = read_arm(scope, assignment_id, RBAC_VERSION, fetch)["properties"]
    valid_roles = {
        f"/subscriptions/{source_sub}/providers/microsoft.authorization/roledefinitions/{ROLE}",
        f"/providers/microsoft.authorization/roledefinitions/{ROLE}",
    }
    if (
        grant["scope"].lower() != apim.lower() or guid(grant["principalId"]) != principal
        or grant["principalType"] != "ServicePrincipal" or grant["roleDefinitionId"].lower() not in valid_roles
        or grant.get("condition")
    ):
        raise ValueError("the named assignment is not the exact catalog reader at the APIM service")

    def get(url):
        return fetch(scope, "rest", "--method", "get", "--url", url)

    api = f"{apim}/apis/{api_name}"
    operation_policy = f"{api}/operations/{operation_name}/policies/policy"
    targets = {
        "service": (apim, {"read_api", "write_role_assignment"}),
        "global_policy": (f"{apim}/policies/policy", {"write_global_policy", "delete_global_policy"}),
        "api_policy": (f"{api}/policies/policy", {"write_api_policy", "delete_api_policy"}),
        "operation_policy": (operation_policy, {"write_operation_policy", "delete_operation_policy"}),
    }
    roles = {}
    checks = {
        name: review_access(get, target.lower(), principal, source_sub,
                            {key: SENSITIVE_CHECKS[key] for key in sorted(operations)}, roles)
        for name, (target, operations) in targets.items()
    }
    return {
        "tenant_id": tenant, "catalog_id": catalog, "apim_id": apim, "assignment_id": assignment_id,
        "apim_policy_id": f"{api}/policies/policy", "operation_policy_id": operation_policy,
        "source_mode": "azure_control_plane" if fetch is az else "fixture", "observed_at": utc().isoformat(),
        "assignment_matches": True, "visible_permissions": checks,
        "visible_read_without_policy_writes": (
            checks["service"].get("checks") == {"read_api": "unconditional_assignment",
                                                "write_role_assignment": "no_visible_grant"}
            and all(checks[key].get("checks") == {operation: "no_visible_grant" for operation in targets[key][1]}
                    for key in ("global_policy", "api_policy", "operation_policy"))
        ),
        "effective_denial_verified": False, "publication_performed": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("tenant", "catalog", "apim", "assignment", "api-name", "operation-name"):
        parser.add_argument(f"--{name}", required=True)
    parser.add_argument("--subscription", action="append", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        result = collect(args.tenant, args.subscription, args.catalog, args.apim, args.assignment,
                         args.api_name, args.operation_name)
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, SubprocessError, TypeError, ValueError) as error:
        parser.exit(1, f"Catalog role review failed ({type(error).__name__}). Check the private scope and read access.\n")
    print(json.dumps({"receipt": str(args.out), "sha256": document_hash(result),
                      "visible_read_without_policy_writes": result["visible_read_without_policy_writes"]}))


if __name__ == "__main__":
    main()
