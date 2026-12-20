"""Read declared Azure RBAC permissions for the two approved federation routes."""

import argparse
from fnmatch import fnmatchcase
from hashlib import sha256
import os
from pathlib import Path
import re
from urllib.parse import urlencode

from agent_audit import load_private
from scenario import checkpoint_once, guid, rg_scope, utc, verify_account
from tenant_preflight import ARM, ReadFailure, call, read_list


SIDES = ("platform", "domain")
RBAC_VERSION = "2022-04-01"
CHECKS = {
    "policy": {"publish": ("actions", "microsoft.apimanagement/service/apis/policies/write"),
               "delete": ("actions", "microsoft.apimanagement/service/apis/policies/delete"),
               "delegate": ("actions", "microsoft.authorization/roleassignments/write")},
    "workspace": {"query": ("actions", "microsoft.operationalinsights/workspaces/query/read"),
                  "workspace_change": ("actions", "microsoft.operationalinsights/workspaces/write")},
    "ledger": {"query": ("dataActions", "microsoft.storage/storageaccounts/tableservices/tables/entities/read"),
               "ledger_change": ("dataActions", "microsoft.storage/storageaccounts/tableservices/tables/entities/write"),
               "ledger_delete": ("dataActions", "microsoft.storage/storageaccounts/tableservices/tables/entities/delete")},
}


def scope_targets(binding, approved):
    if set(binding["routes"]) != set(SIDES):
        raise ValueError("provide one platform and one domain route")
    targets = {}
    for name in SIDES:
        row = binding["routes"][name]
        subscription = guid(row["subscription_id"])
        if subscription != approved[name]:
            raise ValueError("route is outside the approved subscription")
        run = row.get("run")
        scopes = {}
        if run is not None:
            if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
                raise ValueError("use an exact disposable run alias")
            root = f"{rg_scope(row).lower()}/providers"
            scopes = {"policy": f"{root}/microsoft.apimanagement/service/{run}-apim/apis/hf-lab/policies/policy",
                      "workspace": f"{root}/microsoft.operationalinsights/workspaces/{run}-logs",
                      "ledger": f"{root}/microsoft.storage/storageaccounts/eg{run[3:]}audit/"
                                "tableservices/default/tables/federationcalls"}
        targets[name] = {"subscription": subscription, "scopes": scopes,
                         "release_principal": guid(row["release_principal"]) if run else None,
                         "investigator_principal": guid(row["investigator_principal"]) if run else None}
    if bool(targets["platform"]["scopes"]) != bool(targets["domain"]["scopes"]):
        raise ValueError("review both published routes or run a subscription-only preflight")
    if targets["platform"]["scopes"]:
        publishers = {row["release_principal"] for row in targets.values()}
        investigators = {row["investigator_principal"] for row in targets.values()}
        if len(publishers) != 2 or publishers & investigators:
            raise ValueError("use separate release principals and independent investigators")
    return targets


def review_states(binding, approved, states):
    targets = scope_targets(binding, approved)
    if not all(row["scopes"] for row in targets.values()) or set(states) != set(SIDES):
        raise ValueError("state comparison requires both published route bindings and both snapshots")
    observed = {}
    for side, row in targets.items():
        state, digest = states[side]
        if state["version"] != 4 or type(state["serial"]) is not int or state["serial"] < 1:
            raise ValueError("expected a populated Terraform version 4 state snapshot")
        lineage = guid(state["lineage"])
        expected = {"azurerm_api_management": row["scopes"]["policy"].split("/apis/")[0],
                    "azurerm_log_analytics_workspace": row["scopes"]["workspace"]}
        for kind, identifier in expected.items():
            ids = [instance["attributes"]["id"].lower() for resource in state["resources"]
                   if resource["mode"] == "managed" and resource["type"] == kind
                   for instance in resource["instances"]]
            if ids != [identifier]:
                raise ValueError(f"{side}: state ownership does not match the exact gateway or workspace")
        observed[side] = {"snapshot_sha256": digest, "lineage_sha256": sha256(lineage.encode()).hexdigest(),
                          "serial": state["serial"]}
    if observed["platform"]["lineage_sha256"] == observed["domain"]["lineage_sha256"]:
        raise ValueError("the two Terraform states share a lineage")
    return observed


def grants(permission, kind, operation):
    exclusions = "notActions" if kind == "actions" else "notDataActions"
    return (any(fnmatchcase(operation, pattern.lower()) for pattern in permission[kind])
            and not any(fnmatchcase(operation, pattern.lower()) for pattern in permission[exclusions]))


def assigned_permissions(fetch, target, principal, subscription, roles):
    parameters = urlencode({"api-version": RBAC_VERSION, "$filter": f"atScope() and assignedTo('{principal}')"})
    url = f"{ARM}{target}/providers/Microsoft.Authorization/roleAssignments?{parameters}"
    for row in read_list(fetch, url):
        assignment = row["properties"]
        assigned_principal = guid(assignment["principalId"])
        if assigned_principal != principal and assignment.get("principalType") != "Group":
            raise ValueError("returned assignment does not match the approved principal or an expanded group")
        scope, role = assignment["scope"].lower().rstrip("/"), assignment["roleDefinitionId"].lower()
        # The API expands group membership. Management-group ancestry needs owner evidence and stays conditional.
        management_group = bool(re.fullmatch(r"/providers/microsoft\.management/managementgroups/[a-z0-9_.()-]+", scope))
        if not (target == scope or target.startswith(scope + "/") or management_group):
            raise ValueError("an assignment is outside the requested scope ancestry")
        if not re.fullmatch(rf"(?:/subscriptions/{subscription})?"
                            r"/providers/microsoft\.authorization/roledefinitions/[a-f0-9-]{36}", role):
            raise ValueError("role definition is outside the approved subscription or global definition set")
        if role not in roles:
            definition = fetch(f"{ARM}{role}?api-version={RBAC_VERSION}")
            if definition["id"].lower() != role:
                raise ValueError("Azure returned a different role definition")
            roles[role] = definition["properties"]["permissions"]
        conditional = bool(assignment.get("condition")) or management_group
        yield role, conditional, roles[role]


def review_access(fetch, target, principal, subscription, checks, roles):
    try:
        assignments = list(assigned_permissions(fetch, target, principal, subscription, roles))
    except ReadFailure as error:
        return {"state": error.state}
    result = {}
    for name, (kind, action) in checks.items():
        matches = [conditional for _, conditional, permissions in assignments
                   if any(grants(rule, kind, action) for rule in permissions)]
        result[name] = ("unconditional_assignment" if False in matches else
                        "conditional_assignment" if matches else "no_visible_grant")
    return {"state": "assignments_read", "checks": result}


def verify(binding, *, approved_tenant, approved, query=call):
    tenant = guid(binding["tenant_id"])
    if tenant != guid(approved_tenant) or set(approved) != set(SIDES) or len(set(approved.values())) != 2:
        raise ValueError("use the two independently approved subscriptions under one lab tenant")
    targets = scope_targets(binding, approved)
    for row in targets.values():
        subscription = row["subscription"]
        verify_account({"subscription_id": subscription, "tenant_id": tenant},
                       query("account", "show", "--subscription", subscription))

    result = {"subscriptions": {}, "access": {}, "effective_permissions": "requires_independent_live_probes"}
    for name, row in targets.items():
        subscription = row["subscription"]

        def fetch(url):
            return query("rest", "--method", "get", "--url", url, "--subscription", subscription)

        provider = f"{ARM}/subscriptions/{subscription}/providers/Microsoft.ApiManagement?api-version=2021-04-01"
        try:
            provider_info = fetch(provider)
            if provider_info["namespace"].lower() != "microsoft.apimanagement":
                raise ValueError("unexpected provider metadata")
            result["subscriptions"][name] = {"apim_registration": provider_info["registrationState"]}
        except ReadFailure as error:
            result["subscriptions"][name] = {"apim_registration": error.state}

        roles = {}
        for kind, scope in row["scopes"].items():
            for actor, actor_row in targets.items():
                for job in ("release", "investigator"):
                    key = f"{actor}.{job}.on.{name}.{kind}"
                    result["access"][key] = review_access(fetch, scope, actor_row[f"{job}_principal"], subscription,
                                                         CHECKS[kind], roles)
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--approved-binding-sha256", required=True)
    for name in SIDES:
        parser.add_argument(f"--{name}-state", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        binding, digest = load_private(args.binding)
        if digest != args.approved_binding_sha256:
            raise ValueError("binding differs from the approved digest")
        approved = {name: guid(os.environ[f"LAB_{name.upper()}_SUBSCRIPTION"]) for name in SIDES}
        paths = {name: getattr(args, f"{name}_state") for name in SIDES}
        if any(paths.values()) and not all(paths.values()):
            raise ValueError("supply both private Terraform state snapshots for comparison")
        state_evidence = (review_states(binding, approved, {name: load_private(path) for name, path in paths.items()})
                          if all(paths.values()) else None)
        result = verify(binding, approved_tenant=os.environ["LAB_TENANT"], approved=approved)
        checkpoint_once(args.out, result | {"binding_sha256": digest, "state_snapshots": state_evidence,
                                           "checked_utc": utc().isoformat()})
        print(args.out)
    except (OSError, KeyError, ValueError, TypeError, ReadFailure) as error:
        parser.exit(2, f"Federation access review stopped: {error}\n")


if __name__ == "__main__":
    main()
