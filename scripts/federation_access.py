"""Read declared Azure RBAC permissions for the two approved federation routes."""

import argparse
from datetime import timedelta
from fnmatch import fnmatchcase
from hashlib import sha256
import os
from pathlib import Path
import re
from urllib.parse import urlencode

from agent_audit import load_private
from lab_cost import timestamp
from receipt_signatures import HEX_DIGEST, bounded_file, unique_json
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


QUERY_DENIALS = {"workspace": "InsufficientAccessError", "ledger": "AuthorizationPermissionMismatch"}


def verify_operations(binding, binding_sha, approved, packet, now):
    targets = scope_targets(binding, approved)
    start, end = (timestamp(packet[key]) for key in ("start", "end"))
    if (packet["binding_sha256"] != binding_sha or guid(packet["tenant_id"]) != guid(binding["tenant_id"])
            or not timedelta(0) < end - start <= timedelta(hours=2) or end > now
            or not all(row["scopes"] for row in targets.values())):
        raise ValueError("operations must match the two published route bindings and evidence window")

    expected = {(actor, side, kind) for actor in SIDES for side in SIDES for kind in ("policy", *QUERY_DENIALS)}
    evidence = {}
    correlations = set()
    references = set()
    for row in packet["operations"]:
        actor, side, kind = key = (row["operator_side"], row["target_side"], row["kind"])
        if key not in expected or key in evidence:
            raise ValueError("duplicate or unexpected ownership test")
        own = actor == side
        principal_kind = "release_principal" if kind == "policy" else "investigator_principal"
        correlation = guid(row["correlation_id"])
        source_ref = row["source_ref"]
        if (row["target_id"].lower() != targets[side]["scopes"][kind]
                or guid(row["principal_id"]) != targets[actor][principal_kind]
                or not start <= timestamp(row["observed_utc"]) <= end
                or correlation in correlations or not isinstance(source_ref, str)
                or not source_ref.strip() or source_ref in references):
            raise ValueError("ownership test does not match the exact operator, target or independent source")
        if kind == "policy":
            transition = binding["routes"][side]["policy_transition"]
            previous, proposed = (transition[field] for field in ("previous_sha256", "proposed_sha256"))
            before, after = (row[field] for field in ("before_sha256", "after_sha256"))
            if (previous == proposed or any(not HEX_DIGEST.fullmatch(value) for value in (previous, proposed, before, after))
                    or (own and (row["status"], row["provider_code"], before, after) !=
                        (200, "Succeeded", previous, proposed))
                    or (not own and ((row["status"], row["provider_code"]) != (403, "AuthorizationFailed")
                                     or before != after or before not in (previous, proposed)))):
                raise ValueError("policy publication or cross-scope denial disagrees with the reviewed transition")
        elif (guid(row["request_id"]) != guid(binding["routes"][side]["query_request_id"])
              or (row["status"], row["provider_code"]) != ((200, "Succeeded") if own else (403, QUERY_DENIALS[kind]))
              or type(row["matched_rows"]) is not int or row["matched_rows"] != int(own)):
            raise ValueError("investigation test lacks an exact local witness or explicit cross-scope denial")
        evidence[key] = row["status"]
        correlations.add(correlation)
        references.add(source_ref)

    if set(evidence) != expected:
        raise ValueError("ownership review requires the complete release and investigation matrix")
    return {"tenant_id": guid(binding["tenant_id"]), "paths": len(targets),
            "gateway_ids": {side: row["scopes"]["policy"].split("/apis/")[0] for side, row in targets.items()},
            "distinct_release_operators": len({row["release_principal"] for row in targets.values()}),
            "local_policy_writes": sum(code == 200 for (_, _, kind), code in evidence.items() if kind == "policy"),
            "cross_scope_policy_denials": sum(code == 403 for (_, _, kind), code in evidence.items() if kind == "policy"),
            "local_queries": sum(code == 200 for (_, _, kind), code in evidence.items() if kind != "policy"),
            "cross_scope_query_denials": sum(code == 403 for (_, _, kind), code in evidence.items() if kind != "policy"),
            "independent_source_review_required": True, "live_query_performed": False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--approved-binding-sha256", required=True)
    for name in SIDES:
        parser.add_argument(f"--{name}-state", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--operations", type=Path, help="Reviewed operation projections for offline verification")
    parser.add_argument("--operations-sha256")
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
        tenant = guid(os.environ["LAB_TENANT"])
        if args.operations:
            if not state_evidence or guid(binding["tenant_id"]) != tenant:
                raise ValueError("offline operation review requires both states and the approved tenant")
            observed = bounded_file(args.operations, 2 * 1024 * 1024, private=True)
            fingerprint = sha256(observed).hexdigest()
            if fingerprint != args.operations_sha256:
                raise ValueError("operation projections differ from the reviewed digest")
            result = verify_operations(binding, digest, approved, unique_json(observed), utc()) | {
                "operations_sha256": fingerprint}
        else:
            if args.operations_sha256:
                raise ValueError("provide the operation projections to verify their digest")
            result = verify(binding, approved_tenant=tenant, approved=approved)
        checkpoint_once(args.out, result | {"binding_sha256": digest, "state_snapshots": state_evidence,
                                           "checked_utc": utc().isoformat()})
        print(args.out)
    except (OSError, KeyError, ValueError, TypeError, ReadFailure) as error:
        parser.exit(2, f"Federation access review stopped: {error}\n")


if __name__ == "__main__":
    main()
