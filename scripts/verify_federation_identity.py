"""Verify the dedicated federation registrations and grants using read-only Graph calls."""
import argparse
import json
import os
from pathlib import Path

from federation import CLIENTS, guid, read, require
from scenario import utc, verify_account, write_once
from tenant_preflight import GRAPH, ReadFailure, call, read_list

DEFAULT_ROLE = "00000000-0000-0000-0000-000000000000"
ROLES = {"reader": "Mcp.Reader", "analyst": "Mcp.Analyst"}


def collection(fetch, path):
    return list(read_list(fetch, GRAPH + path))


def assignment_set(rows, resource):
    assignments = [(row["principalId"], row["appRoleId"], row["principalType"]) for row in rows
                   if row["resourceId"] == resource]
    require(len(assignments) == len(rows) == len(set(assignments)),
            "role readback contains duplicate or unrelated resources")
    return set(assignments)


def verify(identity, actors, gateway, fetch):
    require(set(identity["clients"]) == set(CLIENTS) and set(actors) == set(ROLES),
            "supply all three approved clients and exactly two actor roles")
    actors = {role: guid(user) for role, user in actors.items()}
    require(len(set(actors.values())) == 2, "Reader and Analyst must be different")
    api_id = guid(identity["catalog_app_id"])
    resource = guid(identity["catalog_principal_id"])
    gateway_role = guid(identity["catalog_gateway_role_id"])
    expected_role_ids = {name: guid(identity["role_ids"][name]) for name in ROLES.values()}
    expected_role_ids["Gateway.Forward"] = gateway_role
    require(identity["scope"] == f"api://{api_id}/Mcp.Invoke"
            and len(set(expected_role_ids.values())) == 3, "unexpected scoped API contract")
    sp = fetch(f"{GRAPH}/servicePrincipals/{resource}?$select=id,appId,appRoleAssignmentRequired,appRoles,oauth2PermissionScopes")
    require(sp["id"] == resource and sp["appId"] == api_id and sp["appRoleAssignmentRequired"] is True,
            "resource principal or required assignment differs")
    roles = [(row["value"], row["id"], tuple(row["allowedMemberTypes"])) for row in sp["appRoles"] if row["isEnabled"]]
    expected_roles = [(name, role_id, ("Application" if name == "Gateway.Forward" else "User",))
                      for name, role_id in expected_role_ids.items()]
    require(sorted(roles) == sorted(expected_roles), "resource app roles differ from the approved contract")
    scopes = [row["value"] for row in sp["oauth2PermissionScopes"] if row["isEnabled"] and row["type"] == "Admin"]
    require(scopes == ["Mcp.Invoke"] and sum(row["isEnabled"] for row in sp["oauth2PermissionScopes"]) == 1,
            "resource must expose exactly one enabled admin-consented scope")
    expected = {(actors[role], expected_role_ids[name], "User") for role, name in ROLES.items()}
    if gateway:
        expected.add((guid(gateway), gateway_role, "ServicePrincipal"))
    assignments = collection(fetch, f"/servicePrincipals/{resource}/appRoleAssignedTo")
    require(assignment_set(assignments, resource) == expected, "resource assignments differ from the approved subjects")

    clients = identity["clients"]
    applications = {guid(row["client_id"]) for row in clients.values()}
    principals = {guid(row["principal_id"]) for row in clients.values()}
    require(len(applications) == len(principals) == 3 and api_id not in applications and resource not in principals,
            "OAuth registrations and principals must be distinct from each other and the resource")
    for surface, binding in clients.items():
        client_id, principal = guid(binding["client_id"]), guid(binding["principal_id"])
        object_id = guid(binding["object_id"])
        app = fetch(f"{GRAPH}/applications/{object_id}?$select=id,appId,signInAudience,publicClient,web,spa")
        mode = {"public": "publicClient", "web": "web"}[binding["registration"]]
        callbacks = {key: (app.get(key) or {}).get("redirectUris", []) for key in ("publicClient", "web", "spa")}
        require(binding["redirect_uri"], f"{surface}: hosted callback still needs approval and binding")
        require(app["id"] == object_id and app["appId"] == client_id and app["signInAudience"] == "AzureADMyOrg"
                and callbacks[mode] == [binding["redirect_uri"]]
                and not any(uris for key, uris in callbacks.items() if key != mode),
                f"{surface}: client application or callback readback differs")
        client = fetch(f"{GRAPH}/servicePrincipals/{principal}?$select=id,appId,appRoleAssignmentRequired")
        require(client["id"] == principal and client["appId"] == client_id and client["appRoleAssignmentRequired"] is True,
                f"{surface}: client principal or required assignment differs")
        assignments = collection(fetch, f"/servicePrincipals/{principal}/appRoleAssignedTo")
        require(assignment_set(assignments, principal) == {(actor, DEFAULT_ROLE, "User") for actor in actors.values()},
                f"{surface}: eligible sign-ins differ from the approved users")
        grants = collection(fetch, f"/servicePrincipals/{principal}/oauth2PermissionGrants")
        expected_grants = {(actor, "Principal", "Mcp.Invoke", principal, resource) for actor in actors.values()}
        observed = {(row["principalId"], row["consentType"], row["scope"].strip(), row["clientId"], row["resourceId"])
                    for row in grants}
        require(len(grants) == len(expected_grants) and observed == expected_grants,
                f"{surface}: delegated consent differs from the two approved users")

    return {"state": "verified_with_gateway" if gateway else "verified_before_gateway", "user_roles": 2,
            "client_registrations": len(clients), "principal_grants": len(clients) * len(actors)}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--actors", type=Path, required=True)
    parser.add_argument("--subscription", required=True)
    parser.add_argument("--gateway-principal")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        identity, binding_hash = read(args.identity)
        actors, actors_hash = read(args.actors)
        tenant, subscription = guid(identity["tenant_id"]), guid(args.subscription)
        slots = ("LAB_PLATFORM_SUBSCRIPTION", "LAB_DOMAIN_SUBSCRIPTION")
        require(tenant == guid(os.environ["LAB_TENANT"]) and subscription in {guid(os.environ[key]) for key in slots},
                "identity readback is outside the approved lab boundary")
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       call("account", "show", "--subscription", subscription))

        def fetch(url):
            return call("rest", "--method", "get", "--url", url, "--subscription", subscription)

        result = verify(identity, actors, args.gateway_principal, fetch)
        write_once(args.out, result | {"utc": utc().isoformat(), "identity_sha256": binding_hash, "actors_sha256": actors_hash})
    except ReadFailure as error:
        parser.exit(2, f"Graph or account read failed: {error.state}\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Federation identity verification stopped: {error}\n")


if __name__ == "__main__":
    main()
