"""Create and remove two unlicensed Entra members for an isolated protected-read run."""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
from urllib.parse import quote

import requests
from azure.core.exceptions import AzureError
from azure.identity import AzureCliCredential

from protected_stage import federation_boundary, outputs
from scenario import RUNS, az, checkpoint_once, digest, guid, lab_cost, provider_override, read, run_lock, utc, verify_account
from verify_federation_identity import assignment_set

GRAPH = "https://graph.microsoft.com/v1.0"
FIELDS = "id,displayName,mailNickname,userPrincipalName,userType,accountEnabled,assignedLicenses"
LABELS = ("A", "B")


def graph_request(credential, method, path, body=None, *, absent_ok=False):
    access = credential.get_token("https://graph.microsoft.com/.default").token
    with requests.request(method, GRAPH + path, json=body, timeout=(5, 20), allow_redirects=False,
                          headers={"Authorization": "Bearer " + access}) as response:
        if response.status_code == 404 and absent_ok:
            return None
        if response.status_code not in (200, 201, 204):
            raise ValueError(f"Graph {method} returned HTTP {response.status_code}")
        return response.json() if response.status_code != 204 else None


def initial_domain(graph):
    domains = graph("GET", "/domains?$select=id,isInitial,isVerified,authenticationType")
    if domains.get("@odata.nextLink"):
        raise ValueError("directory domain inventory was incomplete")
    matches = [row["id"] for row in domains["value"] if row["isInitial"] and row["isVerified"]
               and row["authenticationType"] == "Managed"
               and re.fullmatch(r"[a-z0-9-]+\.onmicrosoft\.com", row["id"])]
    if len(matches) != 1:
        raise ValueError("expected one verified, managed initial Entra domain")
    return matches[0]


def principal(graph, name):
    return graph("GET", f"/users/{quote(name, safe='')}?$select={FIELDS}", absent_ok=True)


def check_member(row, target, *, requested_id=None):
    if (row is None or row["userPrincipalName"] != target["upn"] or row["mailNickname"] != target["nickname"]
            or row["displayName"] != target["display_name"] or row["userType"] != "Member"):
        raise ValueError("Graph user readback differs from the run-owned synthetic account")
    oid = guid(row["id"])
    if requested_id is not None and oid != requested_id:
        raise ValueError("the run-owned account object ID changed")
    return oid


def allocate(graph, directory, run):
    domain = initial_domain(graph)
    suffix = secrets.token_hex(4)
    targets = {}
    for label in LABELS:
        nickname = f"{run}-{suffix}-{label.lower()}"
        targets[label] = {"upn": f"{nickname}@{domain}", "nickname": nickname,
                          "display_name": f"Enterprise Gateway Lab {run} {label} {suffix}"}
    if any(principal(graph, target["upn"]) is not None for target in targets.values()):
        raise ValueError("fresh synthetic account name already exists")
    checkpoint_once(directory / "intent.json", {"run": run, "targets": targets, "utc": utc().isoformat()})
    credentials, subjects = {}, {}
    for label, target in targets.items():
        password = "Aa1!" + secrets.token_urlsafe(30)
        # Persist each generated credential privately before the create, so a delayed reply is recoverable.
        credentials[label] = {"upn": target["upn"], "password": password}
        checkpoint_once(directory / f"credential-{label}.json", credentials[label])
        user = graph("POST", "/users", {
            "accountEnabled": True, "displayName": target["display_name"], "mailNickname": target["nickname"],
            "userPrincipalName": target["upn"], "userType": "Member",
            "passwordProfile": {"password": password, "forceChangePasswordNextSignIn": True},
        })
        oid = guid(user["id"])
        checkpoint_once(directory / f"created-{label}.json", {"id": oid})
        identity = principal(graph, oid)
        subjects[label] = check_member(identity, target, requested_id=oid)
        if identity["accountEnabled"] is not True or identity["assignedLicenses"]:
            raise ValueError("created lab member was disabled or received a license")
    checkpoint_once(directory / "identity-inputs.json", {"subjects": subjects})
    return {"run": run, "subjects_verified": len(subjects), "licensed_subjects": 0}


def retire(graph, directory, run):
    intent_file = directory / "intent.json"
    if not intent_file.is_file():
        raise ValueError("no creation journal exists for this run")
    intent = read(intent_file)
    if intent["run"] != run or set(intent["targets"]) != set(LABELS):
        raise ValueError("identity cleanup scope differs from creation")
    for label, target in intent["targets"].items():
        pattern = rf"{re.escape(run)}-([a-f0-9]{{8}})-{label.lower()}"
        match = re.fullmatch(pattern, target["nickname"])
        if (not match or not re.fullmatch(re.escape(target["nickname"]) + r"@[a-z0-9-]+\.onmicrosoft\.com", target["upn"])
                or target["display_name"] != f"Enterprise Gateway Lab {run} {label} {match[1]}"):
            raise ValueError("refusing deletion outside the synthetic account naming boundary")
        created = directory / f"created-{label}.json"
        oid = guid(read(created)["id"]) if created.is_file() else None
        if user := principal(graph, oid or target["upn"]):
            oid = check_member(user, target, requested_id=oid)
            graph("DELETE", "/users/" + oid, absent_ok=True)
        if principal(graph, target["upn"]) is not None:
            raise ValueError("a synthetic subject remains active in Entra")
        (directory / f"credential-{label}.json").unlink(missing_ok=True)
    result = {"run": run, "active_subjects_remaining": 0, "local_credential_files_removed": True,
              "verified_utc": utc().isoformat()}
    if not (directory / "cleanup.json").is_file():
        checkpoint_once(directory / "cleanup.json", result)
    return result


def collection(graph, path):
    page = graph("GET", path)
    if page.get("@odata.nextLink"):
        raise ValueError("preflight returned a truncated directory collection")
    return page["value"]


def verify_grants(graph, identity, subjects):
    app_names = ("public", "catalog", "records")
    principals = {name: guid(identity[f"{name}_principal_id"]) for name in app_names}
    apps = {name: guid(identity[f"{name}_{'client' if name == 'public' else 'app'}_id"]) for name in app_names}
    if set(subjects) != set(LABELS) or len({guid(value) for value in subjects.values()}) != 2:
        raise ValueError("protected proof requires exactly two distinct Entra members")
    if len(set(principals.values())) != 3 or len(set(apps.values())) != 3:
        raise ValueError("Catalog, Records and public client must be distinct")
    for name, source, scope in (("catalog", "public", "Catalog.Invoke"), ("records", "catalog", "Records.Read")):
        target = principals[name]
        origin = principals[source]
        sp = graph("GET", f"/servicePrincipals/{target}?$select=id,appId,appRoleAssignmentRequired,appRoles,oauth2PermissionScopes")
        if sp["id"] != target or sp["appId"] != apps[name] or sp["appRoleAssignmentRequired"] is not True:
            raise ValueError("resource identity does not require an explicit assignment")
        scopes = [row for row in sp["oauth2PermissionScopes"] if row["isEnabled"]]
        if len(scopes) != 1 or (scopes[0]["value"], scopes[0]["type"]) != (scope, "Admin"):
            raise ValueError("resource exposes a different delegated scope")
        roles = [row for row in sp["appRoles"] if row["isEnabled"]
                 and row["value"] == "Lab.Caller" and row["allowedMemberTypes"] == ["User"]]
        if len(roles) != 1:
            raise ValueError("resource lacks the shared delegated caller role")
        expected = {(subject, guid(roles[0]["id"]), "User") for subject in subjects.values()}
        if assignment_set(collection(graph, f"/servicePrincipals/{target}/appRoleAssignedTo"), target) != expected:
            raise ValueError("resource role assignments differ from the two approved test users")
        grants = collection(graph, f"/servicePrincipals/{origin}/oauth2PermissionGrants")
        observed = {(row.get("principalId"), row["scope"].strip(), row["consentType"], row["resourceId"], row["clientId"])
                    for row in grants}
        expected_grants = {(subject, scope, "Principal", target, origin) for subject in subjects.values()}
        if len(grants) != 2 or observed != expected_grants:
            raise ValueError("delegated consent differs from the approved per-user grants")
    return {"verified_user_roles": 4, "verified_per_user_grants": 4}


def readback(graph, root, directory, run):
    intent = read(directory / "intent.json")
    inputs = directory / "identity-inputs.json"
    if intent["run"] != run or set(intent["targets"]) != set(LABELS) or (directory / "cleanup.json").exists():
        raise ValueError("subject readback requires the active, run-owned identities")
    subjects = read(inputs)["subjects"]
    for label, target in intent["targets"].items():
        row = principal(graph, guid(subjects[label]))
        check_member(row, target, requested_id=subjects[label])
        if row["accountEnabled"] is not True or row["assignedLicenses"]:
            raise ValueError("subject readback found a disabled or licensed member")
    identity = outputs(root, "identity")["protected_route"]
    verified = verify_grants(graph, identity, subjects)
    config = {field: guid(identity[field]) for field in (
        "tenant_id", "catalog_app_id", "records_app_id", "public_client_id",
    )} | {"subjects": subjects}
    if config["tenant_id"] != read(root / "binding.json")["tenant_id"]:
        raise ValueError("sign-in config differs from the bound tenant")
    login = directory / "login-config.json"
    if login.exists() or login.is_symlink():
        if login.is_symlink() or login.stat().st_mode & 0o077 or read(login) != config:
            raise ValueError("existing login config differs from the verified identity stage")
    else:
        checkpoint_once(login, config)
    return verified | {"run": run, "identity_inputs_sha256": digest(inputs),
                       "login_config_sha256": digest(login), "verified_utc": utc().isoformat()}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("create", "verify", "cleanup"))
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or provider_override():
        parser.error("use a reviewed disposable lab run and the scoped Azure CLI context")
    root = RUNS / args.run
    directory = root / "subjects"
    try:
        with run_lock(root):
            manifest = read(root / "binding.json")
            if manifest["run"] != args.run:
                raise ValueError("run binding mismatch")
            federation_boundary(manifest)
            verify_account(manifest, az(manifest, "account", "show"))
            with AzureCliCredential(tenant_id=manifest["tenant_id"], process_timeout=15) as credential:
                def graph(method, path, body=None, *, absent_ok=False):
                    return graph_request(credential, method, path, body, absent_ok=absent_ok)

                if args.action == "cleanup":
                    if directory.is_symlink() or directory.stat().st_mode & 0o077:
                        raise ValueError("the subject journal must be private")
                    output = retire(graph, directory, args.run)
                elif args.action == "verify":
                    if directory.is_symlink() or directory.stat().st_mode & 0o077:
                        raise ValueError("the subject journal must be private")
                    output = readback(graph, root, directory, args.run)
                else:
                    remaining = (lab_cost.timestamp(manifest["expires_at"]) - utc()).total_seconds()
                    if not 60 < remaining <= 7200 or (root / "cleanup.json").exists():
                        raise ValueError("require a fresh lab lease of at most two hours")
                    directory.mkdir(mode=0o700)
                    try:
                        output = allocate(graph, directory, args.run)
                    except (Exception, KeyboardInterrupt):
                        if (directory / "intent.json").exists():
                            retire(graph, directory, args.run)
                        raise
        print(json.dumps(output))
    except (AzureError, OSError, ValueError, TypeError, KeyError, requests.RequestException) as error:
        parser.exit(2, f"Protected subjects stopped ({type(error).__name__}). Check the private run before proceeding.\n")


if __name__ == "__main__":
    main()
