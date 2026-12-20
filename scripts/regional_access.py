"""Exercise regional Log Analytics reader permissions with exact synthetic log rows."""
import argparse
import base64
from datetime import timedelta
import http.client
import json
import os
from pathlib import Path
import re

from agent_audit import hexid, load_private
from federation_azure import INSIGHTS
from lab_cost import timestamp
from scenario import guid, utc, verify_account, write_once
from tenant_preflight import ReadFailure, WORKSPACE, call

AUDIENCE = "https://api.loganalytics.io"
HOST = "api.loganalytics.azure.com"
MATRIX = {
    "team": {"team": "visible", "shared": "denied", "restricted": "denied"},
    "central": {"team": "visible", "shared": "visible", "restricted": "denied"},
    "unauthorized": {"team": "denied", "shared": "denied", "restricted": "denied"},
    "regional_owner": {"restricted": "visible"},
}
WORKSPACES = {"team", "shared", "restricted"}


def approved_scope(binding, now):
    start, end = (timestamp(binding[key]) for key in ("start", "end"))
    if (not re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"])
            or not now - timedelta(days=7) <= start < end <= now or end - start > timedelta(hours=2)):
        raise ValueError("bind an exact run and a recent UTC evidence window of at most two hours")
    tenant = guid(binding["tenant_id"])
    login_subscription = guid(binding["login_subscription"])
    principals = {role: guid(value) for role, value in binding["principals"].items()}
    if set(principals) != set(MATRIX) or len(set(principals.values())) != len(MATRIX):
        raise ValueError("bind four distinct approved test principals")
    scopes = {}
    if set(binding["workspaces"]) != WORKSPACES:
        raise ValueError("bind the team, shared and restricted workspaces")
    for alias, entry in binding["workspaces"].items():
        workspace = entry["workspace_id"].lower()
        insights = entry["insights_id"].lower()
        workspace_match, component_match = WORKSPACE.fullmatch(workspace), INSIGHTS.fullmatch(insights)
        if (not workspace_match or not component_match
                or not re.fullmatch(r"[a-z][a-z0-9]{1,30}", entry["region"])):
            raise ValueError("invalid approved workspace, component or region")
        scopes[alias] = {
            "workspace_id": workspace, "workspace_guid": guid(entry["workspace_guid"]), "insights_id": insights,
            "region": entry["region"], "trace_id": hexid(entry["trace_id"], 32),
            "span_id": hexid(entry["span_id"], 16),
            "workspace_subscription": guid(workspace_match[1]), "component_subscription": guid(component_match[1]),
        }
    for key in ("workspace_id", "workspace_guid", "insights_id", "trace_id"):
        if len({row[key] for row in scopes.values()}) != len(WORKSPACES):
            raise ValueError("use distinct workspace, component and trace bindings for each scope")
    if scopes["restricted"]["region"] in {scopes["team"]["region"], scopes["shared"]["region"]}:
        raise ValueError("the restricted workspace must represent a separate region")
    return tenant, login_subscription, principals, scopes, start, end


def verify_locations(tenant, scopes, query=call):
    subscriptions = {row[key] for row in scopes.values() for key in ("workspace_subscription", "component_subscription")}
    for subscription in sorted(subscriptions):
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       query("account", "show", "--subscription", subscription))
    for scope in scopes.values():
        workspace = query("resource", "show", "--ids", scope["workspace_id"],
                          "--subscription", scope["workspace_subscription"])
        component = query("resource", "show", "--ids", scope["insights_id"],
                          "--subscription", scope["component_subscription"])
        if (workspace["id"].lower() != scope["workspace_id"] or workspace["location"].lower() != scope["region"]
                or guid(workspace["properties"]["customerId"]) != scope["workspace_guid"]
                or component["id"].lower() != scope["insights_id"]
                or component["properties"]["WorkspaceResourceId"].lower() != scope["workspace_id"]):
            raise ValueError("Azure metadata disagrees with the bound workspace, region or component")


def reader_token(tenant, subscription, principal, query=call):
    account = query("account", "show", "--subscription", subscription)
    verify_account({"tenant_id": tenant, "subscription_id": subscription}, account)
    if account["user"]["type"] != "user":
        raise ValueError("use the approved delegated test identity")
    token = query("account", "get-access-token", "--subscription", subscription, "--resource", AUDIENCE)["accessToken"]
    payload = token.split(".")[1]
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    if guid(claims["oid"]) != principal or guid(claims["tid"]) != tenant or claims["aud"].rstrip("/") != AUDIENCE:
        raise ValueError("the Azure CLI token belongs to a different test principal, tenant or audience")
    return token


def query_row(token, scope, start, end):
    statement = f"""AppRequests
| where TimeGenerated >= datetime({start.isoformat()}) and TimeGenerated < datetime({end.isoformat()})
| where _ResourceId =~ '{scope["insights_id"]}'
| where OperationId == '{scope["trace_id"]}' and Id == '{scope["span_id"]}'
| summarize matches=count()"""
    connection = http.client.HTTPSConnection(HOST, timeout=30)
    try:
        connection.request("POST", f"/v1/workspaces/{scope['workspace_guid']}/query",
                           json.dumps({"query": statement}),
                           {"Authorization": "Bearer " + token, "Content-Type": "application/json"})
        response = connection.getresponse()
        status, raw = response.status, response.read(65537)
    finally:
        connection.close()
    if len(raw) > 65536:
        raise ValueError("unexpected response size for a count-only query")
    document = json.loads(raw)
    code = document.get("error", {}).get("code")
    if status == 403 and code == "InsufficientAccessError":
        return "denied"
    if status != 200 or "error" in document:
        return "query_failed"
    table, = document["tables"]
    count_row, = table["rows"]
    matches, = count_row
    if [column["name"] for column in table["columns"]] != ["matches"] or type(matches) is not int:
        raise ValueError("response differs from the count-only query")
    return "visible" if matches == 1 else "missing" if matches == 0 else "duplicate"


def run_reader(binding, role, now, token_reader=reader_token, query=query_row):
    tenant, subscription, principals, scopes, start, end = approved_scope(binding, now)
    principal = principals[role]
    token = token_reader(tenant, subscription, principal)
    observed = {alias: query(token, scopes[alias], start, end) for alias in MATRIX[role]}
    return {"run": binding["run"], "role": role, "principal_id": principal, "observed": observed,
            "passed": observed == MATRIX[role]}


def reconcile(binding, binding_hash, locations, readers, now):
    _, _, principals, scopes, _, end = approved_scope(binding, now)
    expected_regions = {alias: scope["region"] for alias, scope in scopes.items()}
    if (locations["binding_sha256"] != binding_hash or locations["regions"] != expected_regions
            or locations["verified"] is not True or not end <= timestamp(locations["utc"]) <= now):
        raise ValueError("live workspace and component readback is missing or differs from the reviewed binding")
    if set(readers) != set(MATRIX):
        raise ValueError("all approved role receipts are required")
    for role, expected in MATRIX.items():
        receipt = readers[role]
        if (receipt["run"] != binding["run"] or receipt["binding_sha256"] != binding_hash
                or receipt["role"] != role or receipt["principal_id"] != principals[role]
                or receipt["observed"] != expected or receipt["passed"] is not True
                or not end <= timestamp(receipt["utc"]) <= now):
            raise ValueError(f"{role} did not prove the reviewed visibility and denial matrix")
    return {"run": binding["run"], "binding_sha256": binding_hash, "passed": True,
            "tested_visibility": MATRIX, "workspace_regions": expected_regions,
            "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("locations", "reader", "verify"))
    parser.add_argument("--binding", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--role", choices=MATRIX)
    parser.add_argument("--receipts", type=Path)
    args = parser.parse_args()
    try:
        binding, binding_hash = load_private(args.binding)
        now = utc()
        if args.action == "locations":
            tenant, _, _, scopes, _, _ = approved_scope(binding, now)
            verify_locations(tenant, scopes)
            receipt = {"verified": True, "regions": {alias: scope["region"] for alias, scope in scopes.items()}}
        elif args.action == "reader":
            if not args.role:
                raise ValueError("reader mode requires an approved role")
            receipt = run_reader(binding, args.role, now)
        else:
            if not args.receipts:
                raise ValueError("verification requires the location and role receipts")
            locations = load_private(args.receipts / "locations.json")[0]
            readers = {role: load_private(args.receipts / f"{role}.json")[0] for role in MATRIX}
            receipt = reconcile(binding, binding_hash, locations, readers, now)
        write_once(args.out, receipt | {"utc": now.isoformat(), "binding_sha256": binding_hash})
        print(args.out)
        return 0 if receipt.get("passed", True) else 2
    except ReadFailure as error:
        parser.exit(2, f"Azure regional access check stopped ({error.state}).\n")
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, http.client.HTTPException) as error:
        parser.exit(2, f"Regional access check stopped ({type(error).__name__}). Verify the scoped inputs.\n")


if __name__ == "__main__":
    raise SystemExit(main())
