"""Read back approved Azure table retention and regional evidence storage controls."""
import argparse
import os
from pathlib import Path
import re

from agent_audit import load_private
from diagnostic_inventory import API_VERSION as DIAGNOSTIC_API, routing
from scenario import guid, utc, verify_account, write_once
from tenant_preflight import ARM, ReadFailure, WORKSPACE, call, read_list

STORAGE = re.compile(r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}"
                     r"/providers/microsoft\.storage/storageaccounts/[a-z0-9]{3,24}")
TABLE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,99}")
STORAGE_API = "2023-05-01"
WORKSPACE_API = "2023-09-01"


def classify(observed, expected):
    return {"observed": observed, "expected": expected, "matched": observed == expected}


def require_days(value, minimum, maximum):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("retention days are outside the approved input format")
    return value


def table_retention(metadata, workspace_days, approved):
    plan = approved["plan"]
    if plan not in {"Analytics", "Basic", "Auxiliary"}:
        raise ValueError("unknown table plan")
    wanted = {"plan": plan, "total_days": require_days(approved["total_days"], 4 if plan == "Analytics" else 30, 4383)}
    analytics = metadata.get("retentionInDays")
    if analytics == -1 or (analytics is None and metadata.get("retentionInDaysAsDefault") is True):
        analytics = workspace_days
    total = metadata.get("totalRetentionInDays")
    if total == -1 or (total is None and metadata.get("totalRetentionInDaysAsDefault") is True):
        total = analytics
    observed = {"plan": metadata.get("plan"), "total_days": total}
    if plan == "Analytics":
        wanted["analytics_days"] = require_days(approved["analytics_days"], 4, min(730, wanted["total_days"]))
        observed["analytics_days"] = analytics
    return classify(observed, wanted)


def resource_reader(tenant, identifier, subscription, query):
    verify_account({"tenant_id": tenant, "subscription_id": subscription},
                   query("account", "show", "--subscription", subscription))

    def get(resource, api_version, *, is_resource=True):
        if resource.lower() != identifier and not resource.lower().startswith(identifier + "/"):
            raise ValueError("resource read is outside the approved parent scope")
        result = query("rest", "--method", "get", "--url", f"{ARM}{resource}?api-version={api_version}",
                       "--subscription", subscription)
        if is_resource and result["id"].lower() != resource.lower():
            raise ValueError("Azure returned a resource outside the approved scope")
        return result

    return get


def workspace_receipt(tenant, approved, query):
    identifier = approved["id"].lower()
    match = WORKSPACE.fullmatch(identifier)
    tables = approved["tables"]
    if not match or not 1 <= len(tables) <= 25 or not all(TABLE.fullmatch(name) for name in tables):
        raise ValueError("bind one existing workspace and up to 25 exact table names")
    get = resource_reader(tenant, identifier, guid(match[1]), query)
    workspace = get(identifier, WORKSPACE_API)
    if workspace["location"].lower() != approved["region"]:
        raise ValueError("workspace location differs from its approved region")
    results = {}
    for table, desired in tables.items():
        try:
            row = get(f"{identifier}/tables/{table}", WORKSPACE_API)["properties"]
        except ReadFailure as error:
            results[table] = {"matched": False, "state": error.state}
            continue
        results[table] = table_retention(row, workspace["properties"]["retentionInDays"], desired)
    return {"workspace_id": identifier, "region": workspace["location"], "tables": results}


def exact_expiry_rule(rules, prefix, days):
    applicable = []
    for rule in rules:
        definition = rule["definition"]
        prefixes = definition["filters"].get("prefixMatch") or [""]
        if (rule["enabled"] and "blockBlob" in definition["filters"]["blobTypes"]
                and any("delete" in action for action in definition["actions"].values())
                and any(item.startswith(prefix) or prefix.startswith(item) for item in prefixes)):
            applicable.append(definition)
    if len(applicable) != 1:
        return False
    rule, = applicable
    filters = {key: value for key, value in rule["filters"].items() if value}
    return filters == {"blobTypes": ["blockBlob"], "prefixMatch": [prefix]} and rule["actions"] == {
        "baseBlob": {"delete": {"daysAfterModificationGreaterThan": days}},
        "version": {"delete": {"daysAfterCreationGreaterThan": days}},
        "snapshot": {"delete": {"daysAfterCreationGreaterThan": days}},
    }


def storage_receipt(tenant, approved, query):
    account_id = approved["account_id"].lower()
    match = STORAGE.fullmatch(account_id)
    audit_workspace = approved["audit_workspace"].lower()
    mode = approved["diagnostic_mode"]
    if (not match or not WORKSPACE.fullmatch(audit_workspace)
            or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]/[a-zA-Z0-9_-]+(?:/[a-zA-Z0-9_-]+)*/", approved["prefix"])
            or mode not in {"Dedicated", "AzureDiagnostics"}
            or approved["key_source"] not in {"Microsoft.Storage", "Microsoft.Keyvault"}):
        raise ValueError("invalid evidence storage account, exact prefix, key source or diagnostic destination")
    days = require_days(approved["delete_days"], 1, 4383)
    soft_days = require_days(approved["soft_delete_max_days"], 0, 365)
    get = resource_reader(tenant, account_id, guid(match[1]), query)
    account = get(account_id, STORAGE_API)
    properties = account["properties"]
    service_id = account_id + "/blobServices/default"
    blob = get(service_id, STORAGE_API)["properties"]
    container = approved["prefix"].split("/", 1)[0]
    access = get(f"{service_id}/containers/{container}", STORAGE_API)["properties"]
    policy = get(account_id + "/managementPolicies/default", STORAGE_API)["properties"]["policy"]
    audit_path = service_id + "/providers/Microsoft.Insights/"
    scope = guid(match[1])

    def diagnostic_get(url):
        return query("rest", "--method", "get", "--url", url, "--subscription", scope)

    categories = list(read_list(diagnostic_get, f"{ARM}{audit_path}diagnosticSettingsCategories?api-version={DIAGNOSTIC_API}"))
    settings = list(read_list(diagnostic_get, f"{ARM}{audit_path}diagnosticSettings?api-version={DIAGNOSTIC_API}"))
    logs = routing(categories, settings, audit_workspace, mode, {"StorageRead", "StorageWrite", "StorageDelete"})
    key = properties["encryption"]
    key_source = key.get("keySource", "").lower()
    key_vault = key.get("keyvaultproperties") or {}
    deletion = blob.get("deleteRetentionPolicy") or {}
    container_deletion = blob.get("containerDeleteRetentionPolicy") or {}
    observed = {
        "region": account["location"].lower(),
        "secondary_region": (properties.get("secondaryLocation") or "").lower() or None,
        "geo_replication": "GRS" in account["sku"]["name"] or "GZRS" in account["sku"]["name"],
        "private_network": properties.get("publicNetworkAccess") == "Disabled",
        "anonymous_disabled": properties.get("allowBlobPublicAccess") is False and access.get("publicAccess") in {None, "None"},
        "shared_key_disabled": properties.get("allowSharedKeyAccess") is False,
        "approved_key_source": key_source == approved["key_source"].lower(),
        "automatic_cmk_version": key_source == "microsoft.keyvault"
        and bool(key_vault.get("keyname") and key_vault.get("keyvaulturi")) and not key_vault.get("keyversion"),
        "exact_expiry_configured": exact_expiry_rule(policy["rules"], approved["prefix"], days),
        "soft_delete_within_window": all(
            not retention.get("enabled") or type(retention.get("days")) is int and retention["days"] <= soft_days
            for retention in (deletion, container_deletion)
        ),
        "read_write_delete_logging": all(row["state"] == "configured" for row in logs["requested"].values()),
    }
    checks = {name: classify(observed[name], expected) for name, expected in {
        "region": approved["region"], "secondary_region": None, "geo_replication": False, "private_network": True,
        "anonymous_disabled": True, "shared_key_disabled": True, "approved_key_source": True,
        "exact_expiry_configured": True, "soft_delete_within_window": True, "read_write_delete_logging": True,
    }.items()}
    if approved["key_source"] == "Microsoft.Keyvault":
        checks["automatic_cmk_version"] = classify(observed["automatic_cmk_version"], True)
    return {"account_id": account_id, "prefix": approved["prefix"], "checks": checks, "access_log_routes": logs,
            "expiry_and_rotation_runtime_evidence_required": True}


def inspect(binding, query=call):
    tenant = guid(binding["tenant_id"])
    if not 1 <= len(binding["workspaces"]) <= 6:
        raise ValueError("provide one to six approved regional workspaces")
    workspaces = [workspace_receipt(tenant, approved, query) for approved in binding["workspaces"]]
    result = {"workspaces": workspaces, "all_configured_checks_match": all(
        table["matched"] for row in workspaces for table in row["tables"].values())}
    if binding.get("evidence_storage"):
        target = binding["evidence_storage"]
        if not any(row["workspace_id"] == target["audit_workspace"].lower() and row["region"] == target["region"]
                   for row in workspaces):
            raise ValueError("evidence access logs must use one of the verified workspaces in the approved storage region")
        storage = storage_receipt(tenant, target, query)
        result["evidence_storage"] = storage
        result["all_configured_checks_match"] &= all(check["matched"] for check in storage["checks"].values())
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        binding, digest = load_private(args.binding)
        result = inspect(binding) | {"binding_sha256": digest, "observed_utc": utc().isoformat()}
        write_once(args.out, result)
        print(args.out)
        return 0 if result["all_configured_checks_match"] else 2
    except ReadFailure as error:
        parser.exit(2, f"Retention readback stopped ({error.state}).\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Retention readback stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
