"""Reconcile scoped Azure API Management MCP servers with owners and Agent 365 inventory."""

import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import re
from urllib.parse import urlencode

from agent_audit import load_private
from lab_cost import timestamp
from scenario import ROOT, checkpoint_once, guid, run_lock, utc, verify_account
from tenant_preflight import ARM, ReadFailure, call, read_list, validate_targets

API = "2025-09-01-preview"
SERVICE = "microsoft.apimanagement/service"
ID = re.compile(
    r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}/providers/"
    r"microsoft\.apimanagement/service/[a-z0-9][a-z0-9-]{0,49}(/apis/[a-z0-9_.;-]{1,256})?"
)
V2 = {"basicv2", "standardv2", "premiumv2"}


def scoped_id(value, subscriptions, *, server=False):
    identifier = value.lower()
    match = ID.fullmatch(identifier)
    if not match or match[1] not in subscriptions or bool(match[2]) != server:
        raise ValueError("resource ID is outside the approved APIM inventory scope")
    return identifier


def owner_bindings(rows, subscriptions):
    result = {}
    for row in rows:
        match = ID.fullmatch(row["id"].lower())
        identifier = scoped_id(row["id"], subscriptions, server=bool(match and match[2]))
        if identifier in result or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,63}", row["owner"]):
            raise ValueError("duplicate resource or invalid approved owner alias")
        result[identifier] = row["owner"]
    return result


def registry_rows(document, tenant, subscriptions, now):
    if document is None:
        return None
    if guid(document["tenant_id"]) != tenant or not timedelta() <= now - timestamp(document["observed_at"]) <= timedelta(hours=24):
        raise ValueError("Agent 365 owner observation has the wrong tenant or is older than 24 hours")
    result = {}
    for row in document["servers"]:
        identifier = scoped_id(row["id"], subscriptions, server=True)
        if (identifier in result or row["state"] not in {"available", "blocked", "pending", "unknown"}
                or not row["registry_reference"].strip() or len(row["registry_reference"]) > 200):
            raise ValueError("duplicate or invalid Agent 365 owner observation")
        result[identifier] = {"state": row["state"], "registry_reference": row["registry_reference"]}
    return result


def gateway_inventory(query, subscription):
    rows = query("resource", "list", "--subscription", subscription, "--resource-type",
                 "Microsoft.ApiManagement/service", "--query", "[].{id:id,type:type}")
    if not isinstance(rows, list):
        raise ValueError("unexpected Azure gateway inventory payload")
    ids = [scoped_id(row["id"], {subscription}) for row in rows if row["type"].lower() == SERVICE]
    if len(set(ids)) != len(rows):
        raise ValueError("gateway inventory contains an unexpected type or duplicates")
    return sorted(ids)


def read_gateway(gateway, fetch, subscriptions, owners, registry):
    service = fetch(f"{ARM}{gateway}?api-version=2024-05-01")
    if service["id"].lower() != gateway:
        raise ValueError("APIM service returned the wrong resource")
    platform = service["sku"]["name"]
    params = urlencode({"api-version": API, "$filter": "type eq 'mcp'"})
    result = {
        "id": gateway, "owner": owners.get(gateway), "sku": platform, "region": service["location"].lower(),
        "agent365_v2_server_controls_supported": platform.lower() in V2,
        "public_network_access": service["properties"].get("publicNetworkAccess"), "servers": [],
    }
    seen = set()
    try:
        for row in read_list(fetch, f"{ARM}{gateway}/apis?{params}"):
            identifier = scoped_id(row["id"], subscriptions, server=True)
            if (identifier in seen or identifier.rsplit("/apis/", 1)[0] != gateway
                    or row["type"].lower() != SERVICE + "/apis" or row["properties"]["type"].lower() != "mcp"):
                raise ValueError("unexpected APIM MCP server resource, parent or duplicate")
            seen.add(identifier)
            registration = registry.get(identifier, {"state": "not_observed"}) if registry is not None else {
                "state": "owner_observation_required"}
            result["servers"].append({"id": identifier, "owner": owners.get(identifier), "agent365": registration})
    except ReadFailure as error:
        return result | {"server_inventory": error.state, "servers": []}
    return result | {"server_inventory": "inventory_read" if seen else "no_visible_mcp_servers"}


def report(tenant, subscriptions, owners, registry, *, query=call, gateways=()):
    for subscription in subscriptions:
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       query("account", "show", "--subscription", subscription))
    selected = sorted({scoped_id(gateway, subscriptions) for gateway in gateways})
    if len(selected) != len(gateways):
        raise ValueError("duplicate approved gateway")
    rows = {}
    for subscription in subscriptions:
        try:
            ids = ([gateway for gateway in selected if gateway.split("/")[2] == subscription]
                   if selected else gateway_inventory(query, subscription))
        except ReadFailure as error:
            rows[subscription] = {"state": error.state, "gateways": []}
            continue

        def fetch(url):
            return query("rest", "--method", "get", "--url", url, "--subscription", subscription)

        details = []
        for gateway in ids:
            try:
                details.append(read_gateway(gateway, fetch, subscriptions, owners, registry))
            except ReadFailure as error:
                details.append({"id": gateway, "owner": owners.get(gateway), "server_inventory": error.state,
                                "servers": []})
        rows[subscription] = {"state": "inventory_read" if ids else
                              ("outside_gateway_selection" if selected else "no_visible_gateways"), "gateways": details}
    gateway_rows = [gateway for row in rows.values() for gateway in row["gateways"]]
    observed = {server["id"] for gateway in gateway_rows for server in gateway["servers"]}
    owned_candidates = observed | {gateway["id"] for gateway in gateway_rows if "sku" in gateway}
    return {"subscriptions": rows, "registry_mode": "owner_observation" if registry is not None else "not_supplied",
            "registry_rows_without_azure_match": sorted(set(registry or {}) - observed),
            "owner_rows_without_azure_match": sorted(set(owners) - owned_candidates),
            "runtime_enforcement": "not_measured"}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--lane", choices=("lab", "corporate"), required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--subscription", action="append", required=True)
    parser.add_argument("--gateway", action="append", default=[])
    parser.add_argument("--owners", type=Path)
    parser.add_argument("--registry-observation", type=Path)
    args = parser.parse_args()
    if not re.fullmatch(r"[a-z][a-z0-9-]{2,59}", args.run):
        parser.error("invalid run alias")
    try:
        tenant, subscriptions = validate_targets(args.tenant, args.subscription, [])
        owner_file, owner_hash = load_private(args.owners) if args.owners else (None, None)
        registry_file, registry_hash = load_private(args.registry_observation) if args.registry_observation else (None, None)
        if owner_file is not None and guid(owner_file["tenant_id"]) != tenant:
            raise ValueError("owner map belongs to a different tenant")
        owners = owner_bindings(owner_file["resources"], subscriptions) if owner_file is not None else {}
        now = utc()
        result = report(tenant, subscriptions, owners, registry_rows(registry_file, tenant, subscriptions, now),
                        gateways=args.gateway)
        output = ROOT / ".local" / "tenant-preflight" / args.run
        with run_lock(output):
            checkpoint_once(output / "apim-mcp-inventory.json", result | {
                "observed_at": now.isoformat(), "lane": args.lane, "tenant": tenant,
                "owner_map_sha256": owner_hash, "registry_observation_sha256": registry_hash,
            })
        print(json.dumps({state: sum(row["state"] == state for row in result["subscriptions"].values())
                          for state in sorted({row["state"] for row in result["subscriptions"].values()})}))
    except ReadFailure as error:
        parser.exit(2, f"APIM MCP inventory stopped ({error.state}).\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"APIM MCP inventory stopped: {error}.\n")


if __name__ == "__main__":
    main()
