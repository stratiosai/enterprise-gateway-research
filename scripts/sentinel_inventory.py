"""Read approved Sentinel workspaces, analytics inventory and Defender workspace roles."""

import argparse
from collections import Counter
from datetime import timedelta
import json
import os
from pathlib import Path
import re

from agent_audit import load_private
from lab_cost import timestamp
from scenario import checkpoint_once, guid, provider_override, utc, verify_account
from tenant_preflight import ARM, WORKSPACE, ReadFailure, call, collection, validate_targets, workspace_details

API = "2025-09-01"
APP_INSIGHTS = re.compile(
    r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]+/providers/"
    r"microsoft\.insights/components/[a-z0-9_.()-]+", re.I,
)


def read_role_evidence(document, tenant, subscriptions, now):
    if document is None:
        return {}
    age = now - timestamp(document["observed_at"])
    if guid(document["tenant_id"]) != tenant or not timedelta() <= age <= timedelta(hours=24):
        raise ValueError("Defender workspace role evidence needs the approved tenant and a recent UTC readback")
    roles = {}
    for row in document["workspaces"]:
        identifier = row["id"].lower()
        validate_targets(tenant, subscriptions, [identifier])
        if (identifier in roles or row["role"] not in {"primary", "secondary", "disconnected"}
                or not row["source_reference"].strip()):
            raise ValueError("invalid or duplicate Defender workspace role evidence")
        roles[identifier] = {"role": row["role"], "source_reference": row["source_reference"]}
    if sum(row["role"] == "primary" for row in roles.values()) > 1:
        raise ValueError("owner evidence contains more than one primary Sentinel workspace")
    return roles


def inspect_workspace(workspace, fetch, role):
    result = {"id": workspace, "workspace": workspace_details(fetch, workspace), "defender_portal": role or {
        "role": "owner_readback_required"}}
    if result["workspace"]["state"] != "inventory_read":
        return result
    scope = f"{workspace}/providers/Microsoft.SecurityInsights"
    onboarding = f"{scope}/onboardingStates/default"
    try:
        response = fetch(f"{ARM}{onboarding}?api-version={API}")
        if response["id"].lower() != onboarding.lower():
            raise ValueError("Sentinel onboarding readback is outside the reviewed workspace")
        result["sentinel_onboarding"] = "observed"
    except ReadFailure as error:
        return result | {"sentinel_onboarding": error.state}
    result["connectors"] = collection(fetch, f"{ARM}{scope}/dataConnectors?api-version={API}",
                                      lambda rows: {"kinds": dict(Counter(row["kind"] for row in rows))})
    result["analytics_rules"] = collection(fetch, f"{ARM}{scope}/alertRules?api-version={API}", lambda rows: {
        "count": len(rows),
        "enabled": sum(row.get("properties", {}).get("enabled") is True for row in rows),
        "kinds": dict(Counter(row["kind"] for row in rows)),
    })
    return result


def inventory(tenant, subscriptions, workspaces, roles, *, target=None, components=(), query=call):
    validate_targets(tenant, subscriptions, workspaces + ([target] if target else []))
    for subscription in subscriptions:
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       query("account", "show", "--subscription", subscription))
    if len(set(workspaces)) != len(workspaces) or len(set(components)) != len(components):
        raise ValueError("workspace and component selections must be distinct")
    for component in components:
        match = APP_INSIGHTS.fullmatch(component)
        if not match or match[1].lower() not in subscriptions:
            raise ValueError("Application Insights component is outside the approved subscriptions")

    def scoped_get(url, subscription):
        return query("rest", "--method", "get", "--url", url, "--subscription", subscription)

    summaries, rows = {}, {}
    for subscription in subscriptions:
        if workspaces:
            ids = [item for item in workspaces if WORKSPACE.fullmatch(item)[1].lower() == subscription]
            state = "explicit_scope" if ids else "outside_workspace_selection"
        else:
            try:
                found = query("resource", "list", "--subscription", subscription, "--resource-type",
                              "Microsoft.OperationalInsights/workspaces", "--query", "[].{id:id}")
            except ReadFailure as error:
                summaries[subscription] = error.state
                continue
            if not isinstance(found, list) or len(found) > 20:
                raise ValueError("use exact workspace IDs when the discovery scope is larger than 20")
            ids = [entry["id"].lower() for entry in found]
            if len(set(ids)) != len(ids):
                raise ValueError("Azure workspace list contains duplicate IDs")
            validate_targets(tenant, [subscription], ids)
            state = "inventory_read" if ids else "no_visible_workspaces"
        summaries[subscription] = state
        for workspace in ids:
            rows[workspace] = inspect_workspace(workspace, lambda url: scoped_get(url, subscription), roles.get(workspace))
    sources = []
    for component in components:
        subscription = APP_INSIGHTS.fullmatch(component)[1].lower()
        try:
            item = scoped_get(f"{ARM}{component}?api-version=2020-02-02", subscription)
            if item["id"].lower() != component:
                raise ValueError("source component readback crossed the approved scope")
            destination = (item["properties"].get("WorkspaceResourceId") or "").lower()
            sources.append({"id": component, "region": item["location"], "workspace": destination or None,
                            "state": "target_matched" if destination and destination == target else "different_destination"})
        except ReadFailure as error:
            sources.append({"id": component, "state": error.state})
    target_row = rows.get(target, {})
    primary = next((key for key, value in roles.items() if value["role"] == "primary"), None)
    visibility = bool(target_row.get("sentinel_onboarding") == "observed"
                      and primary and rows.get(primary, {}).get("sentinel_onboarding") == "observed"
                      and target_row["defender_portal"]["role"] in {"primary", "secondary"}
                      and target_row["connectors"]["state"] in {"inventory_read", "empty_inventory"}
                      and target_row["analytics_rules"]["state"] in {"inventory_read", "empty_inventory"}
                      and sources and all(source["state"] == "target_matched" and
                                          source["region"].lower() == target_row["workspace"]["region"].lower()
                                          for source in sources))
    return {"subscriptions": summaries, "workspaces": rows, "observed_defender_primary": primary, "target": target,
            "target_sources": sources, "workspace_configuration_review_matched": visibility,
            "live_incident_and_ingestion_verified": False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--subscription", action="append", required=True)
    parser.add_argument("--workspace", action="append", default=[])
    parser.add_argument("--target")
    parser.add_argument("--source-component", action="append", default=[])
    parser.add_argument("--defender-roles", type=Path)
    parser.add_argument("--defender-roles-sha256")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if provider_override() or bool(args.defender_roles) != bool(args.defender_roles_sha256):
        parser.error("use the approved Azure CLI configuration and supply any role evidence with its approved digest")
    try:
        workspaces = [item.lower() for item in args.workspace]
        target = args.target.lower() if args.target else None
        if target and workspaces and target not in workspaces:
            raise ValueError("target must be one of the explicitly selected workspaces")
        tenant, subscriptions = validate_targets(args.tenant, args.subscription, workspaces + ([target] if target else []))
        evidence, checksum = load_private(args.defender_roles) if args.defender_roles else (None, None)
        if checksum != args.defender_roles_sha256:
            raise ValueError("Defender owner evidence differs from the independently approved digest")
        now = utc()
        roles = read_role_evidence(evidence, tenant, subscriptions, now)
        report = inventory(tenant, subscriptions, workspaces, roles, target=target,
                           components=[item.lower() for item in args.source_component])
        checkpoint_once(args.out, report | {"tenant": tenant, "observed_utc": now.isoformat(), "owner_roles_sha256": checksum})
        print(json.dumps({"workspaces": len(report["workspaces"]), "primary_observed": bool(report["observed_defender_primary"]),
                          "target_configuration_matched": report["workspace_configuration_review_matched"]}))
        return 2 if target and not report["workspace_configuration_review_matched"] else 0
    except ReadFailure as error:
        parser.exit(2, f"Sentinel inventory stopped ({error.state}).\n")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Sentinel inventory stopped: {error}.\n")


if __name__ == "__main__":
    raise SystemExit(main())
