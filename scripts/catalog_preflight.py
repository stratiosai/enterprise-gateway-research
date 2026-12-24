"""Inventory approved API Centers and review link capacity, visibility and billing evidence."""

import argparse
from datetime import timedelta
import json
from pathlib import Path
import re

from catalog import API, ARM, pages
from catalog_release import document_hash
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import az, checkpoint_once, guid, utc, verify_account

SOURCE_API = "2024-06-01-preview"
RESOURCE_SCOPE = (
    r"/subscriptions/([a-f0-9-]{36})/resourceGroups/[a-z0-9_.()-]{1,90}/providers/"
)
CENTER = re.compile(RESOURCE_SCOPE + r"Microsoft\.ApiCenter/services/[a-z0-9-]{3,90}", re.IGNORECASE)
APIM = re.compile(RESOURCE_SCOPE + r"Microsoft\.ApiManagement/service/[a-z0-9-]{1,50}", re.IGNORECASE)
SOURCE_LIMITS = {"Free": 1, "Standard": 5}
BENEFIT_SKUS = {"Standard", "StandardV2", "Premium", "PremiumV2"}


def scoped_id(resource_id, pattern, subscriptions):
    match = pattern.fullmatch(resource_id)
    if not match or guid(match[1]) not in subscriptions:
        raise ValueError("resource is outside the approved subscription or resource type")
    return guid(match[1])


def read_arm(scope, resource, version, fetch):
    item = fetch(scope, "rest", "--method", "get", "--url", f"{ARM}{resource}?api-version={version}")
    if item["id"].lower() != resource.lower():
        raise ValueError("ARM readback returned a different resource ID")
    return item


def normalized_region(value):
    return re.sub(r"\s+", "", value.lower())


def source_inventory(scope, center_id, fetch):
    source_path = center_id + "/workspaces/default/apiSources"
    source_rows = {}
    for source in pages(scope, source_path, fetch, api=SOURCE_API):
        source_id = source["id"]
        if (
            source_id.lower() != (source_path + "/" + source["name"]).lower()
            or not re.fullmatch(r"[a-zA-Z0-9-]{1,90}", source["name"])
            or source_id.lower() in source_rows
        ):
            raise ValueError("duplicate or out-of-scope API source")
        props = source["properties"]
        apim = (props.get("azureApiManagementSource") or {}).get("resourceId")
        if apim is not None and not APIM.fullmatch(apim):
            raise ValueError("API Management integration contains an invalid resource ID")
        source_rows[source_id.lower()] = {
            "id": source_id, "apim_id": apim,
            "link_state": (props.get("linkState") or {}).get("state"),
            "import_specification": props.get("importSpecification"),
            "target_environment_id": props.get("targetEnvironmentId"),
        }
    return sorted(source_rows.values(), key=lambda item: item["id"].lower())


def collect(tenant, subscriptions, approved_apim, fetch=az):
    tenant = guid(tenant)
    subs = {guid(value) for value in subscriptions}
    if not 1 <= len(subs) == len(subscriptions) <= 20:
        raise ValueError("supply one to twenty distinct approved subscriptions")
    if len({value.lower() for value in approved_apim}) != len(approved_apim) or len(approved_apim) > 30:
        raise ValueError("supply at most thirty distinct approved APIM IDs")
    apim_scopes = {value: scoped_id(value, APIM, subs) for value in approved_apim}
    scopes = {sub: {"tenant_id": tenant, "subscription_id": sub} for sub in sorted(subs)}
    for scope in scopes.values():
        verify_account(scope, fetch(scope, "account", "show"))

    providers, centers, gateways = {}, {}, {}
    for sub, scope in scopes.items():
        root = f"/subscriptions/{sub}/providers/Microsoft.ApiCenter"
        provider = read_arm(scope, root, "2021-04-01", fetch)
        types = [entry for entry in provider["resourceTypes"] if entry["resourceType"].lower() == "services"]
        service, = types
        providers[sub] = {
            "registration_state": provider["registrationState"],
            "service_regions": sorted({normalized_region(region) for region in service["locations"]}),
        }
        for center in pages(scope, root + "/services", fetch):
            center_id = center["id"]
            if scoped_id(center_id, CENTER, {sub}) != sub or center_id.lower() in centers:
                raise ValueError("API Center service list contains a duplicate or out-of-scope center")
            centers[center_id.lower()] = {
                "id": center_id, "tier": center["sku"]["name"],
                "location": normalized_region(center["location"]),
                "sources": source_inventory(scope, center_id, fetch),
            }
    for apim, sub in apim_scopes.items():
        item = read_arm(scopes[sub], apim, "2024-05-01", fetch)
        gateways[apim.lower()] = {"id": apim, "sku": item["sku"]["name"]}
    return {
        "tenant_id": tenant, "observed_at": utc().isoformat(),
        "source_mode": "azure_control_plane" if fetch is az else "fixture",
        "providers": providers, "centers": centers, "apim": gateways,
    }


def review(inventory, approval):
    if not timedelta() <= utc() - timestamp(inventory["observed_at"]) <= timedelta(hours=24):
        raise ValueError("use an API Center inventory observed within the last day")
    if guid(approval["tenant_id"]) != inventory["tenant_id"]:
        raise ValueError("owner approval refers to a different tenant")
    center_id = approval["center_id"]
    sub = scoped_id(center_id, CENTER, inventory["providers"])
    center = inventory["centers"][center_id.lower()]
    tier = center["tier"]
    if center["id"].lower() != center_id.lower() or tier not in SOURCE_LIMITS:
        raise ValueError("inventory does not contain the exact center and supported tier")
    provider = inventory["providers"][sub]
    location = normalized_region(approval["location"])
    problems = []
    if provider["registration_state"] != "Registered" or location not in provider["service_regions"] or location != center["location"]:
        problems.append("provider_registration_or_region_unverified")

    mode = approval["publication_mode"]
    if mode not in {"curated", "restricted_sync"}:
        raise ValueError("select curated inventory or restricted source synchronization")
    audience = approval["audience"]
    environment = approval["environment"]
    if (
        not approval["portal_owner"] or not approval["visibility_evidence"]
        or not audience or len(set(audience)) != len(audience)
        or any(not isinstance(group, str) or not group.strip() for group in audience)
        or approval["audience_environment"] != environment
        or environment not in {"sandbox", "development", "test", "production"}
        or approval["full_inventory_approved"] is not True
    ):
        problems.append("audience_or_environment_unverified")
    if mode == "restricted_sync":
        if approval["restricted_audience"] is not True:
            problems.append("raw_sync_requires_restricted_audience")
        if not approval.get("source_visibility_evidence"):
            problems.append("raw_sync_source_visibility_unverified")

    proposed = [value.lower() for value in approval["proposed_apim_sources"]]
    for value in proposed:
        scoped_id(value, APIM, inventory["providers"])
    if (len(proposed) != len(set(proposed)) or any(value not in inventory["apim"] for value in proposed)
            or (mode == "curated" and proposed)):
        raise ValueError("proposed integrations must use distinct, inventoried APIM IDs in the sync lane")
    linked = [(row["apim_id"].lower(), row) for row in center["sources"] if row["apim_id"]]
    if mode == "curated" and center["sources"]:
        problems.append("curated_inventory_has_raw_sources")
    occupied = len(center["sources"])
    projected = occupied + len(set(proposed) - {value for value, _ in linked})
    if projected > SOURCE_LIMITS[tier]:
        problems.append("source_quota_exceeded")

    candidates = sorted({
        value for value, row in linked
        if inventory["apim"].get(value, {}).get("sku") in BENEFIT_SKUS
        and row["link_state"] == "syncing"
    })
    billing = approval.get("billing_evidence") or {}
    if tier == "Free":
        billing_status = "free_tier_observed"
    elif billing.get("evidence_reference") and billing.get("owner") and billing.get("status") == "owner_verified_active_benefit" and (
        billing.get("apim_id", "").lower() in candidates
    ):
        billing_status = "owner_verified_linked_benefit"
    else:
        billing_status = "standard_billing_unverified"
        problems.append(billing_status)
    return {
        "inventory_sha256": document_hash(inventory), "approval_sha256": document_hash(approval),
        "source_mode": inventory["source_mode"], "tenant_id": inventory["tenant_id"],
        "center_id": center["id"], "tier": tier, "publication_mode": mode,
        "source_limit": SOURCE_LIMITS[tier], "occupied_sources": occupied,
        "projected_sources": projected, "benefit_candidates": candidates, "billing_status": billing_status,
        "eligible_for_owner_review": not problems, "findings": problems,
        "provider_registration_changed": False, "integration_performed": False,
        "portal_access_verified": False, "posted_cost_verified": False,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    inventory = commands.add_parser("inventory")
    inventory.add_argument("--tenant", required=True)
    inventory.add_argument("--subscription", required=True, action="append")
    inventory.add_argument("--apim", default=[], action="append")
    inventory.add_argument("--out", required=True, type=Path)
    check = commands.add_parser("review")
    for name in ("inventory", "approval", "out"):
        check.add_argument(f"--{name}", required=True, type=Path)
    check.add_argument("--reviewed-inventory-sha256", required=True)
    check.add_argument("--reviewed-approval-sha256", required=True)
    args = parser.parse_args()
    try:
        if args.command == "inventory":
            result = collect(args.tenant, args.subscription, args.apim)
        else:
            documents = [unique_json(bounded_file(path, 4 * 1024 * 1024, private=True)) for path in (args.inventory, args.approval)]
            if list(map(document_hash, documents)) != [args.reviewed_inventory_sha256, args.reviewed_approval_sha256]:
                raise ValueError("inventory or approval differs from the reviewed digest")
            result = review(*documents)
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(1, f"API Center preflight failed ({type(error).__name__}). Check the private scope or evidence.\n")
    print(json.dumps({"receipt": str(args.out), "sha256": document_hash(result),
                      "integration_performed": False, "findings": result.get("findings", [])}))


if __name__ == "__main__":
    main()
