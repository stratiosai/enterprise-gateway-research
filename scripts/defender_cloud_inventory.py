"""Read approved Defender for Cloud pricing and exact AI and APIM coverage settings."""

import argparse
import os
from pathlib import Path
import re

from agent_audit import load_private
from scenario import checkpoint_once, utc, verify_account
from tenant_preflight import ARM, ReadFailure, call, read_list, validate_targets


PREFIX = r"/subscriptions/([0-9a-f-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}/providers/"
AI_ACCOUNT = re.compile(PREFIX + r"microsoft\.cognitiveservices/accounts/[a-z0-9_.-]{2,64}")
API = re.compile(PREFIX + r"microsoft\.apimanagement/service/[a-z0-9-]{1,80}/apis/[a-z0-9_.;-]{1,256}")
PLANS = ("AI", "Api", "CloudPosture")


def approved_targets(items, pattern, subscriptions):
    targets = {}
    for raw in items:
        identifier = raw.lower()
        match = pattern.fullmatch(identifier)
        if not match or match[1] not in subscriptions or identifier in targets:
            raise ValueError("coverage target is duplicated, unsupported or outside the approved subscriptions")
        targets[identifier] = match[1]
    return targets


def exact(fetch, resource, version):
    result = fetch(f"{ARM}{resource}?api-version={version}")
    if result["id"].lower() != resource.lower():
        raise ValueError("coverage response differs from the requested resource")
    return result


def observe(read):
    try:
        return {"state": "read", **read()}
    except ReadFailure as error:
        return {"state": error.state}


def pricing(fetch, subscription, plan):
    resource = f"/subscriptions/{subscription}/providers/Microsoft.Security/pricings/{plan}"
    properties = exact(fetch, resource, "2024-01-01")["properties"]
    extensions = {row["name"]: row.get("isEnabled") for row in properties.get("extensions", [])}
    return {"tier": properties["pricingTier"], "subplan": properties.get("subPlan"),
            "coverage": properties.get("resourcesCoverageStatus"), "enforce": properties.get("enforce"),
            "trial_remaining": properties.get("freeTrialRemainingTime"),
            "prompt_evidence": extensions.get("AIPromptEvidence") if plan == "AI" else None,
            "extensions": extensions}


def ai_settings(fetch, identifier):
    path = f"{identifier}/defenderForAISettings"
    settings = {}
    for row in read_list(fetch, f"{ARM}{path}?api-version=2025-06-01"):
        name = row["name"].lower()
        if row["id"].lower() != f"{path.lower()}/{name}" or "/" in name or name in settings:
            raise ValueError("AI setting scope or identity differs from the approved account")
        settings[name] = row["properties"]["state"]
    return {"settings": settings, "effective_detection": "requires_workload_evidence"}


def api_settings(fetch, identifier):
    service, _, api = identifier.rpartition("/apis/")
    resource = exact(fetch, identifier, "2024-05-01")
    gateway = exact(fetch, service, "2024-05-01")
    api_type = resource["properties"].get("apiType") or resource["properties"].get("type")
    joined = observe(lambda: {"collection_present": bool(exact(
        fetch, f"{service}/providers/Microsoft.Security/apiCollections/{api}", "2023-11-15"))})
    return {"api_type": api_type, "gateway_sku": gateway["sku"]["name"], "region": gateway["location"],
            "defender_collection": joined, "runtime_detection": "requires_workload_evidence"}


def inventory(binding, query=call):
    tenant, subscriptions = validate_targets(binding["tenant_id"], binding["subscriptions"], [])
    if not subscriptions:
        raise ValueError("provide at least one approved subscription")
    accounts = approved_targets(binding.get("ai_accounts", []), AI_ACCOUNT, subscriptions)
    apis = approved_targets(binding.get("apim_apis", []), API, subscriptions)
    result = {"subscriptions": {}, "ai_accounts": {}, "apim_apis": {},
              "billing": "requires_owner_confirmed_offer_and_usage"}
    for subscription in subscriptions:
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       query("account", "show", "--subscription", subscription))

    for subscription in subscriptions:
        def fetch(url):
            return query("rest", "--method", "get", "--url", url, "--subscription", subscription)

        result["subscriptions"][subscription] = {
            plan: observe(lambda: pricing(fetch, subscription, plan)) for plan in PLANS}
        for identifier, scope in accounts.items():
            if scope == subscription:
                result["ai_accounts"][identifier] = observe(lambda: ai_settings(fetch, identifier))
        for identifier, scope in apis.items():
            if scope == subscription:
                result["apim_apis"][identifier] = observe(lambda: api_settings(fetch, identifier))
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--approved-binding-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        binding, digest = load_private(args.binding)
        if args.approved_binding_sha256 != digest:
            raise ValueError("binding differs from the approved digest")
        result = inventory(binding)
        checkpoint_once(args.out, result | {"binding_sha256": digest, "checked_utc": utc().isoformat()})
    except (OSError, KeyError, TypeError, ValueError, ReadFailure) as error:
        parser.exit(2, f"Defender inventory stopped: {error}\n")


if __name__ == "__main__":
    main()
