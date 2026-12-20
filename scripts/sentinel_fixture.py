"""Reserve costs and verify the disposable, no-ingestion Sentinel fixture."""

import argparse
from datetime import timedelta
from decimal import Decimal, ROUND_UP
import json
import os
import re
import subprocess
from uuid import NAMESPACE_URL, uuid5

import lab_cost
from quote_developer import lookup, meter
from scenario import RUNS, az, digest, provider_override, read, rg_scope, run_lock, run_tags, utc, write_once

STAGE = "sentinel-fixture"
QUOTA = Decimal("0.1")
ADDRESS_TYPES = {
    "azurerm_log_analytics_workspace.fixture": "azurerm_log_analytics_workspace",
    "azapi_resource.onboarding": "azapi_resource",
    "azapi_resource.disabled_rule": "azapi_resource",
}
API = "2025-09-01"


def names(binding):
    run = binding["run"]
    workspace = run + "-sentinel"
    rule = str(uuid5(NAMESPACE_URL, run + "/sentinel-disabled-fixture"))
    return workspace, rule


def scope(binding):
    workspace, _ = names(binding)
    return f"{rg_scope(binding)}/providers/Microsoft.OperationalInsights/workspaces/{workspace}"


def resource_ids(binding):
    workspace = scope(binding)
    root = workspace + "/providers/Microsoft.SecurityInsights"
    _, rule = names(binding)
    return {"azurerm_log_analytics_workspace.fixture": workspace,
            "azapi_resource.onboarding": root + "/onboardingStates/default",
            "azapi_resource.disabled_rule": root + f"/alertRules/{rule}"}


def query(binding):
    return f"print TimeGenerated=now(), LabRun='{binding['run']}' | where false"


def validate_create(binding, row):
    address = row["address"]
    attrs = row["change"]["after"]
    if ADDRESS_TYPES.get(address) != row["type"]:
        raise ValueError("unexpected Sentinel fixture resource")
    workspace, rule = names(binding)
    if address == "azurerm_log_analytics_workspace.fixture":
        if (attrs["name"], attrs["sku"], attrs["retention_in_days"], lab_cost.number(attrs["daily_quota_gb"]),
                attrs["internet_ingestion_enabled"], attrs["local_authentication_enabled"], attrs["tags"]) != (
                workspace, "PerGB2018", 30, QUOTA, False, False, run_tags(binding)):
            raise ValueError("workspace settings do not match the isolated no-ingestion fixture")
    elif address == "azapi_resource.onboarding":
        if (attrs["type"], attrs["name"], attrs["body"]) != (
            f"Microsoft.SecurityInsights/onboardingStates@{API}", "default", {"properties": {"customerManagedKey": False}}
        ):
            raise ValueError("unsafe Sentinel onboarding change")
    else:
        props = attrs["body"]["properties"]
        if ((attrs["type"], attrs["name"], attrs["body"]["kind"]) != (f"Microsoft.SecurityInsights/alertRules@{API}", rule, "Scheduled")
                or props["enabled"] is not False or props["incidentConfiguration"] != {"createIncident": False}
                or props["query"] != query(binding)):
            raise ValueError("fixture rule is not the expected disabled no-match rule")
    parent = attrs.get("parent_id")
    if address.startswith("azapi_resource.") and parent is not None and parent.lower() != scope(binding).lower():
        raise ValueError("Sentinel extension points outside the run workspace")


def verify_live(binding):
    api_base = "https://management.azure.com"
    workspace = scope(binding)
    root = workspace + "/providers/Microsoft.SecurityInsights"

    def get(path, api):
        return az(binding, "rest", "--method", "get", "--url", f"{api_base}{path}?api-version={api}")

    readback = get(workspace, "2023-09-01")
    data = readback["properties"]
    if (readback["id"].lower() != workspace.lower() or readback["location"] != binding["region"]
            or data["sku"]["name"] != "PerGB2018" or data["retentionInDays"] != 30
            or lab_cost.number(data["workspaceCapping"]["dailyQuotaGb"]) != QUOTA
            or data["publicNetworkAccessForIngestion"] != "Disabled" or data["features"]["disableLocalAuth"] is not True):
        raise ValueError("live workspace settings differ from the disposable plan")
    onboard = resource_ids(binding)["azapi_resource.onboarding"]
    if get(onboard, API)["id"].lower() != onboard.lower():
        raise ValueError("workspace onboarding did not match")
    alert = resource_ids(binding)["azapi_resource.disabled_rule"]
    current = get(alert, API)
    props = current["properties"]
    if (current["id"].lower() != alert.lower() or current["kind"] != "Scheduled"
            or props["enabled"] is not False or props["incidentConfiguration"]["createIncident"] is not False
            or props["query"].strip() != query(binding)):
        raise ValueError("live scheduled rule differs from the disabled fixture")
    connectors = get(root + "/dataConnectors", API)
    if connectors["value"] or connectors.get("nextLink"):
        raise ValueError("unexpected connectors on the disposable workspace")
    return {"workspace_tier": "PerGB2018", "sentinel_onboarded": True, "rule_disabled": True,
            "incident_creation": False, "connectors": 0, "quota_gb_per_day": str(QUOTA),
            "public_ingestion_enabled": False, "shared_key_auth_enabled": False}


def create_quote(binding):
    region = binding["region"]
    now = utc()
    items = {}
    for service, sku, name in (
        ("Sentinel", "Pay-as-you-go", "Pay-as-you-go Analysis"),
        ("Log Analytics", "Analytics Logs", "Analytics Logs Data Ingestion"),
    ):
        rows = lookup(region, f"serviceName eq '{service}'")
        rate, meter_id = meter(rows, region, now, service, sku, name, "1 GB")
        items[service] = {"usd_per_gb": str(rate), "meter_id": meter_id}
    return {"profile": STAGE, "region": region, "expires_at": binding["expires_at"],
            "as_of": now.isoformat(), "rates": items}


def quote_amount(binding, quote, now):
    end = lab_cost.timestamp(binding["expires_at"])
    as_of = lab_cost.timestamp(quote["as_of"])
    if (quote["profile"], quote["region"], quote["expires_at"]) != (STAGE, binding["region"], binding["expires_at"]):
        raise ValueError("fixture quote differs from the run binding")
    if not (timedelta(0) < end - now <= timedelta(hours=2) and timedelta(0) <= now - as_of <= timedelta(hours=2)):
        raise ValueError("fixture requires a current quote and a remaining lease of at most two hours")
    if set(quote["rates"]) != {"Sentinel", "Log Analytics"}:
        raise ValueError("fixture quote is missing a required paid meter")
    rates = [lab_cost.number(row["usd_per_gb"]) for row in quote["rates"].values()]
    if any(rate <= 0 for rate in rates):
        raise ValueError("fixture quote must use paid retail rates")
    return (sum(rates) * QUOTA * 2 * Decimal("1.25")).quantize(Decimal("0.01"), rounding=ROUND_UP)


def cost_check(directory, binding):
    quote = directory / "sentinel-quote.json"
    reservation = read(directory / "cost-binding.json")
    if reservation["estimate_sha256"] != digest(quote):
        raise ValueError("Sentinel fixture quote changed after reservation")
    amount = quote_amount(binding, read(quote), utc())
    if amount != lab_cost.number(reservation["reserved_usd"]):
        raise ValueError("Sentinel quote differs from reserved amount")
    return amount


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["quote", "verify"])
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run) or provider_override():
        parser.error("use a disposable run alias and the scoped Azure CLI context")
    from protected_stage import cloud_preflight, validate_campaign_reservation
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            binding = read(directory / "binding.json")
            if binding["run"] != args.run or binding["region"] != "eastus" or (directory / "cleanup.json").exists():
                raise ValueError("requires an active East US lab binding")
            if args.action == "quote":
                quote = create_quote(binding)
                amount = quote_amount(binding, quote, utc())
                path = directory / "sentinel-quote.json"
                with run_lock(directory.parent / ".campaign"):
                    validate_campaign_reservation(directory, amount)
                    if (directory / "cost-binding.json").exists():
                        raise ValueError("the run already has an estimate reservation")
                    write_once(path, quote)
                    write_once(directory / "cost-binding.json", {"estimate_sha256": digest(path), "reserved_usd": str(amount)})
                result = {"reserved_usd": str(amount), "expected_ingestion_gb": 0}
            else:
                if not (directory / f"{STAGE}.applied.json").exists():
                    raise ValueError("apply the reviewed Sentinel fixture before verification")
                cloud_preflight(binding)
                result = verify_live(binding)
                write_once(directory / "sentinel-readback.json", result)
        print(json.dumps(result))
    except (ArithmeticError, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Sentinel fixture stopped: {error}\n")


if __name__ == "__main__":
    main()
