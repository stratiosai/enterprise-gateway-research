"""Price the one-unit Basic v2 server-control drill and its reviewed license scope."""

import argparse
from datetime import timedelta
from decimal import ROUND_UP
import json
import os
from pathlib import Path
import subprocess

from agent_audit import load_private
import lab_cost
from quote_developer import SOURCES, lookup, meter, quote as workload_quote
from scenario import checkpoint_once, utc

PRODUCT = "API Management"
SKU = "Basic v2"


def add_archive(footprint, now, *, fetch=lookup):
    region = footprint["region"]
    product = "General Block Blob v2"
    rows = fetch(region, f"serviceName eq 'Storage' and productName eq '{product}'")
    lines = []
    for name, unit in lab_cost.BASIC_ARCHIVE_METERS.items():
        rate, meter_id = meter(rows, region, now, product, "Hot ZRS", name, unit)
        lines.append({"meter": name, "meter_id": meter_id, "unit": unit, "quantity": 1,
                      "unit_usd": str(rate), "usd": str(rate)})
    amount = lab_cost.total(dict(enumerate(lines)))
    components = footprint["components"].copy()
    storage = components["storage"]
    components["storage"] = storage | {"workload_usd": storage["usd"],
                                        "usd": str(lab_cost.number(storage["usd"]) + amount),
                                        "evidence_archive": {"source": lab_cost.PRICES, "usd": str(amount), "meters": lines}}
    return footprint | {"components": components}


def add_calls(footprint, request_budget, now, *, fetch=lookup):
    if type(request_budget) is not int or not 1 <= request_budget <= 100_000:
        raise ValueError("the Agent 365 synthetic drill needs a request budget between 1 and 100000")
    region = footprint["region"]
    if (footprint["currency"] != "USD" or set(footprint["components"]) != {"runtime", "registry", "diagnostics", "storage", "egress"}
            or not timedelta() <= now - lab_cost.timestamp(footprint["as_of"]) <= timedelta(days=7)):
        raise ValueError("use a recent USD quote for the same disposable workload footprint")
    meter_name = lab_cost.BASIC_CALL_METER
    rows = fetch(region, "serviceName eq 'API Management' and skuName eq 'Basic v2'")
    rate, meter_id = meter(rows, region, now, PRODUCT, SKU, meter_name, "10K")
    blocks = (request_budget + 9_999) // 10_000
    calls = {"usd": str((rate * blocks).quantize(lab_cost.CENT, rounding=ROUND_UP)), "source": lab_cost.PRICES,
             "meter": meter_name, "meter_id": meter_id, "unit": "10K", "unit_usd": str(rate),
             "request_budget": request_budget, "billable_blocks": blocks}
    return footprint | {"components": footprint["components"] | {"gateway_calls": calls}}


def add_license(quote, approval, approval_hash, now):
    if not timedelta() <= now - lab_cost.timestamp(approval["as_of"]) <= timedelta(days=7):
        raise ValueError("license approval must be dated within the past seven days")
    if approval["currency"] != "USD":
        raise ValueError("the license approval must quote USD")
    line = {"basis": approval["basis"], "licensed_test_users": approval["licensed_test_users"],
            "usd": str(lab_cost.number(approval["incremental_usd"])), "source": approval["source"],
            "approval_sha256": approval_hash}
    components = quote["components"] | {"agent_licenses": line}
    lab_cost.check_agent365_quote(components)
    as_of = min(lab_cost.timestamp(quote["as_of"]), lab_cost.timestamp(approval["as_of"]))
    return quote | {"as_of": as_of.isoformat(), "components": components}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--duration-hours", required=True)
    parser.add_argument("--request-budget", type=int, default=10_000)
    parser.add_argument("--license-approval", type=Path, help="private license-owner quote or existing entitlement approval")
    parser.add_argument("--license-approval-sha256", help="independently approved digest of the license decision")
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if bool(args.license_approval) != bool(args.license_approval_sha256):
        parser.error("supply both the license approval and its approved SHA-256")
    try:
        now = utc()
        hours = lab_cost.number(args.duration_hours)
        lab_cost.validate_scope("apim-developer-mcp", args.region, hours)
        prices = {alias: lookup(args.region, service) for alias, service in SOURCES.items()}
        workload = add_archive(workload_quote(args.region, hours, prices, now), now)
        base = add_calls(workload, args.request_budget, now)
        if args.license_approval:
            approved, digest = load_private(args.license_approval)
            if digest != args.license_approval_sha256:
                raise ValueError("license approval does not match the accepted SHA-256")
            base = add_license(base, approved, digest, now)
        spec = json.loads(lab_cost.PROFILES.read_text())[lab_cost.BASIC_AGENT_PROFILE]
        hourly = lab_cost.retail_hourly(args.region, spec["apim_meter"], now)
        azure_only = lab_cost.total({"base": {"usd": str(hourly * hours)},
                                    **{key: value for key, value in base["components"].items() if key != "agent_licenses"}})
        checkpoint_once(args.out, base)
        print(json.dumps({"quote": str(args.out), "hourly_apim_usd": str(hourly),
                          "azure_estimate_usd": str(azure_only), "license_state":
                          "owner_quote_included" if args.license_approval else "owner_approval_required"}))
    except (ArithmeticError, KeyError, OSError, TypeError, ValueError, AttributeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Agent 365 quote refused: {error}\n")


if __name__ == "__main__":
    main()
