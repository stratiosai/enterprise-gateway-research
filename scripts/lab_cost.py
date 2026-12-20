"""Estimate a disposable profile and verify its scoped USD ceiling before apply."""
import argparse
from datetime import datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation, ROUND_UP
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / "infra/lab/profiles/cost.json"
PRICES = "https://prices.azure.com/api/retail/prices"
CENT = Decimal("0.01")
WAF_PROFILE = "edge-waf"
WAF_FIXED_METER = "Standard Fixed Cost"
WAF_CAPACITY_METER = "Standard Capacity Units"
WAF_MIN_CAPACITY = Decimal("10")
BASIC_AGENT_PROFILE = "apim-basic-v2-agent365"
BASIC_CALL_METER = "Basic v2 Calls"
BASIC_ARCHIVE_METERS = {
    "Hot ZRS Data Stored": "1 GB/Month", "Hot ZRS Write Operations": "10K",
    "Hot ZRS Read Operations": "10K", "All Other Operations": "10K",
}


def number(value):
    result = Decimal(str(value))
    if not result.is_finite() or not 0 <= result <= 1_000_000:
        raise ValueError("expected a finite nonnegative number")
    return result


def timestamp(value):
    parsed = datetime.fromisoformat(value)
    if parsed.utcoffset() != timedelta(0):
        raise ValueError("timestamp must be in UTC")
    return parsed


def retail_hourly(region, meter, now):
    query = (
        "serviceName eq 'API Management' "
        f"and armRegionName eq '{region}' and priceType eq 'Consumption'"
    )
    command = ["curl", "-fsSG", "--max-time", "15", PRICES,
               "--data-urlencode", "$filter=" + query]
    rates = {}
    for _ in range(8):
        page = json.loads(subprocess.run(command, check=True, capture_output=True).stdout)
        for item in page["Items"]:
            if (item["armRegionName"] == region and item["meterName"] == meter
                    and item["unitOfMeasure"] == "1 Hour" and item["currencyCode"] == "USD"
                    and item["type"] == "Consumption"):
                effective = datetime.fromisoformat(item["effectiveStartDate"]).replace(tzinfo=timezone.utc)
                if effective <= now:
                    rates.setdefault(effective, set()).add(number(item["retailPrice"]))
        link = page.get("NextPageLink")
        if not link:
            break
        target = urlsplit(link)
        if (target.scheme != "https" or target.netloc not in {"prices.azure.com", "prices.azure.com:443"}
                or target.path != "/api/retail/prices"):
            raise ValueError("unexpected Azure pricing continuation URL")
        command = ["curl", "-fsS", "--max-time", "15", link]
    else:
        raise ValueError("incomplete Azure price response")
    if not rates or len(rates[max(rates)]) != 1:
        raise ValueError(f"missing or ambiguous USD retail price for {meter} in {region}")
    rate, = rates[max(rates)]
    if not rate:
        raise ValueError("APIM hourly meter unexpectedly priced at zero")
    return rate


def total(components):
    return sum(
        (number(row["usd"]) for row in components.values()), start=Decimal("0")
    ).quantize(CENT, rounding=ROUND_UP)


def validate_scope(profile, region, hours):
    if not re.fullmatch(r"[a-z][a-z0-9]{1,30}", region):
        raise ValueError("provide an Azure region code")
    if not 0 < hours <= 24 or (profile == "apim-developer-mcp" and hours > 8):
        raise ValueError("duration must be positive and within the profile lease limit")


def check_private_waf_quote(components, hours):
    waf = components["waf"]
    meters = waf["meters"]
    names = {row["meter"] for row in meters}
    if (waf["source"] != PRICES or waf["instances"] != 1 or len(meters) != 2
            or names != {WAF_FIXED_METER, WAF_CAPACITY_METER}):
        raise ValueError("private edge requires both retail meters for one WAF v2 instance")
    total_usd = Decimal("0")
    for line in meters:
        rate = number(line["unit_usd"])
        quantity = number(line["quantity"])
        fixed = line["meter"] == WAF_FIXED_METER
        if (line["product"] != "Application Gateway WAF v2" or line["sku"] != "Standard"
                or line["unit"] != "1/Hour" or not rate or not re.fullmatch(r"[0-9a-f-]{36}", line["meter_id"])
                or (quantity != hours if fixed else quantity < WAF_MIN_CAPACITY * hours)
                or number(line["usd"]) != rate * quantity):
            raise ValueError("WAF estimate must cover the full lease and the ten-unit capacity minimum")
        total_usd += rate * quantity
    if number(waf["usd"]) != total_usd.quantize(CENT, rounding=ROUND_UP):
        raise ValueError("WAF subtotal differs from the retail lines")
    if number(components["public_ip"]["usd"]) != 0:
        raise ValueError("the private employee edge profile has no public IP")


def check_agent365_quote(components):
    calls = components["gateway_calls"]
    count = calls["request_budget"]
    if type(count) is not int or not 1 <= count <= 100_000:
        raise ValueError("the Agent 365 synthetic drill needs a request budget between 1 and 100000")
    blocks = (count + 9_999) // 10_000
    rate = number(calls["unit_usd"])
    if (calls["source"] != PRICES or calls["meter"] != BASIC_CALL_METER or calls["unit"] != "10K"
            or not re.fullmatch(r"[a-f0-9-]{36}", calls["meter_id"]) or calls["billable_blocks"] != blocks
            or not rate or number(calls["usd"]) != (rate * blocks).quantize(CENT, rounding=ROUND_UP)):
        raise ValueError("Basic v2 calls must use the paid retail rate for each rounded-up request block")
    storage = components["storage"]
    archive = storage["evidence_archive"]
    lines = archive["meters"]
    if (archive["source"] != PRICES or len(lines) != len(BASIC_ARCHIVE_METERS)
            or {line["meter"]: line["unit"] for line in lines} != BASIC_ARCHIVE_METERS
            or any(not number(line["unit_usd"]) or line["quantity"] != 1
                   or number(line["usd"]) != number(line["unit_usd"])
                   or not re.fullmatch(r"[a-f0-9-]{36}", line["meter_id"]) for line in lines)
            or number(archive["usd"]) != total(dict(enumerate(lines)))
            or number(storage["usd"]) != number(storage["workload_usd"]) + number(archive["usd"])):
        raise ValueError("quote must cover the normalized regional Azure Blob archive meters")
    licenses = components["agent_licenses"]
    existing = licenses["basis"] == "existing_approved"
    if (licenses["basis"] not in {"existing_approved", "quoted_incremental"}
            or type(licenses["licensed_test_users"]) is not int or not 1 <= licenses["licensed_test_users"] <= 10
            or (number(licenses["usd"]) == 0) != existing or not licenses["source"].strip()
            or not re.fullmatch(r"[a-f0-9]{64}", licenses["approval_sha256"])):
        raise ValueError("Agent 365 needs an owner-approved license estimate for the named test scope")


def estimate(args, spec, now):
    hours = number(args.duration_hours)
    validate_scope(args.profile, args.region, hours)
    quote = json.loads(args.quote.read_text()) if args.quote else {}
    if spec["quoted_components"]:
        if (quote.get("currency") != "USD" or quote.get("region") != args.region
                or number(quote["duration_hours"]) != hours):
            raise ValueError("quote must match currency, region and duration")
        if not timedelta(0) <= now - timestamp(quote["as_of"]) <= timedelta(days=7):
            raise ValueError("ancillary quote must be dated within the past seven days")
    components = quote.get("components", {})
    if set(components) != set(spec["quoted_components"]):
        raise ValueError("quote must cover exactly: " + ", ".join(spec["quoted_components"]))
    for row in components.values():
        number(row["usd"])
        if not isinstance(row["source"], str) or not row["source"].strip():
            raise ValueError("each quote component needs a source or documented exclusion")
    if args.profile == WAF_PROFILE:
        check_private_waf_quote(components, hours)
    if args.profile == BASIC_AGENT_PROFILE:
        check_agent365_quote(components)
    if spec["apim_meter"]:
        meter = spec["apim_meter"]
        rate = retail_hourly(args.region, meter, now)
        components["gateway"] = {"usd": str(rate * hours), "source": PRICES,
                                 "meter": meter, "hourly_usd": str(rate), "units": 1}
    return {"profile": args.profile, "region": args.region, "currency": "USD",
            "as_of": now.isoformat(), "duration_hours": str(hours),
            "components": components, "estimate_usd": str(total(components))}


def check(document, spec, profile, region, ceiling, expiry, now):
    if (document["profile"], document["region"], document["currency"]) != (profile, region, "USD"):
        raise ValueError("estimate does not match profile, region or USD")
    hours = number(document["duration_hours"])
    validate_scope(profile, region, hours)
    if not timedelta(0) <= now - timestamp(document["as_of"]) <= timedelta(hours=24):
        raise ValueError("estimate must be generated within the past 24 hours")
    seconds = Decimal(str((expiry - now).total_seconds()))
    if not 0 < seconds <= hours * 3600:
        raise ValueError("lease has expired or exceeds the priced duration")
    expected = set(spec["quoted_components"])
    if spec["apim_meter"]:
        expected.add("gateway")
    components = document["components"]
    if set(components) != expected:
        raise ValueError("estimate is missing required components or contains unexpected components")
    if any(not line["source"].strip() for line in components.values()):
        raise ValueError("every estimate component needs a source")
    if profile == WAF_PROFILE:
        check_private_waf_quote(components, hours)
    if profile == BASIC_AGENT_PROFILE:
        check_agent365_quote(components)
    if spec["apim_meter"]:
        gateway = components["gateway"]
        if (gateway["meter"] != spec["apim_meter"] or gateway["source"] != PRICES
                or gateway["units"] != 1 or number(gateway["hourly_usd"]) <= 0
                or number(gateway["usd"]) != number(gateway["hourly_usd"]) * hours):
            raise ValueError("estimate does not match the profile gateway meter and one-unit footprint")
    amount = total(components)
    if amount != number(document["estimate_usd"]):
        raise ValueError("estimate total differs from its line items")
    if ceiling <= 0 or amount > ceiling:
        raise ValueError(f"estimated USD {amount} exceeds the allowed ceiling of USD {ceiling}")
    return amount


def main():
    os.umask(0o077)
    profiles = json.loads(PROFILES.read_text())
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("estimate", "check"):
        sub = actions.add_parser(action)
        sub.add_argument("--profile", choices=profiles, required=True)
        sub.add_argument("--region", required=True)
        if action == "estimate":
            sub.add_argument("--duration-hours", required=True)
            sub.add_argument("--quote", type=Path)
            sub.add_argument("--out", type=Path, required=True)
        else:
            sub.add_argument("--estimate", type=Path, required=True)
            sub.add_argument("--ceiling-usd", required=True)
            sub.add_argument("--expires-at", required=True)
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    spec = profiles[args.profile]
    try:
        if args.action == "estimate":
            document = estimate(args, spec, now)
            with args.out.open("x") as output:
                json.dump(document, output, indent=2)
                output.write("\n")
            print(json.dumps({"estimated_usd": document["estimate_usd"], "path": str(args.out)}))
        else:
            raw = args.estimate.read_bytes()
            amount = check(json.loads(raw), spec, args.profile, args.region,
                           number(args.ceiling_usd), timestamp(args.expires_at), now)
            print(json.dumps({"estimated_usd": str(amount), "estimate_sha256": hashlib.sha256(raw).hexdigest()}))
    except (OSError, ValueError, TypeError, AttributeError, KeyError, InvalidOperation,
            subprocess.CalledProcessError) as error:
        parser.exit(2, f"Cost preflight refused: {error}\n")


if __name__ == "__main__":
    main()
