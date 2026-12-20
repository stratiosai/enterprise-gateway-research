"""Quote the disposable Developer APIM workload from Azure's public USD retail meters."""
import argparse
from datetime import datetime, timezone
from decimal import Decimal, ROUND_UP
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlencode, urlsplit

import lab_cost

SOURCES = {
    "apps": "serviceName eq 'Azure Container Apps'",
    "registry": "serviceName eq 'Container Registry'",
    "logs": "serviceName eq 'Log Analytics'",
    "vault": "serviceName eq 'Key Vault'",
    "table": "serviceName eq 'Storage' and contains(productName, 'Tables')",
    "network": "serviceName eq 'Bandwidth'",
}
CENT = Decimal("0.01")


def lookup(region, service_filter):
    query = service_filter + f" and armRegionName eq '{region}' and priceType eq 'Consumption'"
    address = lab_cost.PRICES + "?" + urlencode({"$filter": query})
    rows = []
    for _ in range(8):
        target = urlsplit(address)
        if (target.scheme != "https" or target.netloc not in {"prices.azure.com", "prices.azure.com:443"}
                or target.path != "/api/retail/prices"):
            raise ValueError("unexpected Azure price continuation")
        result = subprocess.run(["curl", "-fsS", "--max-time", "15", "--retry", "1",
                                 "--retry-max-time", "18", "--retry-delay", "1", address],
                                check=True, capture_output=True)
        page = json.loads(result.stdout, parse_float=Decimal)
        rows.extend(page["Items"])
        address = page.get("NextPageLink")
        if not address:
            return rows
    raise ValueError("incomplete Azure retail price results")


def meter(rows, region, now, product, sku, name, unit):
    matched = {}
    for row in rows:
        if (row["armRegionName"], row["currencyCode"], row["type"], row["productName"], row["skuName"],
                row["meterName"], row["unitOfMeasure"]) != (region, "USD", "Consumption", product, sku, name, unit):
            continue
        effective = datetime.fromisoformat(row["effectiveStartDate"])
        if effective.tzinfo is None:
            effective = effective.replace(tzinfo=timezone.utc)
        if effective > now:
            continue
        tier = lab_cost.number(row["tierMinimumUnits"])
        rate = lab_cost.number(row["retailPrice"])
        existing = matched.get(tier)
        if existing is None or effective > existing[0]:
            matched[tier] = (effective, rate, row["meterId"])
        elif effective == existing[0] and rate != existing[1]:
            raise ValueError(f"ambiguous USD rate for {name}")
    applicable = [record for record in matched.values() if record[1] > 0]
    if not applicable:
        raise ValueError(f"no paid USD rate returned for {name} in {region}")
    _, rate, meter_id = max(applicable, key=lambda record: (record[1], record[2]))
    return rate, meter_id


def quote(region, hours, prices, now):
    lab_cost.validate_scope("apim-developer-mcp", region, hours)

    def line(source, product, sku, name, unit, quantity):
        rate, meter_id = meter(prices[source], region, now, product, sku, name, unit)
        return {"meter": name, "meter_id": meter_id, "sku": sku, "quantity": str(quantity),
                "unit": unit, "unit_usd": str(rate), "usd": str(rate * quantity)}

    seconds = hours * 3600
    apps = "Azure Container Apps"
    items = {
        "runtime": [
            line("apps", apps, "Standard", "Standard vCPU Active Usage", "1 Second", seconds * Decimal("0.50")),
            line("apps", apps, "Standard", "Standard Memory Active Usage", "1 GiB Second", seconds),
            line("apps", apps, "Standard", "Standard Requests", "1M", Decimal("0.01")),
            line("apps", apps, "Environment", "Environment Management Hour", "1 Hour", hours),
        ],
        "registry": [
            line("registry", "Container Registry", "Basic", "Basic Registry Unit", "1/Day", Decimal("2")),
            line("registry", "Container Registry", "Basic", "Data Stored", "1 GB/Month", Decimal("1")),
        ],
        "diagnostics": [
            line("logs", "Log Analytics", "Analytics Logs", "Analytics Logs Data Ingestion", "1 GB", Decimal("1")),
            line("logs", "Log Analytics", "Analytics Logs", "Analytics Logs Data Retention", "1 GB/Month", Decimal("1")),
        ],
        "storage": [
            line("table", "Tables", "Standard LRS", "LRS Data Stored", "1 GB/Month", Decimal("1")),
            line("table", "Tables", "Account Encrypted LRS", "Account Encrypted Scan Operations", "10K", Decimal("1")),
            line("table", "Tables", "Account Encrypted LRS", "Account Encrypted Write Operations", "10K", Decimal("1")),
            line("vault", "Key Vault", "Standard", "Operations", "10K", Decimal("1")),
        ],
        "egress": [
            line("network", "Rtn Preference: MGN", "Standard", "Standard Data Transfer Out", "1 GB", Decimal("2")),
        ],
    }
    components = {}
    for group, detail in items.items():
        subtotal = sum((Decimal(item["usd"]) for item in detail), Decimal("0"))
        amount = (subtotal * Decimal("1.25")).quantize(CENT, rounding=ROUND_UP)
        components[group] = {"usd": str(amount), "source": lab_cost.PRICES, "meters": detail,
                             "allowance_multiplier": "1.25"}
    return {"currency": "USD", "region": region, "duration_hours": str(hours),
            "as_of": now.isoformat(), "components": components}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--region", required=True)
    parser.add_argument("--duration-hours", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        hours = lab_cost.number(args.duration_hours)
        lab_cost.validate_scope("apim-developer-mcp", args.region, hours)
        now = datetime.now(timezone.utc)
        prices = {alias: lookup(args.region, service) for alias, service in SOURCES.items()}
        result = quote(args.region, hours, prices, now)
        with args.out.open("x") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        print(json.dumps({"quoted_components_usd": str(lab_cost.total(result["components"])),
                          "path": str(args.out)}))
    except (ArithmeticError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Retail quote refused: {error}\n")


if __name__ == "__main__":
    main()
