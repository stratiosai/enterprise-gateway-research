"""Add the one-instance private WAF retail quote to a reviewed network quote."""
import argparse
from datetime import timedelta
from decimal import Decimal, ROUND_UP
import json
import os
from pathlib import Path
import subprocess

import lab_cost
from quote_developer import lookup, meter
from scenario import read, utc, write_once

PRODUCT = "Application Gateway WAF v2"
SKU = "Standard"
UNIT = "1/Hour"


def quote(base, additions, capacity, now, fetch=lookup, *, bastion_client=False, client_vm_size="Standard_B2ats_v2"):
    region = base["region"]
    hours = lab_cost.number(base["duration_hours"])
    lab_cost.validate_scope(lab_cost.WAF_PROFILE, region, hours)
    network_components = set(read(lab_cost.PROFILES)["apim-standard-v2-network"]["quoted_components"])
    if (base["currency"] != "USD" or set(base["components"]) != network_components
            or not timedelta(0) <= now - lab_cost.timestamp(base["as_of"]) <= timedelta(days=7)):
        raise ValueError("use a recent same-duration USD Standard v2 network quote")
    if (additions["currency"] != "USD" or additions["region"] != region
            or lab_cost.number(additions["duration_hours"]) != hours
            or not timedelta(0) <= now - lab_cost.timestamp(additions["as_of"]) <= timedelta(days=7)
            or set(additions["components"]) != {"certificates", "edge_diagnostics"}):
        raise ValueError("supply a recent matching quote for certificates and incremental edge diagnostics")
    if capacity < lab_cost.WAF_MIN_CAPACITY or capacity != capacity.to_integral_value():
        raise ValueError("quote at least ten whole capacity units for the one configured instance")

    rows = fetch(region, "serviceName eq 'Application Gateway' and productName eq 'Application Gateway WAF v2'")
    lines = []
    subtotal = 0
    for name, quantity in ((lab_cost.WAF_FIXED_METER, hours), (lab_cost.WAF_CAPACITY_METER, capacity * hours)):
        rate, meter_id = meter(rows, region, now, PRODUCT, SKU, name, UNIT)
        amount = rate * quantity
        subtotal += amount
        lines.append({"meter": name, "meter_id": meter_id, "sku": SKU, "product": PRODUCT, "unit": UNIT,
                      "quantity": str(quantity), "unit_usd": str(rate), "usd": str(amount)})

    components = base["components"].copy()
    diagnostic_parts = [components["diagnostics"], additions["components"]["edge_diagnostics"]]
    if any(not row["source"].strip() for row in diagnostic_parts):
        raise ValueError("both diagnostics line items require a source")
    components["diagnostics"] = {
        "usd": str(lab_cost.total({index: row for index, row in enumerate(diagnostic_parts)})),
        "source": "Standard v2 network and incremental WAF diagnostics",
        "breakdown": diagnostic_parts,
    }
    components["certificates"] = additions["components"]["certificates"]
    components["public_ip"] = {"usd": "0", "source": "The employee edge module creates a private frontend only."}
    if bastion_client:
        # The management address attaches only to Bastion. WAF and the VM retain private data-plane interfaces.
        product, sku = {
            "Standard_B2ats_v2": ("Virtual Machines Basv2 Series", "B2ats v2"),
            "Standard_D2ls_v6": ("Virtual Machines Dlsv6 Series", "D2ls v6"),
        }[client_vm_size]
        sources = (
            ("vm", f"armSkuName eq '{client_vm_size}' and serviceName eq 'Virtual Machines'", product, sku, sku),
            ("bastion", "serviceName eq 'Azure Bastion'",
             "Azure Bastion", "Standard", "Standard Gateway"),
            ("bastion_public_ip", "serviceName eq 'Virtual Network' and productName eq 'IP Addresses'",
             "IP Addresses", "Standard", "Standard IPv4 Static Public IP"),
        )
        rates = {}
        meters = {}
        for key, predicate, product, sku, name in sources:
            rate, meter_id = meter(fetch(region, predicate), region, now, product, sku, name, "1 Hour")
            rates[f"{key}_hourly_usd"] = str(rate)
            meters[key] = meter_id
        disk = lab_cost.number(components["runner"].get("os_disk_usd", 0))
        if not disk:
            raise ValueError("the Bastion client needs a reviewed Standard HDD OS disk allowance")
        runner_subtotal = sum((Decimal(value) for value in rates.values()), Decimal(0)) * hours + disk
        components["runner"] = rates | {"vm_size": client_vm_size, "os_disk_usd": str(disk),
                                       "usd": str(runner_subtotal.quantize(lab_cost.CENT, rounding=ROUND_UP)),
                                       "meters": meters, "source": lab_cost.PRICES + " plus approved Standard HDD disk allowance"}
    components["waf"] = {"usd": str(subtotal.quantize(lab_cost.CENT, rounding=ROUND_UP)),
                         "source": lab_cost.PRICES, "instances": 1, "meters": lines}
    lab_cost.check_private_waf_quote(components, hours)
    as_of = min(lab_cost.timestamp(base["as_of"]), lab_cost.timestamp(additions["as_of"]), now)
    return {"currency": "USD", "region": region, "duration_hours": str(hours),
            "as_of": as_of.isoformat(), "components": components}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("network-quote", "edge-additions", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    parser.add_argument("--capacity-units", default="10")
    parser.add_argument("--bastion-client", action="store_true", help="Quote native Standard Bastion for the no-public-IP test VM")
    parser.add_argument("--client-vm-size", choices=["Standard_B2ats_v2", "Standard_D2ls_v6"], default="Standard_B2ats_v2")
    args = parser.parse_args()
    try:
        result = quote(read(args.network_quote), read(args.edge_additions), lab_cost.number(args.capacity_units), utc(),
                       bastion_client=args.bastion_client, client_vm_size=args.client_vm_size)
        write_once(args.out, result)
        print(json.dumps({"waf_usd": result["components"]["waf"]["usd"], "quote": str(args.out)}))
    except (ArithmeticError, KeyError, OSError, TypeError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Private edge quote refused: {error}\n")


if __name__ == "__main__":
    main()
