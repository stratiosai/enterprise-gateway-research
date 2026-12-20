"""Report posted Azure charges and the disposable gateway campaign budget."""

import argparse
from collections import defaultdict
from decimal import Decimal, InvalidOperation
import json
import os
from pathlib import Path
import re

import lab_cost
from protected_stage import CAMPAIGN_CEILING_USD, campaign_reservations, federation_boundary
from scenario import RUNS, az, read, run_lock, utc, verify_account, write_once

QUERY_API = "2023-03-01"
COST_COLUMNS = {"PreTaxCost", "ResourceGroup", "Currency"}


def posted_amounts(response, groups):
    properties = response["properties"]
    if properties.get("nextLink"):
        raise ValueError("Azure returned a partial cost result")
    columns = [column["name"] for column in properties["columns"]]
    if len(columns) != len(COST_COLUMNS) or set(columns) != COST_COLUMNS:
        raise ValueError("Azure returned an unexpected cost column layout")
    result = {}
    for values in properties["rows"]:
        row = dict(zip(columns, values, strict=True))
        group = row["ResourceGroup"].lower()
        if group not in groups or group in result or row["Currency"] != "USD":
            raise ValueError("unexpected resource group, duplicate cost row or billing currency")
        amount = Decimal(str(row["PreTaxCost"]))
        if not amount.is_finite():
            raise ValueError("nonfinite posted charge")
        result[group] = amount
    return result


def subscription_cost(binding, groups, start, end):
    verify_account(binding, az(binding, "account", "show"))
    payload = {
        "type": "ActualCost",
        "timeframe": "Custom",
        "timePeriod": {"from": start.isoformat(), "to": end.isoformat()},
        "dataset": {
            "granularity": "None",
            "filter": {"dimensions": {"name": "ResourceGroup", "operator": "In", "values": sorted(groups)}},
            "grouping": [{"type": "Dimension", "name": "ResourceGroup"}],
            "aggregation": {"total": {"name": "PreTaxCost", "function": "Sum"}},
        },
    }
    scope = "/subscriptions/" + binding["subscription_id"]
    url = "https://management.azure.com" + scope + "/providers/Microsoft.CostManagement/query?api-version=" + QUERY_API
    response = az(binding, "rest", "--method", "post", "--url", url, "--body", json.dumps(payload))
    return posted_amounts(response, groups)


def campaign_report(root, now, *, next_estimate=None, query=subscription_cost):
    runs, scopes = {}, defaultdict(list)
    with run_lock(root / ".campaign"):
        reservations = campaign_reservations(root)
        for alias, (estimate, reserved) in reservations.items():
            if not re.fullmatch(r"eg-[0-9a-f]{12}", alias):
                raise ValueError("unexpected alias in the campaign ledger")
            directory = root / alias
            binding = read(directory / "binding.json")
            if binding["run"] != alias:
                raise ValueError("billing scope differs from the run alias")
            federation_boundary(binding)
            started = lab_cost.timestamp(read(directory / "apply-started.json")["utc"])
            if started > now:
                raise ValueError("run start is later than the reporting cutoff")
            cleanup_file = directory / "cleanup.json"
            cleanup = read(cleanup_file) if cleanup_file.is_file() else {}
            runs[alias] = {
                "estimate_usd": f"{estimate:.2f}", "reserved_usd": f"{reserved:.2f}",
                "posted_usd": None, "budget_only_release": estimate != reserved,
                "verified_teardown_utc": cleanup["utc"] if (
                    cleanup.get("group_absent") is True and cleanup.get("state_empty") is True
                ) else None,
            }
            scopes[binding["subscription_id"]].append((binding, started))
    if not runs:
        raise ValueError("campaign has no cost reservations to reconcile")

    total = Decimal("0")
    groups_with_cost = 0
    start = min(started for entries in scopes.values() for _, started in entries).replace(
        hour=0, minute=0, second=0, microsecond=0,
    )
    for entries in scopes.values():
        groups = {"rg-" + binding["run"] for binding, _ in entries}
        posted = query(entries[0][0], groups, start, now)
        for group, amount in posted.items():
            runs[group.removeprefix("rg-")]["posted_usd"] = f"{amount:.2f}"
        groups_with_cost += len(posted)
        total += sum(posted.values())

    reserved = sum(amount for _, amount in reservations.values())
    available = max(Decimal("0"), CAMPAIGN_CEILING_USD - reserved)
    report = {
        "observed_at": now.isoformat(), "query_from": start.isoformat(), "currency": "USD",
        "posted_pre_tax_usd": f"{total:.2f}" if groups_with_cost else None,
        "groups_with_posted_cost": groups_with_cost, "groups_in_ledger": len(runs),
        "campaign_ceiling_usd": f"{CAMPAIGN_CEILING_USD:.2f}", "reserved_usd": f"{reserved:.2f}",
        "available_to_reserve_usd": f"{available:.2f}",
        "invoice_status": "posted_cost_only", "runs": runs,
    }
    if next_estimate is not None:
        report["next_estimate"] = {"usd": f"{next_estimate:.2f}", "fits_ceiling": reserved + next_estimate <= CAMPAIGN_CEILING_USD}
    return report


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--next-estimate-usd")
    args = parser.parse_args()
    try:
        amount = lab_cost.number(args.next_estimate_usd) if args.next_estimate_usd is not None else None
        report = campaign_report(RUNS, utc(), next_estimate=amount)
        write_once(args.out, report)
        print(json.dumps({key: value for key, value in report.items() if key != "runs"}))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, InvalidOperation) as error:
        parser.exit(2, f"Cost readback stopped: {error}\n")


if __name__ == "__main__":
    main()
