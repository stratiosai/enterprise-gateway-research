"""Report posted Azure charges and the disposable gateway campaign budget."""

import argparse
from collections import defaultdict
from decimal import Decimal, InvalidOperation
from hashlib import sha256
import json
import os
from pathlib import Path
import re

import lab_cost
from receipt_signatures import bounded_file, unique_json
from protected_stage import CATALOG_FREE_ADDRESSES, campaign_reservations, federation_boundary
from scenario import BUDGET_THRESHOLDS, LEGACY_BUDGET_THRESHOLDS, RUNS, az, read, run_lock, utc, verify_account, write_once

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


def billable_runs(root):
    reservations = campaign_reservations(root)
    free_catalogs = set()
    for marker in root.glob("eg-*/catalog-free.started.json"):
        directory = marker.parent
        if directory.name in reservations:
            continue
        started = read(marker)
        fixture = directory / "catalog-deployment-fixture.started.json"
        if (not re.fullmatch(r"[a-f0-9]{64}", started["sha256"])
                or any(path.name not in {"apply-started.json", marker.name, fixture.name}
                       for path in directory.glob("*.started.json"))
                or any(path.name != "catalog-free.applied.json" for path in directory.glob("*.applied.json"))):
            raise ValueError("unpriced catalog run has activity outside the Free catalog profile")
        budget_start = read(directory / "apply-started.json")
        applied = directory / "catalog-free.applied.json"
        stage_time = lab_cost.timestamp(started["utc"])
        if stage_time < lab_cost.timestamp(budget_start["utc"]):
            raise ValueError("catalog stage predates its budget foundation")
        applied_at = None
        if applied.is_file():
            receipt = read(applied)
            applied_at = lab_cost.timestamp(receipt["utc"])
            if (receipt["stage"] != "catalog-free" or receipt["sha256"] != started["sha256"]
                    or applied_at < stage_time or len(receipt["creates"]) != 1
                    or receipt["creates"][0] not in CATALOG_FREE_ADDRESSES):
                raise ValueError("catalog apply receipt differs from its original attempt")
        if fixture.is_file():
            test = read(fixture)
            if (applied_at is None or test["run"] != directory.name
                    or lab_cost.timestamp(test["utc"]) < applied_at):
                raise ValueError("catalog test is missing its original Free tier apply")
        reservations[directory.name] = (Decimal("0"), Decimal("0"))
        free_catalogs.add(directory.name)
    return reservations, free_catalogs


def campaign_report(root, now, *, next_estimate=None, query=subscription_cost):
    runs, scopes = {}, defaultdict(list)
    with run_lock(root / ".campaign"):
        reservations, free_catalogs = billable_runs(root)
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
                "subscription_id": binding["subscription_id"], "tenant_id": binding["tenant_id"],
                "estimate_basis": "api_center_free" if alias in free_catalogs else "reviewed_reservation",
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

    active_estimate = sum((Decimal(row["reserved_usd"]) for row in runs.values()
                           if row["verified_teardown_utc"] is None), Decimal("0"))
    report = {
        "observed_at": now.isoformat(), "query_from": start.isoformat(), "currency": "USD",
        "posted_pre_tax_usd": f"{total:.2f}" if groups_with_cost else None,
        "groups_with_posted_cost": groups_with_cost, "groups_in_ledger": len(runs),
        "groups_without_verified_teardown": sum(row["verified_teardown_utc"] is None for row in runs.values()),
        "notification_levels_usd": BUDGET_THRESHOLDS, "active_estimated_usd": f"{active_estimate:.2f}",
        "notification_levels_reached_usd": [level for level in BUDGET_THRESHOLDS
                                            if groups_with_cost and total >= level],
        "invoice_status": "posted_cost_only", "runs": runs,
    }
    if next_estimate is not None:
        report["next_estimate"] = {"usd": f"{next_estimate:.2f}"}
    return report


def spend_review(report, estimate, ceiling):
    if report["currency"] != "USD" or report["notification_levels_usd"] not in (BUDGET_THRESHOLDS, LEGACY_BUDGET_THRESHOLDS):
        raise ValueError("use a USD campaign report with the reviewed notification levels")
    posted = report["posted_pre_tax_usd"]
    if posted is None:
        return {"observed_at": report["observed_at"], "status": "posted_cost_unavailable",
                "next_estimate_usd": f"{estimate:.2f}", "ceiling_usd": f"{ceiling:.2f}",
                "live_billing_read_performed": False}
    pending = Decimal("0")
    for row in report["runs"].values():
        if row["posted_usd"] is None:
            pending += lab_cost.number(row["reserved_usd"])
        elif row["verified_teardown_utc"] is None:
            pending += max(Decimal("0"), lab_cost.number(row["reserved_usd"]) - Decimal(row["posted_usd"]))
    projected = Decimal(posted) + pending + estimate
    return {"observed_at": report["observed_at"], "posted_pre_tax_usd": posted,
            "pending_or_active_reserve_usd": f"{pending:.2f}", "next_estimate_usd": f"{estimate:.2f}",
            "projected_usd": f"{projected:.2f}", "ceiling_usd": f"{ceiling:.2f}",
            "posted_notification_levels_usd": [level for level in BUDGET_THRESHOLDS if Decimal(posted) >= level],
            "projected_notification_levels_usd": [level for level in BUDGET_THRESHOLDS if Decimal(posted) < level <= projected],
            "estimated_headroom_usd": f"{ceiling - projected:.2f}",
            "status": "within_reviewed_ceiling" if projected <= ceiling else "above_reviewed_ceiling",
            "live_billing_read_performed": False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--next-estimate-usd")
    parser.add_argument("--saved-report", type=Path)
    parser.add_argument("--reviewed-report-sha256")
    parser.add_argument("--ceiling-usd")
    args = parser.parse_args()
    try:
        amount = lab_cost.number(args.next_estimate_usd) if args.next_estimate_usd is not None else None
        if args.saved_report:
            if amount is None or args.ceiling_usd is None or not args.reviewed_report_sha256:
                raise ValueError("saved cost review requires the report digest, proposed run estimate and spending ceiling")
            payload = bounded_file(args.saved_report, 2 * 1024 * 1024, private=True)
            fingerprint = sha256(payload).hexdigest()
            if fingerprint != args.reviewed_report_sha256:
                raise ValueError("saved cost report differs from the reviewed digest")
            report = spend_review(unique_json(payload), amount, lab_cost.number(args.ceiling_usd))
            write_once(args.out, report | {"source_sha256": fingerprint})
            print(json.dumps(report))
            return 0 if report["status"] == "within_reviewed_ceiling" else 2
        if args.ceiling_usd is not None or args.reviewed_report_sha256:
            raise ValueError("spending ceiling and report digest require a saved report")
        report = campaign_report(RUNS, utc(), next_estimate=amount)
        write_once(args.out, report)
        print(json.dumps({key: value for key, value in report.items() if key != "runs"}))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, InvalidOperation) as error:
        parser.exit(2, f"Cost readback stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
