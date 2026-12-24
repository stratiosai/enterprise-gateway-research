from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from campaign_cost import campaign_report, posted_amounts, spend_review
from scenario import write_once


class CampaignCostTest(TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 20, 16, tzinfo=timezone.utc)
        self.alias = "eg-123456789abc"
        self.group = f"rg-{self.alias}"
        self.columns = [{"name": field} for field in ("Currency", "ResourceGroup", "PreTaxCost")]

    def rows(self, *values, next_link=None):
        return {"properties": {"columns": self.columns, "rows": list(values), "nextLink": next_link}}

    def test_cost_rows_are_column_named_and_scope_checked(self):
        self.assertEqual(posted_amounts(self.rows(["USD", self.group.upper(), "-0.05"]), {self.group}),
                         {self.group: Decimal("-0.05")})
        for response in (
            self.rows(["EUR", self.group, "1"]),
            self.rows(["USD", "rg-another", "1"]),
            self.rows(["USD", self.group, "1"], ["USD", self.group, "2"]),
            self.rows(["USD", self.group, "NaN"]),
            self.rows(["USD", self.group, "1"], next_link="more"),
        ):
            with self.subTest(response=response), self.assertRaises(ValueError):
                posted_amounts(response, {self.group})

    def make_run(self, root, alias, usd):
        directory = root / alias
        directory.mkdir(mode=0o700)
        write_once(directory / "binding.json", {"run": alias, "subscription_id": "approved-sub", "tenant_id": "approved-tenant"})
        write_once(directory / "apply-started.json", {"utc": self.now.isoformat()})
        write_once(directory / "cost-binding.json", {"reserved_usd": usd})
        return directory

    def test_posted_cost_and_active_estimate_remain_separate(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            run = self.make_run(root, self.alias, "41.58")
            other = self.make_run(root, "eg-fedcba987654", "8.37")
            write_once(run / "cleanup.json", {"group_absent": True, "state_empty": True, "utc": self.now.isoformat()})

            def query(binding, groups, start, end):
                self.assertEqual(binding["subscription_id"], "approved-sub")
                self.assertEqual(groups, {self.group, "rg-" + other.name})
                self.assertEqual(start, self.now.replace(hour=0))
                self.assertEqual(end, self.now)
                return {self.group: Decimal("1.02713358721625")}

            with patch("campaign_cost.federation_boundary"):
                report = campaign_report(root, self.now, next_estimate=Decimal("8.53"), query=query)
            self.assertEqual(report["posted_pre_tax_usd"], "1.03")
            self.assertEqual(report["notification_levels_usd"], [50, 75, 100, 125, 150])
            self.assertEqual(report["active_estimated_usd"], "8.37")
            self.assertEqual(report["next_estimate"], {"usd": "8.53"})
            self.assertIsNone(report["runs"][other.name]["posted_usd"])
            self.assertIsNone(report["runs"][other.name]["verified_teardown_utc"])

    def test_saved_spend_review_counts_pending_and_active_without_double_counting_posted_usage(self):
        report = {"currency": "USD", "notification_levels_usd": [25, 50, 100], "observed_at": self.now.isoformat(),
                  "posted_pre_tax_usd": "8.00", "runs": {
                      "closed_pending": {"posted_usd": None, "reserved_usd": "4.00",
                                         "verified_teardown_utc": self.now.isoformat()},
                      "active": {"posted_usd": "3.00", "reserved_usd": "8.00", "verified_teardown_utc": None},
                      "closed_posted": {"posted_usd": "5.00", "reserved_usd": "9.00",
                                        "verified_teardown_utc": self.now.isoformat()},
                  }}
        result = spend_review(report, Decimal("2"), Decimal("20"))
        self.assertEqual((result["pending_or_active_reserve_usd"], result["projected_usd"]), ("9.00", "19.00"))
        self.assertEqual(result["status"], "within_reviewed_ceiling")
        thresholds = spend_review(report | {"posted_pre_tax_usd": "76.00"}, Decimal("51"), Decimal("150"))
        self.assertEqual(thresholds["posted_notification_levels_usd"], [50, 75])
        self.assertEqual(thresholds["projected_notification_levels_usd"], [100, 125])

        self.assertEqual(spend_review(report, Decimal("2"), Decimal("18"))["status"], "above_reviewed_ceiling")
        no_posted = report | {"posted_pre_tax_usd": None}
        self.assertEqual(spend_review(no_posted, Decimal("0"), Decimal("18"))["status"], "posted_cost_unavailable")

    def test_empty_billing_rows_are_pending(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            self.make_run(root, self.alias, "8.37")
            with patch("campaign_cost.federation_boundary"):
                report = campaign_report(root, self.now, query=lambda *_: {})
            self.assertIsNone(report["posted_pre_tax_usd"])
            self.assertEqual(report["groups_with_posted_cost"], 0)

    def test_free_catalog_is_queried_with_no_reservation_and_keeps_unknown_cost_pending(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            run = self.make_run(root, self.alias, "0")
            (run / "cost-binding.json").unlink()
            reviewed = {"sha256": "b" * 64, "utc": self.now.isoformat()}
            write_once(run / "catalog-free.started.json", reviewed)
            write_once(run / "catalog-free.applied.json", reviewed | {"stage": "catalog-free",
                                                                       "creates": ["azapi_resource.catalog"]})
            write_once(run / "catalog-deployment-fixture.started.json", {"run": self.alias, "utc": self.now.isoformat()})

            def verify_scope(binding, groups, start, end):
                self.assertEqual(groups, {self.group})
                return {}

            with patch("campaign_cost.federation_boundary"):
                pending = campaign_report(root, self.now, query=verify_scope)
                write_once(run / "cleanup.json", {"group_absent": True, "state_empty": True, "utc": self.now.isoformat()})
                posted = campaign_report(root, self.now, query=lambda *_: {self.group: Decimal("0.03")})
            self.assertEqual(pending["groups_without_verified_teardown"], 1)
            self.assertEqual(pending["active_estimated_usd"], "0.00")
            self.assertIsNone(pending["runs"][self.alias]["posted_usd"])
            line = posted["runs"][self.alias]
            self.assertEqual(posted["groups_without_verified_teardown"], 0)
            self.assertEqual((line["estimate_basis"], line["estimate_usd"], line["posted_usd"]),
                             ("api_center_free", "0.00", "0.03"))
            self.assertEqual(line["tenant_id"], "approved-tenant")
            self.assertEqual(line["subscription_id"], "approved-sub")
