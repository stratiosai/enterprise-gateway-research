from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import scenario


class FoundationTest(unittest.TestCase):
    def setUp(self):
        self.manifest = dict(
            run="eg-123456789abc", expires_at="2026-12-19T22:00:00Z", region="eastus",
            subscription_id="a0000000-0000-0000-0000-000000000000",
            tenant_id="b0000000-0000-0000-0000-000000000000", contact_email="op@example.com"
        )

    def test_reject_wrong_tenant_or_subscription(self):
        account = {"id": self.manifest["subscription_id"], "tenantId": self.manifest["tenant_id"],
                   "state": "Enabled", "environmentName": "AzureCloud"}
        scenario.verify_account(self.manifest, account)
        for key in ("tenantId", "id"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "does not match"):
                scenario.verify_account(self.manifest, account | {key: "changed"})

    def test_expired_run_cannot_apply(self):
        with self.assertRaisesRegex(ValueError, "lease expired"):
            scenario.apply_budget(None, None, None, self.manifest | {"expires_at": "2000-01-01T00:00:00Z"})

    def test_rejects_shared_replacement(self):
        plan = {"variables": {k: {"value": v} for k, v in self.manifest.items()},
                "resource_changes": [{"address": scenario.GROUP,
                                      "change": {"actions": ["delete", "create"]}}]}
        with self.assertRaisesRegex(ValueError, "replacement"):
            scenario.inspect_plan(plan, self.manifest, "create")

    def test_actual_spend_readback_enforces_both_alerts(self):
        receipt = {"id": scenario.budget_scope(self.manifest),
                   "properties": {"amount": 100, "timeGrain": "Monthly", "category": "Cost",
                                  "currentSpend": {"unit": "USD"}, "notifications": {}}}
        for threshold in (25, 50, 100):
            receipt["properties"]["notifications"][str(threshold)] = {
                "enabled": True, "threshold": threshold, "thresholdType": "Actual",
                "operator": "GreaterThanOrEqualTo", "contactEmails": ["op@example.com"]}
        self.assertEqual(scenario.verify_budget(receipt, self.manifest)["currency"], "USD")
        receipt["properties"]["notifications"]["50"]["enabled"] = False
        with self.assertRaisesRegex(ValueError, "thresholds"):
            scenario.verify_budget(receipt, self.manifest)
