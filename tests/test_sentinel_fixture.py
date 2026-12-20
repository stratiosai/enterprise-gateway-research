from datetime import timedelta
from decimal import Decimal
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_stage
import scenario
import sentinel_fixture as fixture


class SentinelFixtureTest(unittest.TestCase):
    def setUp(self):
        self.now = fixture.utc()
        self.binding = {"run": "eg-123456789abc", "region": "eastus",
                        "subscription_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        "expires_at": (self.now + timedelta(hours=1)).isoformat()}
        self.quote = {"profile": fixture.STAGE, "region": "eastus", "expires_at": self.binding["expires_at"],
                      "as_of": self.now.isoformat(), "rates": {
                          "Sentinel": {"usd_per_gb": "4.3"}, "Log Analytics": {"usd_per_gb": "2.3"},
                      }}

    def test_quote_reserves_two_daily_caps_at_paid_rate_with_allowance(self):
        self.assertEqual(fixture.quote_amount(self.binding, self.quote, self.now), Decimal("1.65"))
        self.quote["rates"]["Sentinel"]["usd_per_gb"] = "0"
        with self.assertRaisesRegex(ValueError, "paid retail rates"):
            fixture.quote_amount(self.binding, self.quote, self.now)

    def test_enabled_alert_or_incident_creation_refused(self):
        _, name = fixture.names(self.binding)
        properties = {"enabled": False, "incidentConfiguration": {"createIncident": False},
                      "query": fixture.query(self.binding)}
        item = {"address": "azapi_resource.disabled_rule", "type": "azapi_resource", "change": {
            "after": {"name": name, "type": f"Microsoft.SecurityInsights/alertRules@{fixture.API}",
                      "body": {"kind": "Scheduled", "properties": properties}},
        }}
        fixture.validate_create(self.binding, item)
        properties["enabled"] = True
        with self.assertRaisesRegex(ValueError, "expected disabled"):
            fixture.validate_create(self.binding, item)

    def test_cleanup_refuses_another_alert_in_the_same_workspace(self):
        address = "azapi_resource.disabled_rule"
        good = fixture.resource_ids(self.binding)[address]
        row = {"type": "azapi_resource", "mode": "managed", "address": address,
               "change": {"actions": ["delete"], "before": {"id": good}}}
        plan = {"resource_changes": [row]}
        self.assertEqual(protected_stage.review_removal(plan, self.binding, fixture.STAGE, {}), [row])
        row["change"]["before"]["id"] = good.rsplit("/", 1)[0] + "/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
        with self.assertRaisesRegex(ValueError, "isolated Sentinel workspace"):
            protected_stage.review_removal(plan, self.binding, fixture.STAGE, {})

    def test_group_cleanup_waits_for_index_without_ignoring_other_resources(self):
        workspace = fixture.scope(self.binding).lower()
        pause = Mock()
        with patch.object(scenario, "az", side_effect=[[{"id": workspace}], []]) as azure:
            scenario.wait_for_group_inventory(self.binding, "rg-test", set(), {workspace}, pause=pause)
            self.assertEqual(azure.call_count, 2)
            pause.assert_called_once_with(5)
        with patch.object(scenario, "az", return_value=[{"id": workspace + "-other"}]):
            with self.assertRaisesRegex(ValueError, "other resources"):
                scenario.wait_for_group_inventory(self.binding, "rg-test", set(), {workspace}, pause=pause)
