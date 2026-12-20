from copy import deepcopy
from datetime import timedelta
from decimal import Decimal
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import lab_cost
from quote_agent365 import add_archive, add_calls, add_license
from scenario import utc


class Agent365QuoteTest(unittest.TestCase):
    def setUp(self):
        self.now = utc()
        self.base = {"as_of": self.now.isoformat(), "region": "eastus", "currency": "USD", "duration_hours": "2",
                     "components": {name: {"usd": "0.10", "source": "synthetic workload fixture"}
                                    for name in ("runtime", "registry", "diagnostics", "storage", "egress")}}
        self.prices = {
            "armRegionName": "eastus", "currencyCode": "USD", "type": "Consumption", "productName": "API Management",
            "skuName": "Basic v2", "meterName": "Basic v2 Calls", "unitOfMeasure": "10K", "tierMinimumUnits": 1000,
            "retailPrice": "0.03", "meterId": "11111111-1111-1111-1111-111111111111",
            "effectiveStartDate": (self.now - timedelta(days=1)).isoformat(),
        }
        self.approval = {"as_of": self.now.isoformat(), "currency": "USD", "basis": "existing_approved",
                         "licensed_test_users": 2, "incremental_usd": "0", "source": "approved license-owner receipt"}

    def quote(self, requests=10_001):
        blob = [self.prices | {"productName": "General Block Blob v2", "skuName": "Hot ZRS", "meterName": name,
                               "unitOfMeasure": unit, "retailPrice": "0.01"}
                for name, unit in lab_cost.BASIC_ARCHIVE_METERS.items()]
        base = add_archive(self.base, self.now, fetch=lambda *_: blob)
        return add_calls(base, requests, self.now, fetch=lambda *_: [
            self.prices | {"retailPrice": "0", "tierMinimumUnits": 0}, self.prices])

    def test_quote_reserves_paid_overage_even_when_free_meter_is_available(self):
        calls = self.quote()["components"]["gateway_calls"]
        self.assertEqual(calls["billable_blocks"], 2)
        self.assertEqual(calls["usd"], "0.06")

    def test_quote_does_not_generate_a_complete_estimate_without_license_approval(self):
        bare = self.quote()
        profile = lab_cost.BASIC_AGENT_PROFILE
        spec = json.loads(lab_cost.PROFILES.read_text())[profile]
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "quote.json"
            path.write_text(json.dumps(bare))
            args = SimpleNamespace(duration_hours="2", profile=profile, region="eastus", quote=path)
            with self.assertRaisesRegex(ValueError, "agent_licenses"):
                lab_cost.estimate(args, spec, self.now)
            path.write_text(json.dumps(add_license(bare, self.approval, "a" * 64, self.now)))
            with patch.object(lab_cost, "retail_hourly", return_value=Decimal("0.20548")):
                estimate = lab_cost.estimate(args, spec, self.now)
            amount = lab_cost.check(estimate, spec, profile, "eastus", Decimal("50"),
                                    self.now + timedelta(hours=2), self.now)
            self.assertEqual(amount, Decimal("1.02"))
            tampered = deepcopy(estimate)
            tampered["components"]["gateway_calls"].update({"billable_blocks": 0, "usd": "0"})
            tampered["estimate_usd"] = str(lab_cost.total(tampered["components"]))
            with self.assertRaisesRegex(ValueError, "paid retail rate"):
                lab_cost.check(tampered, spec, profile, "eastus", Decimal("50"),
                               self.now + timedelta(hours=2), self.now)

    def test_incremental_license_must_include_nonzero_owner_quote(self):
        with self.assertRaisesRegex(ValueError, "owner-approved license estimate"):
            add_license(self.quote(), self.approval | {"basis": "quoted_incremental"}, "a" * 64, self.now)
        result = add_license(self.quote(), self.approval | {"basis": "quoted_incremental", "incremental_usd": "180"},
                             "b" * 64, self.now)
        self.assertEqual(result["components"]["agent_licenses"]["usd"], "180")

    def test_unknown_call_rate_and_stale_license_approval_fail(self):
        with self.assertRaisesRegex(ValueError, "no paid USD rate"):
            add_calls(self.base, 100, self.now,
                      fetch=lambda *_: [self.prices | {"retailPrice": "0", "tierMinimumUnits": 0}])
        with self.assertRaisesRegex(ValueError, "past seven days"):
            add_license(self.quote(), self.approval | {"as_of": (self.now - timedelta(days=8)).isoformat()},
                        "a" * 64, self.now)

