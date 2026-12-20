from copy import deepcopy
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
import sys
import unittest
from uuid import UUID

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import lab_cost
from quote_edge import quote
from scenario import read


class EdgeQuoteTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 20, 16, 0, tzinfo=timezone.utc)
        header = {"currency": "USD", "region": "eastus", "as_of": self.now.isoformat(), "duration_hours": "2"}
        profiles = read(lab_cost.PROFILES)
        self.base = header | {"components": {
            name: {"usd": "1", "source": "fixture"}
            for name in profiles["apim-standard-v2-network"]["quoted_components"]
        }}
        self.additions = header | {"components": {
            "certificates": {"usd": "1", "source": "fixture"},
            "edge_diagnostics": {"usd": "2", "source": "fixture"},
        }}
        self.rows = [
            {"armRegionName": "eastus", "currencyCode": "USD", "type": "Consumption",
             "productName": "Application Gateway WAF v2", "skuName": "Standard", "meterName": name,
             "unitOfMeasure": "1/Hour", "meterId": str(UUID(int=index)), "effectiveStartDate": "2026-01-01T00:00:00Z",
             "tierMinimumUnits": 0, "retailPrice": price}
            for index, (name, price) in enumerate(
                ((lab_cost.WAF_FIXED_METER, "0.360"), (lab_cost.WAF_CAPACITY_METER, "0.0144")), 1
            )
        ]

    def build(self, units="10"):
        return quote(self.base, self.additions, Decimal(units), self.now, fetch=lambda *_: self.rows)["components"]

    def test_prices_fixed_and_reserved_capacity_for_entire_lease(self):
        result = self.build()
        self.assertEqual(result["waf"]["usd"], "1.01")
        self.assertEqual(result["diagnostics"]["usd"], "3.00")
        self.assertEqual(result["public_ip"]["usd"], "0")
        self.assertEqual(self.base["components"]["diagnostics"]["usd"], "1")
        self.assertEqual(self.build("12")["waf"]["usd"], "1.07")

    def test_refuses_wrong_duration_or_capacity_below_fixed_floor(self):
        with self.assertRaisesRegex(ValueError, "at least ten"):
            self.build("9")
        self.additions["duration_hours"] = "1"
        with self.assertRaisesRegex(ValueError, "matching quote"):
            self.build()

    def test_budget_check_refuses_underquoted_capacity_and_public_frontend(self):
        result = self.build()
        changed = deepcopy(result)
        changed["waf"]["meters"][1].update(quantity="10", usd="0.1440")
        with self.assertRaisesRegex(ValueError, "ten-unit"):
            lab_cost.check_private_waf_quote(changed, Decimal("2"))
        changed = deepcopy(result)
        changed["public_ip"]["usd"] = "0.01"
        with self.assertRaisesRegex(ValueError, "no public IP"):
            lab_cost.check_private_waf_quote(changed, Decimal("2"))
