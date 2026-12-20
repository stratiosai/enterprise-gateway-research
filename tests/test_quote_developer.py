from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from quote_developer import meter


class RetailQuoteTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 19, tzinfo=timezone.utc)
        self.row = {
            "armRegionName": "eastus", "currencyCode": "USD", "type": "Consumption",
            "productName": "Log Analytics", "skuName": "Analytics Logs",
            "meterName": "Analytics Logs Data Ingestion", "unitOfMeasure": "1 GB",
            "effectiveStartDate": "2026-01-01T00:00:00Z", "tierMinimumUnits": 0,
            "retailPrice": 0, "meterId": "test-meter",
        }

    def price(self, rows):
        return meter(rows, "eastus", self.now, "Log Analytics", "Analytics Logs",
                     "Analytics Logs Data Ingestion", "1 GB")

    def test_uses_paid_rate_and_ignores_future_and_other_regions(self):
        fixtures = [self.row, self.row | {"tierMinimumUnits": 5, "retailPrice": "2.30"},
                    self.row | {"tierMinimumUnits": 5, "retailPrice": "5.40", "armRegionName": "westus"},
                    self.row | {"tierMinimumUnits": 5, "retailPrice": "9.99",
                                "effectiveStartDate": "2027-01-01T00:00:00Z"}]
        self.assertEqual(self.price(fixtures), (Decimal("2.30"), "test-meter"))

    def test_refuses_missing_and_conflicting_prices(self):
        with self.assertRaisesRegex(ValueError, "no paid"):
            self.price([self.row])
        valid = self.row | {"retailPrice": "2.30", "tierMinimumUnits": 5}
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            self.price([valid, valid | {"retailPrice": "2.40"}])
