import copy
from datetime import datetime, timedelta, timezone
from decimal import Decimal
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import lab_cost


class CostPreflightTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 19, tzinfo=timezone.utc)
        self.profile = "apim-developer-mcp"
        self.spec = json.loads(lab_cost.PROFILES.read_text())[self.profile]
        components = {
            key: {"usd": "0.10", "source": "synthetic quote"}
            for key in self.spec["quoted_components"]
        }
        components["gateway"] = {"usd": "0.5264", "source": lab_cost.PRICES,
                                 "meter": "Developer Unit", "hourly_usd": "0.0658", "units": 1}
        self.proof = {
            "profile": self.profile, "region": "eastus", "currency": "USD",
            "as_of": self.now.isoformat(), "duration_hours": "8",
            "estimate_usd": "1.03", "components": components,
        }

    def verify(self, proof, ceiling="50", lease=7, region="eastus"):
        return lab_cost.check(proof, self.spec, self.profile, region, Decimal(ceiling),
                              self.now + timedelta(hours=lease), self.now)

    def test_verified_cost_rounds_up(self):
        self.assertEqual(self.verify(self.proof), Decimal("1.03"))

    def test_rejects_ceiling_region_and_lease_mismatch(self):
        for arguments in ({"ceiling": "1.02"}, {"region": "westus"}, {"lease": 9}, {"lease": 0}):
            with self.subTest(**arguments), self.assertRaises(ValueError):
                self.verify(self.proof, **arguments)

    def test_rejects_missing_price_changed_gateway_and_stale_quote(self):
        for changed in ("source", "effective", "units", "total"):
            proof = copy.deepcopy(self.proof)
            if changed == "source":
                del proof["components"]["runtime"]
            elif changed == "effective":
                proof["as_of"] = (self.now - timedelta(days=2)).isoformat()
            elif changed == "units":
                proof["components"]["gateway"]["units"] = 2
            else:
                proof["estimate_usd"] = "0"
            with self.subTest(changed=changed), self.assertRaises(ValueError):
                self.verify(proof)
