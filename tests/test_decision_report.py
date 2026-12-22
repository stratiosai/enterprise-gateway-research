import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
from report import METRICS, OPTIONS, compare
from scenario import checkpoint_once, digest, utc


class DecisionReportTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.source = self.save("basis.json", {"description": "comparison fixture"})
        self.packet = {
            "schema_version": 1, "billing": None, "decision": None,
            "basis": {"currency": "USD", "period_days": 30, "workload": "fixture comparison", "source": self.source,
                      "targets": {"rto_seconds": 60, "rpo_seconds": 0, "team_isolation": True,
                                  "protocols": ["streamable-http"]}},
            "options": {name: {"metrics": dict.fromkeys(METRICS), "runs": {}} for name in OPTIONS},
        }

    def save(self, name, value):
        path = self.root / name
        checkpoint_once(path, value)
        return {"path": name, "sha256": digest(path)}

    def test_forecast_and_missing_measurements_do_not_become_a_rank_or_approval(self):
        self.packet["options"]["extend"]["metrics"]["monthly_usd"] = {
            "basis": "forecast", "value": "12.50", "source": self.source}
        result = compare(self.packet, self.root)
        self.assertEqual(result["options"]["extend"]["forecast"], ["monthly_usd"])
        self.assertIsNone(result["options"]["extend"]["meets_targets"])
        self.assertIsNone(result["decision"])
        self.assertFalse(result["actual_cost_reconciled"])

    def test_same_pilot_cannot_pay_for_two_options_or_use_changed_artifacts(self):
        run = "eg-0123456789ab"
        destroyed = utc().isoformat()
        teardown = self.save("teardown.json", {"group_absent": True, "state_empty": True, "utc": destroyed})
        self.packet["billing"] = self.save("billing.json", {"invoice_status": "posted_cost_only", "currency": "USD",
            "observed_at": utc().isoformat(), "runs": {run: {"verified_teardown_utc": destroyed,
                                                          "estimate_usd": "4.80", "posted_usd": None}}})
        self.packet["options"]["extend"]["runs"][run] = teardown
        result = compare(self.packet, self.root)
        self.assertTrue(result["options"]["extend"]["runs"][run]["posted_cost_pending"])
        self.packet["options"]["isolate"]["runs"][run] = teardown
        with self.assertRaisesRegex(ValueError, "exactly one option"):
            compare(self.packet, self.root)
        self.packet["options"]["isolate"]["runs"].clear()
        (self.root / "teardown.json").write_text(json.dumps({"group_absent": False}))
        with self.assertRaisesRegex(ValueError, "reviewed digest"):
            compare(self.packet, self.root)
