from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalog_run


class CatalogRunTest(unittest.TestCase):
    def setUp(self):
        self.run = "eg-123456789abc"
        self.binding = {"run": self.run, "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=40)).isoformat()}
        self.quote = {"budget_amount": 100, "thresholds_percent": [25, 50, 100], "recipient_verified": True, "currency": "USD"}
        self.stage = {"stage": "catalog-free", "estimated_usd": "0", "creates": ["module.catalog.azapi_resource.catalog"]}
        self.plan = self.stage | {"plan_sha256": "b" * 64}
        self.applied = self.stage | {"sha256": "b" * 64}
        self.cleanup = {"group_absent": True, "state_empty": True}

    def test_declined_stage_cleans_budget_without_applying_catalog(self):
        invoke = Mock(side_effect=[self.quote, self.plan, self.cleanup])
        with TemporaryDirectory() as tmp:
            journal = Path(tmp)
            action = lambda: catalog_run.provision(self.binding, journal, "a" * 64,
                                                   invoke=invoke, approve=lambda *_: "declined")
            with self.assertRaisesRegex(ValueError, "declined"):
                catalog_run.execute(self.binding, journal, provision=action, invoke=invoke)
            self.assertTrue(json.loads((journal / "teardown.json").read_text())["group_absent"])
        self.assertEqual([call.args[:2] for call in invoke.call_args_list],
                         [("scenario.py", "budget-apply"), ("protected_stage.py", "plan"),
                          ("protected_stage.py", "cleanup")])

    def test_unexpected_scope_or_budget_stops_before_catalog_write(self):
        options = ((self.quote | {"currency": "CAD"}, self.plan), (self.quote, self.plan | {"estimated_usd": "5"}))
        for budget, plan in options:
            invoke = Mock(side_effect=[budget, plan])
            with self.subTest(budget=budget, plan=plan), TemporaryDirectory() as tmp:
                with self.assertRaises(ValueError):
                    catalog_run.provision(self.binding, Path(tmp), "a" * 64, invoke=invoke)
                self.assertNotIn(("protected_stage.py", "apply"), [call.args[:2] for call in invoke.call_args_list])

    def test_exact_catalog_stage_is_applied_and_receipt_retained(self):
        invoke = Mock(side_effect=[self.quote, self.plan, self.applied])
        with TemporaryDirectory() as tmp:
            journal = Path(tmp)
            catalog_run.provision(self.binding, journal, "a" * 64, invoke=invoke, approve=lambda *_: "b" * 64)
            self.assertEqual(json.loads((journal / "catalog-applied.json").read_text()), self.applied)
        self.assertEqual(invoke.call_args.args[-2:], ("--plan-sha256", "b" * 64))

    def test_failed_version_control_cannot_be_published_as_verified(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            folder = root / "evidence" / self.run / ("catalog-deployment-" + "c" * 32)
            folder.mkdir(parents=True)
            for filename, data in catalog_run.CHECKPOINTS.items():
                (folder / filename).write_text(json.dumps({"run": self.run} | data))
            result = {"run": self.run, "evidence": str(folder.relative_to(root)), "versions_verified": 2}
            def receipts():
                return catalog_run.version_receipts(self.binding, invoke=Mock(return_value=result),
                                                    resolve=lambda _, path: path)
            with patch.object(catalog_run, "ROOT", root):
                self.assertEqual(len(receipts()), 6)
                (folder / "verify-fixture-v2.json").write_text(json.dumps({"run": self.run,
                                                                          "wrong_version_refused": False}))
                with self.assertRaisesRegex(ValueError, "incomplete catalog checkpoint"):
                    receipts()
