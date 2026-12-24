from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalog_run
import protected_run
import workload_evidence
from scenario import budget_scope, checkpoint_once


class CatalogRunTest(unittest.TestCase):
    def setUp(self):
        self.run = "eg-123456789abc"
        self.binding = {"run": self.run, "subscription_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                        "expires_at": (datetime.now(timezone.utc) + timedelta(minutes=40)).isoformat()}
        self.quote = {"budget_amount": 100, "thresholds_percent": [25, 50, 100], "recipient_verified": True,
                      "currency": "USD", "budget_plan_sha256": "a" * 64, "budget_resource_id": budget_scope(self.binding).lower()}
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
        options = ((self.quote | {"currency": "CAD"}, self.plan),
                   (self.quote | {"budget_resource_id": "other-group"}, self.plan),
                   (self.quote | {"budget_plan_sha256": "c" * 64}, self.plan),
                   (self.quote, self.plan | {"estimated_usd": "5"}))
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
            checkpoint_once(journal / "started.json", {"attempt": "c" * 32, "workload_plan_sha256": "e" * 64})
            catalog_run.provision(self.binding, journal, "a" * 64, invoke=invoke, approve=lambda *_: "b" * 64)
            self.assertEqual(json.loads((journal / "catalog-applied.json").read_text()), self.applied)
            self.assertEqual(json.loads((journal / "catalog-approval.json").read_text())["stage_plan_sha256"], "b" * 64)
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

    def test_resume_uses_exact_saved_attempt_and_cleans_up_without_publishing(self):
        for missing in (False, True):
            with self.subTest(missing=missing), TemporaryDirectory() as tmp:
                root = Path(tmp).resolve()
                runs = root / "runs"
                directory = runs / self.run
                journal = directory / "catalog-deployment"
                attempt, approved = "d" * 32, "e" * 64
                folder = root / "evidence" / self.run / f"catalog-deployment-{attempt}"
                folder.mkdir(parents=True, mode=0o700)
                journal.mkdir(parents=True, mode=0o700)
                now = datetime.now(timezone.utc)
                checkpoint_once(journal / "started.json", {
                    "run": self.run, "attempt": attempt, "workload_plan_sha256": approved,
                    "started_utc": (now - timedelta(minutes=2)).isoformat(),
                })
                checkpoint_once(directory / "catalog-deployment-fixture.started.json", {
                    "run": self.run, "evidence": str(folder.relative_to(root)),
                    "utc": (now - timedelta(minutes=1)).isoformat(),
                })
                for name, record in catalog_run.CHECKPOINTS.items():
                    if not missing or name != "withdraw-fixture-v2.json":
                        checkpoint_once(folder / name, record | {"run": self.run, "utc": now.isoformat()})

                def invoke(script, *args, timeout):
                    self.assertEqual((script, *args), ("protected_stage.py", "cleanup", "--run", self.run))
                    return self.cleanup

                cleanup = Mock(side_effect=invoke)
                replay, provision = Mock(), Mock()
                with (patch.object(catalog_run, "ROOT", root), patch.object(catalog_run, "RUNS", runs),
                      patch.object(workload_evidence, "ROOT", root), patch.object(protected_run, "ROOT", root)):
                    def resume():
                        return protected_run.execute(
                            self.binding, journal, resume=True, approved_plan_sha256=approved,
                            replay=replay, provision=provision, resume_collect=catalog_run.collect_saved,
                            invoke=cleanup)

                    if missing:
                        with self.assertRaisesRegex(ValueError, "inside the private run"):
                            resume()
                        self.assertFalse((journal / "evidence.json").exists())
                    else:
                        receipt = resume()
                        self.assertEqual(receipt["linked_evidence"], 6)
                        self.assertTrue(receipt["teardown_verified"])
                cleanup.assert_called_once()
                replay.assert_not_called()
                provision.assert_not_called()
