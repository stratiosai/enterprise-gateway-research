"""Exercise the Free API Center command chain with an in-memory provider."""

from contextlib import redirect_stdout
from datetime import timedelta
from decimal import Decimal
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory, TemporaryFile
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import campaign_cost
import catalog_deployment_fixture
import catalog_run
import protected_run
import scenario
import workload_evidence
import workload_plan
from protected_stage import stage_cleanup_receipt
from scenario import checkpoint_once, digest, read, utc

RUN = "eg-123456789abc"
STAGE_BYTES = b"synthetic Terraform plan bytes"
STAGE_SHA = sha256(STAGE_BYTES).hexdigest()
BUDGET_SHA = "b" * 64


class FreeCatalogWorkflowTest(TestCase):
    def test_review_apply_replay_teardown_and_cost_closeout(self):
        with TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            runs = root / ".local" / "scenarios"
            directory = runs / RUN
            directory.mkdir(parents=True, mode=0o700)
            journal = directory / "catalog-deployment"
            binding = {"run": RUN, "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                       "subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "region": "eastus",
                       "expires_at": (utc() + timedelta(hours=1)).isoformat(), "contact_email": "lab@example.invalid"}
            checkpoint_once(directory / "binding.json", binding)
            checkpoint_once(directory / "plan.json", {"sha256": BUDGET_SHA})
            center, assets = catalog_deployment_fixture.asset_path(binding)
            sample = assets + "/swagger-petstore"
            store = {sample: {"id": sample, "name": "swagger-petstore", "properties": {"kind": "rest"}}}
            calls = []

            def fetch(manifest, command, method_flag, method, url_flag, url):
                self.assertEqual(manifest, binding)
                self.assertEqual((command, method_flag, method, url_flag), ("rest", "--method", "get", "--url"))
                path = urlsplit(url).path
                if path == center:
                    return {"id": center, "sku": {"name": "Free"}}
                if path in store:
                    return store[path]
                return {"value": [row for key, row in store.items() if key.rsplit("/", 1)[0] == path]}

            def write(manifest, method, path, body=None):
                self.assertEqual(manifest, binding)
                self.assertTrue(path.startswith(center + "/"))
                if method == "put":
                    self.assertNotIn(path, store)
                    store[path] = {"id": path, "name": path.rsplit("/", 1)[-1], **body}
                else:
                    self.assertEqual(method, "delete")
                    self.assertNotEqual(path, sample)
                    del store[path]

            stage = {"stage": "catalog-free", "estimated_usd": "0", "creates": ["module.catalog.azapi_resource.catalog"]}

            def child(script, *args, timeout):
                self.assertGreater(timeout, 0)
                self.assertEqual(args[args.index("--run") + 1], RUN)
                calls.append((script, args[0]))
                if script == "scenario.py":
                    self.assertEqual(args, ("budget-apply", "--run", RUN, "--plan-sha256", BUDGET_SHA))
                    receipt = scenario.verify_budget({"id": scenario.budget_scope(binding), "properties": {
                        "amount": 100, "category": "Cost", "timeGrain": "Monthly", "currentSpend": {"unit": "USD"},
                        "notifications": {str(level): {"enabled": True, "threshold": level,
                            "operator": "GreaterThanOrEqualTo", "thresholdType": "Actual",
                            "contactEmails": [binding["contact_email"]]} for level in (25, 50, 100)},
                    }}, binding) | {"budget_plan_sha256": BUDGET_SHA}
                    checkpoint_once(directory / "apply-started.json", {"utc": utc().isoformat()})
                    checkpoint_once(directory / "budget.json", receipt)
                    return receipt
                if script == "catalog_deployment_fixture.py":
                    attempt = args[args.index("--attempt") + 1]
                    self.assertEqual(attempt, read(journal / "started.json")["attempt"])
                    folder = root / "evidence" / RUN / f"catalog-deployment-{attempt}"
                    folder.mkdir(parents=True, mode=0o700)
                    checkpoint_once(directory / "catalog-deployment-fixture.started.json",
                                    {"run": RUN, "evidence": str(folder.relative_to(root)), "utc": utc().isoformat(),
                                     "schema": catalog_deployment_fixture.EVIDENCE_SCHEMA})

                    def record_step(name, result):
                        checkpoint_once(folder / f"{name}.json", result | {"run": RUN, "utc": utc().isoformat()})

                    catalog_deployment_fixture.rehearsal(binding, record_step, fetch=fetch, writer=write)
                    return {"run": RUN, "evidence": str(folder.relative_to(root)), "versions_verified": 2}
                self.assertEqual(script, "protected_stage.py")
                if args[0] == "plan":
                    self.assertEqual(args[-2:], ("--stage", "catalog-free"))
                    binary = directory / "infra/lab/api-center/catalog-free.tfplan"
                    binary.parent.mkdir(parents=True, mode=0o700)
                    binary.write_bytes(STAGE_BYTES)
                    binary.chmod(0o600)
                    return stage | {"plan_sha256": STAGE_SHA}
                if args[0] == "apply":
                    self.assertEqual(args[-2:], ("--plan-sha256", STAGE_SHA))
                    started = {"sha256": STAGE_SHA, "utc": utc().isoformat()}
                    checkpoint_once(directory / "catalog-free.started.json", started)
                    checkpoint_once(directory / "catalog-free.applied.json",
                                    {"stage": "catalog-free", "creates": stage["creates"]} | started)
                    return stage | started
                self.assertEqual(args[0], "cleanup")
                self.assertIn(sample, store)
                self.assertFalse(any("/deployments/" in path for path in store))
                store.clear()
                cleanup = {"group_absent": True, "state_empty": True, "utc": utc().isoformat()}
                checkpoint_once(directory / "cleanup.json", cleanup)
                return stage_cleanup_receipt(directory, cleanup | {"workload_stages_deleted": ["catalog-free"]})

            provision, replay, execute = catalog_run.provision, catalog_run.version_receipts, protected_run.execute

            def command(*arguments):
                output = io.StringIO()
                with patch.object(sys, "argv", ["scenario.py", *arguments]), redirect_stdout(output):
                    self.assertEqual(scenario.main(), 0)
                return json.loads(output.getvalue())

            common = ("catalog-deployment", "--run", RUN, "--residual-cost-owner", "Lab Platform",
                      "--budget-plan-sha256", BUDGET_SHA)
            with (TemporaryFile(mode="w+") as operator_input,
                  patch.object(catalog_run, "ROOT", root), patch.object(catalog_run, "RUNS", runs),
                  patch.object(workload_plan, "RUNS", runs), patch.object(workload_evidence, "ROOT", root),
                  patch.object(workload_plan.shutil, "which", side_effect=lambda name: f"/example/{name}"),
                  patch.object(workload_evidence, "RUNS", runs),
                  patch.object(catalog_run, "provision", side_effect=lambda *args: provision(*args, invoke=child)),
                  patch.object(catalog_run, "version_receipts", side_effect=lambda *args: replay(*args, invoke=child)),
                  patch.object(catalog_run, "execute", side_effect=lambda *args, **kw:
                               execute(*args, invoke=child, **kw)),
                  patch.object(scenario, "az", side_effect=AssertionError("live Azure is outside this test"))):
                operator_input.write(STAGE_SHA + "\n")
                operator_input.seek(0)
                plan = command(*common)
                self.assertEqual(calls, [])
                self.assertFalse(journal.exists())
                with patch.object(sys, "stdin", operator_input), patch.object(operator_input, "isatty", return_value=True):
                    result = command(*common, "--apply", "--plan-sha256", plan["plan_sha256"])
                self.assertEqual(result["catalog_evidence_files"], 6)
                self.assertTrue(result["teardown_verified"])
                evidence = command("workload-evidence", "--scenario", "catalog-deployment", "--run", RUN,
                                   "--index-sha256", digest(journal / "evidence.json"),
                                   "--teardown-sha256", digest(journal / "teardown.json"))
                self.assertEqual(evidence["observed"]["withdrawals_verified"], 2)
                self.assertTrue(evidence["observed"]["exact_readback_fields_verified"])
                self.assertFalse(evidence["observed"]["actual_apim_route"])
                self.assertEqual(evidence["teardown_scope"], "scoped_stage_and_foundation")
                pins = (digest(journal / "evidence.json"), digest(journal / "teardown.json"))
                marker = directory / "stage-cleanup.json"
                original_marker = marker.read_bytes()
                marker.write_text(json.dumps(read(marker) | {"workload_stages_deleted": []}))
                with self.assertRaisesRegex(ValueError, "differs from its scoped cleanup receipt"):
                    workload_evidence.review(RUN, "catalog-deployment", *pins)
                marker.write_bytes(original_marker)
                teardown_path = journal / "teardown.json"
                original_teardown = teardown_path.read_bytes()
                teardown_path.write_bytes((directory / "cleanup.json").read_bytes())
                with self.assertRaisesRegex(ValueError, "differs from its scoped cleanup receipt"):
                    workload_evidence.review(RUN, "catalog-deployment", pins[0], digest(teardown_path))
                teardown_path.write_bytes(original_teardown)
                start_path = journal / "teardown-started.json"
                original_start = start_path.read_bytes()
                start_path.write_text(json.dumps(read(start_path) | {"attempt": "d" * 32}))
                with self.assertRaisesRegex(ValueError, "teardown checkpoint differs from the original attempt"):
                    workload_evidence.review(RUN, "catalog-deployment", *pins)
                start_path.write_bytes(original_start)
                index = read(journal / "evidence.json")
                sources = {name: read(root / "evidence" / RUN / name) for name in index["sha256"]}
                folder, = {Path(name).parent.name for name in sources}
                missing_withdrawal = {name: row for name, row in sources.items()
                                      if not name.endswith(("/complete.json", "/withdraw-fixture-v2.json"))}
                with self.assertRaisesRegex(ValueError, "required original checkpoints"):
                    workload_evidence.catalog(directory, root / "evidence" / RUN / folder, missing_withdrawal,
                                              scenario.lab_cost.timestamp(read(journal / "started.json")["started_utc"]),
                                              scenario.lab_cost.timestamp(read(journal / "teardown.json")["utc"]))
                verified = sources[f"{folder}/verify-fixture-v2.json"]["observed"]
                with patch.dict(verified, {"definition_path": verified["definition_path"].replace("fixture-v2", "fixture-v1")}):
                    with self.assertRaisesRegex(ValueError, "exact fixture-v2 deployment"):
                        workload_evidence.verify_catalog_readbacks(folder, sources)
                withdrawal = sources[f"{folder}/withdraw-fixture-v2.json"]["observed"]
                with patch.dict(withdrawal, {"unrelated_sha256": "f" * 64}):
                    with self.assertRaisesRegex(ValueError, "exact fixture-v2 baseline"):
                        workload_evidence.verify_catalog_readbacks(folder, sources)
                invoices = root / "billing.json"
                with patch.dict(os.environ, {"LAB_TENANT": binding["tenant_id"],
                                             "LAB_PLATFORM_SUBSCRIPTION": binding["subscription_id"],
                                             "LAB_DOMAIN_SUBSCRIPTION": "cccccccc-cccc-cccc-cccc-cccccccccccc"}):
                    report = campaign_cost.campaign_report(runs, utc(), query=lambda *_: {"rg-" + RUN: Decimal("0.01")})
                checkpoint_once(invoices, report)
                closeout = command("workload-closeout", "--scenario", "catalog-deployment", "--run", RUN,
                                   "--cost-receipt", str(invoices),
                                   "--index-sha256", digest(journal / "evidence.json"),
                                   "--teardown-sha256", digest(journal / "teardown.json"))
                self.assertTrue(closeout["evidence_verified"])
                self.assertEqual(closeout["budget_evidence"], "scoped_readback")
                self.assertEqual(closeout["catalog_stage_approval"]["stage_plan_sha256"], STAGE_SHA)
                approval_path = journal / "catalog-approval.json"
                original_approval = approval_path.read_bytes()
                approval_path.write_text(json.dumps(read(approval_path) | {"workload_plan_sha256": "d" * 64}))
                with self.assertRaisesRegex(ValueError, "catalog stage approval differs"):
                    workload_plan.report(directory, "catalog-deployment", evidence_pins=pins)
                approval_path.write_bytes(original_approval)
                binary = directory / "infra/lab/api-center/catalog-free.tfplan"
                binary.write_bytes(b"different synthetic plan")
                with self.assertRaisesRegex(ValueError, "catalog stage approval differs"):
                    workload_plan.report(directory, "catalog-deployment", evidence_pins=pins)
                binary.write_bytes(STAGE_BYTES)
                self.assertIsNone(closeout["resume_mode"])
                self.assertEqual((closeout["estimated_usd"], closeout["actual_cost_usd"], closeout["cost_scope"]),
                                 ("0", "0.01", "target_and_teardown"))
                self.assertEqual(closeout["residual_cost_owner"], "Lab Platform")
                budget_path = directory / "budget.json"
                saved_budget = budget_path.read_bytes()
                budget_path.write_text(json.dumps(read(budget_path) | {"budget_resource_id": "other-group"}))
                with self.assertRaisesRegex(ValueError, "differs from the saved workload checkpoint"):
                    workload_plan.report(directory, "catalog-deployment")
                budget_path.write_bytes(saved_budget)
                plan_path = directory / "plan.json"
                plan_path.write_text(json.dumps(read(plan_path) | {"extra": "changed"}))
                with self.assertRaisesRegex(ValueError, "does not match the reviewed foundation plan"):
                    workload_plan.report(directory, "catalog-deployment")
            self.assertEqual(calls, [("scenario.py", "budget-apply"), ("protected_stage.py", "plan"),
                                     ("protected_stage.py", "apply"), ("catalog_deployment_fixture.py", "--run"),
                                     ("protected_stage.py", "cleanup")])
