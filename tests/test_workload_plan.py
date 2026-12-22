from contextlib import redirect_stdout
from datetime import timedelta
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalog_run
import local_scenario
import network_run
import protected_run
from scenario import utc
import workload_plan
import write_lifecycle


RUN = "eg-0123456789ab"
OWNER = "Gateway Platform"


def save(path, payload):
    path.write_text(json.dumps(payload))
    path.chmod(0o600)


class WorkloadPlanTest(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.run = self.root / RUN
        self.run.mkdir(mode=0o700)
        self.binding = {
            "run": RUN, "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
            "expires_at": (utc() + timedelta(hours=1)).isoformat(), "region": "eastus",
        }
        save(self.run / "binding.json", self.binding)
        save(self.run / "budget.json", {"budget_amount": 100, "thresholds_percent": [25, 50, 100],
                                       "currency": "USD", "recipient_verified": True})
        self.inputs = self.root / "inputs.json"
        save(self.inputs, {})
        save(self.run / "cost-estimate.json", {})
        save(self.run / "cost-binding.json", {"ceiling_usd": "5"})

    def test_all_compound_entry_points_default_to_offline_plan(self):
        entries = (
            (protected_run, "protected-read", ["--identity-inputs", str(self.inputs),
                                               "--runtime-inputs", str(self.inputs)]),
            (network_run, "network-private", ["--foundation-inputs", str(self.inputs),
                                              "--client-inputs", str(self.inputs)]),
            (catalog_run, "catalog-deployment", []),
        )
        common = ["--run", RUN, "--residual-cost-owner", OWNER]
        for module, scenario, arguments in entries:
            with self.subTest(scenario=scenario):
                profile = {"protected-read": protected_run.PROFILE, "network-private": network_run.NETWORK_PROFILE,
                           "catalog-deployment": "api-center-free"}[scenario]
                save(self.run / "cost-binding.json", {"ceiling_usd": "5", "profile": profile})
                stream = io.StringIO()
                with (patch.object(module, "RUNS", self.root),
                      patch.object(module, "execute") as execute,
                      patch.object(workload_plan, "cost_check", return_value="4.80"),
                      patch.object(network_run, "federation_boundary"),
                      patch.object(network_run, "verify_network_client_cost"), redirect_stdout(stream)):
                    self.assertEqual(module.main(common + arguments), 0)
                    execute.assert_not_called()
                plan = json.loads(stream.getvalue())
                self.assertEqual((plan["scenario"], plan["profile"], plan["residual_cost_owner"]),
                                 (scenario, profile, OWNER))
                self.assertFalse((self.run / scenario).exists())

    def test_changed_input_and_unreviewed_apply_are_refused_before_execution(self):
        args = ["--run", RUN, "--residual-cost-owner", OWNER,
                "--identity-inputs", str(self.inputs), "--runtime-inputs", str(self.inputs)]
        stream = io.StringIO()
        with (patch.object(protected_run, "RUNS", self.root),
              patch.object(workload_plan, "cost_check", return_value="4.80"),
              patch.object(protected_run, "execute") as execute,
              patch.object(protected_run.sys.stdin, "isatty", return_value=True), redirect_stdout(stream)):
            self.assertEqual(protected_run.main(args), 0)
            checksum = json.loads(stream.getvalue())["plan_sha256"]
            with self.assertRaises(SystemExit):
                protected_run.main(args + ["--apply"])
            save(self.inputs, {"different_input": True})
            with self.assertRaises(SystemExit):
                protected_run.main(args + ["--apply", "--plan-sha256", checksum])
            execute.assert_not_called()
            self.assertFalse((self.run / "protected-read").exists())

    def test_closeout_waits_for_verified_teardown_and_matches_cost_to_its_run(self):
        scenario = "catalog-deployment"
        journal = self.run / scenario
        journal.mkdir(mode=0o700)
        plan = workload_plan.build(self.run, self.binding, scenario, "api-center-free",
                                   ("catalog-free",), OWNER, {})
        workload_plan.record(journal, plan)
        with self.assertRaises(FileNotFoundError):
            workload_plan.report(self.run, scenario)
        teardown = {"state_empty": True, "group_absent": True, "utc": utc().isoformat()}
        save(journal / "teardown.json", teardown | {"workload_stages_deleted": ["catalog-free"]})
        save(self.run / "cleanup.json", teardown)
        self.assertIsNone(workload_plan.report(self.run, scenario)["actual_cost_usd"])
        cost = self.root / "cost.json"
        bill = {"observed_at": utc().isoformat(), "currency": "USD", "invoice_status": "posted_cost_only",
                "runs": {RUN: {"estimate_usd": "0", "posted_usd": "0.07", "verified_teardown_utc": teardown["utc"]}}}
        save(cost, bill)
        self.assertEqual(workload_plan.report(self.run, scenario, cost)["actual_cost_usd"], "0.07")
        bill["runs"][RUN]["verified_teardown_utc"] = None
        save(cost, bill)
        with self.assertRaisesRegex(ValueError, "billing receipt does not match"):
            workload_plan.report(self.run, scenario, cost)

    def test_scoped_recovery_preserves_teardown_and_refuses_restart(self):
        scenario = "catalog-deployment"
        journal = self.run / scenario
        journal.mkdir(mode=0o700)
        plan = workload_plan.build(self.run, self.binding, scenario, "api-center-free",
                                   ("catalog-free",), OWNER, {})
        workload_plan.record(journal, plan)
        teardown = {"state_empty": True, "group_absent": True, "utc": utc().isoformat()}
        calls = []

        def cleanup(script, action, option, run, *, timeout):
            calls.append((script, action, option, run, timeout))
            self.assertTrue((journal / "recovery-started.json").is_file())
            save(self.run / "cleanup.json", teardown)
            return teardown | {"workload_stages_deleted": ["catalog-free"]}

        first = workload_plan.recover(self.run, scenario, invoke=cleanup)
        repeated = workload_plan.recover(self.run, scenario, invoke=cleanup)
        self.assertEqual(first, repeated)
        self.assertEqual(calls, [("protected_stage.py", "cleanup", "--run", RUN, 2400)])
        with self.assertRaisesRegex(ValueError, "recovery has started"):
            workload_plan.record(journal, plan)

    def test_local_recovery_requires_scoped_and_directory_cleanup_without_cloud_calls(self):
        scenario = "protected-read"
        journal = self.run / scenario
        journal.mkdir(mode=0o700)
        with patch.object(workload_plan, "cost_check", return_value="4.80"):
            plan = workload_plan.build(self.run, self.binding, scenario, protected_run.PROFILE, ("replay",), OWNER, {})
        workload_plan.record(journal, plan)
        save(journal / "started.json", {"run": RUN, "attempt": "a" * 32, "started_utc": utc().isoformat()})
        foundation = self.run / "cleanup.json"
        teardown = {"state_empty": True, "group_absent": True, "utc": utc().isoformat()}
        save(foundation, teardown)

        def no_cloud(*args, **kwargs):
            self.fail("local closeout must not call Azure or directory cleanup")

        def recover():
            return workload_plan.recover(self.run, scenario, invoke=no_cloud, local_only=True)

        with self.assertRaises(FileNotFoundError):
            recover()
        self.assertFalse((journal / "teardown.json").exists())
        stage_result = teardown | {"workload_stages_deleted": ["runtime", "gateway", "identity"]}
        scoped = workload_plan.stage_cleanup_receipt(self.run, stage_result)
        subjects = self.run / "subjects"
        subjects.mkdir(mode=0o700)
        save(subjects / "intent.json", {"run": RUN})
        with self.assertRaises(FileNotFoundError):
            recover()
        self.assertFalse((journal / "teardown.json").exists())
        save(subjects / "cleanup.json", {"run": RUN, "active_subjects_remaining": 0,
                                          "local_credential_files_removed": True})
        save(foundation, teardown | {"utc": utc().isoformat()})
        with self.assertRaisesRegex(ValueError, "differs from the bound run or foundation"):
            recover()
        self.assertFalse((journal / "teardown.json").exists())
        save(foundation, teardown)
        closeout = recover()
        self.assertTrue(closeout["teardown_verified"])
        self.assertFalse(closeout["evidence_index_present"])
        self.assertEqual(json.loads((journal / "teardown.json").read_text()), scoped)
        self.assertEqual(recover(), closeout)
        self.assertFalse((journal / "recovery-started.json").exists())
        (self.run / "stage-cleanup.json").unlink()
        with self.assertRaises(FileNotFoundError):
            recover()

    def test_staged_inputs_use_the_pinned_private_bytes(self):
        journal = self.run / "catalog-deployment"
        journal.mkdir(mode=0o700)
        plan = workload_plan.build(self.run, self.binding, "catalog-deployment", "api-center-free",
                                   ("catalog-free",), OWNER, {"sample": self.inputs})
        approved = workload_plan.snapshot_input(journal, plan, "sample", self.inputs)
        save(self.inputs, {"changed": True})
        self.assertEqual(json.loads(approved.read_text()), {})
        with self.assertRaisesRegex(ValueError, "changed after workload review"):
            workload_plan.snapshot_input(journal, plan, "sample", self.inputs)

    def test_failed_local_write_keeps_the_plan_and_cleans_scratch(self):
        journal = self.root / "local-write-lifecycle"
        journal.mkdir(mode=0o700)
        source = write_lifecycle.FIXTURE.read_bytes()
        approved = write_lifecycle.plan(RUN, self.binding["expires_at"], source)
        workdirs = []

        def fail(path):
            workdirs.append(path.parent)
            path.write_text("interrupted")
            raise RuntimeError("fixture failure")

        with patch("write_replay.replay", side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, "fixture failure"):
                write_lifecycle.execute(journal, approved, source)
        self.assertEqual(len(workdirs), 1)
        self.assertFalse(workdirs[0].exists())
        self.assertFalse((journal / "complete.json").exists())
        self.assertTrue(json.loads((journal / "cleanup.json").read_text())["scratch_removed"])
        self.assertEqual(json.loads((journal / "plan.json").read_text()), approved)

    def test_local_evidence_rehash_refuses_tampering_and_links(self):
        journal = self.root / "local-governance"
        journal.mkdir(mode=0o700)
        approved = local_scenario.plan(RUN, self.binding["expires_at"], "governance", ("fixture",))
        local_scenario.execute(journal, approved, (("fixture.json", lambda _: {"allowed": True}),))

        def verify():
            return local_scenario.verify(journal, RUN, "governance", approved["plan_sha256"], ("fixture.json",))

        self.assertTrue(verify()["evidence_verified"])
        evidence = journal / "fixture.json"
        save(evidence, {"allowed": False})
        with self.assertRaisesRegex(ValueError, "differs from the completed receipt"):
            verify()
        evidence.unlink()
        evidence.symlink_to(self.inputs)
        with self.assertRaises(OSError):
            verify()
