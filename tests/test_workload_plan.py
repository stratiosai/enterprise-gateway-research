from contextlib import ExitStack, redirect_stdout
from datetime import timedelta
import io
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalog_run
import governance_replay
import local_scenario
import network_run
import protected_run
import recovery_replay
import regional_readiness_replay
from scenario import digest, utc
import workload_plan
import workload_progress
import write_lifecycle
import weighted_cutover_replay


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

    def test_staged_replay_is_plan_first_and_does_not_provision(self):
        entries = (
            (protected_run, "protected-read", protected_run.PROFILE, protected_run.DEPLOYMENT_STAGES),
            (network_run, "network-private", network_run.NETWORK_PROFILE, tuple(network_run.NETWORK_STAGES)),
            (catalog_run, "catalog-deployment", "api-center-free", (catalog_run.STAGE,)),
        )
        common = ["--run", RUN, "--residual-cost-owner", OWNER, "--replay-only"]
        for module, name, profile, stages in entries:
            with self.subTest(scenario=name), ExitStack() as stack:
                saved = self.run
                # Every runner sees the same run alias in a separate private root.
                root = Path(stack.enter_context(TemporaryDirectory())).resolve()
                directory = root / RUN
                directory.mkdir(mode=0o700)
                for file in saved.glob("*.json"):
                    save(directory / file.name, json.loads(file.read_text()))
                save(directory / "cost-binding.json", {"ceiling_usd": "5", "profile": profile})
                stack.enter_context(patch.object(module, "RUNS", root))
                stack.enter_context(patch.object(network_run, "federation_boundary"))
                preflight = stack.enter_context(patch.object(workload_plan, "preflight"))
                stack.enter_context(patch.object(workload_plan, "cost_check", return_value="4.80"))
                execute = stack.enter_context(patch.object(module, "execute", return_value={
                    "run": RUN, "linked_evidence": 2, "teardown_verified": True,
                }))
                with self.assertRaises(SystemExit):
                    module.main(common)
                for stage in stages:
                    receipt = {"stage": stage, "sha256": "a" * 64, "utc": utc().isoformat()}
                    save(directory / f"{stage}.started.json", receipt)
                    save(directory / f"{stage}.applied.json", receipt)
                    save(directory / f"{stage}.inputs.json", {})
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(module.main(common), 0)
                plan = json.loads(output.getvalue())
                self.assertEqual(plan["stages"], ["replay"])
                execute.assert_not_called()
                inputs = directory / f"{stages[-1]}.inputs.json"
                save(inputs, {"modified": True})
                apply = common + ["--apply", "--plan-sha256", plan["plan_sha256"]]
                with self.assertRaises(SystemExit):
                    module.main(apply)
                execute.assert_not_called()
                save(inputs, {})
                preflight.side_effect = ValueError("local dependency unavailable")
                with self.assertRaises(SystemExit):
                    module.main(apply)
                execute.assert_not_called()
                self.assertFalse((directory / name / "workload-plan.json").exists())
                preflight.side_effect = None
                with redirect_stdout(io.StringIO()):
                    self.assertEqual(module.main(apply), 0)
                self.assertIsNone(execute.call_args.kwargs["provision"])
                self.assertEqual(execute.call_args.kwargs["approved_plan_sha256"], plan["plan_sha256"])
                self.assertEqual(json.loads((directory / name / "workload-plan.json").read_text()), plan)

    def test_preflight_checks_docker_only_if_protected_artifacts_must_be_built(self):
        with (patch.object(workload_plan.shutil, "which", side_effect=lambda name: name if name != "docker" else None),
              patch.object(workload_plan, "verify_child_commands") as commands):
            with self.assertRaisesRegex(ValueError, "docker"):
                workload_plan.preflight("protected-read")
            commands.assert_not_called()
            staged = workload_plan.preflight("protected-read", staged=True, export=True)
            self.assertIn("protected_export.py", staged["child_commands_checked"])
            self.assertNotIn("protected_artifacts.py", staged["child_commands_checked"])
            self.assertEqual(staged["executables_available"], ["az", "terraform"])
            self.assertFalse(staged["azure_calls_performed"])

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

    def test_input_drift_after_review_is_rejected_before_execution(self):
        entries = (
            (protected_run, "protected-read", protected_run.PROFILE, ["--identity-inputs", str(self.inputs),
                                                                      "--runtime-inputs", str(self.inputs)]),
            (network_run, "network-private", network_run.NETWORK_PROFILE, ["--foundation-inputs", str(self.inputs),
                                                                          "--client-inputs", str(self.inputs)]),
            (catalog_run, "catalog-deployment", "api-center-free", []),
        )
        for module, name, profile, specific in entries:
            with self.subTest(scenario=name), ExitStack() as stack:
                stack.enter_context(patch.object(module, "RUNS", self.root))
                execute = stack.enter_context(patch.object(module, "execute"))
                stack.enter_context(patch.object(protected_run.sys.stdin, "isatty", return_value=True))
                stack.enter_context(patch.object(network_run, "federation_boundary"))
                stack.enter_context(patch.object(network_run, "verify_network_client_cost"))
                stack.enter_context(patch.object(workload_plan, "cost_check", return_value="4.80"))
                save(self.run / "cost-binding.json", {"ceiling_usd": "5", "profile": profile})
                budget_path = self.run / "budget.json"
                original = json.loads(budget_path.read_text())
                options = ["--run", RUN, "--residual-cost-owner", OWNER, *specific]
                with redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(module.main(options), 0)
                approval = json.loads(output.getvalue())["plan_sha256"]
                binding_path = self.run / "binding.json"
                for path, stored, change in ((budget_path, original, {"changed": True}),
                                             (binding_path, self.binding, {"region": "westus"})):
                    with patch.object(workload_plan, "preflight",
                                      side_effect=lambda *_, **__: save(path, stored | change)):
                        with self.assertRaises(SystemExit):
                            module.main([*options, "--apply", "--plan-sha256", approval])
                    save(path, stored)
                execute.assert_not_called()
                self.assertFalse((self.run / name / "workload-plan.json").exists())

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
        line = bill["runs"][RUN]
        line.update(posted_usd=None, tenant_id=self.binding["tenant_id"], subscription_id=self.binding["subscription_id"])
        save(cost, bill)
        pending = workload_plan.report(self.run, scenario, cost)
        self.assertEqual((pending["cost_scope"], pending["cost_status"], pending["actual_cost_usd"]),
                         ("target_and_teardown", "pending_posted_row", None))
        line["posted_usd"] = "0.00"
        save(cost, bill)
        self.assertEqual(workload_plan.report(self.run, scenario, cost)["cost_status"], "posted_before_tax")
        line["subscription_id"] = "wrong"
        save(cost, bill)
        with self.assertRaisesRegex(ValueError, "billing receipt does not match"):
            workload_plan.report(self.run, scenario, cost)
        line["subscription_id"] = self.binding["subscription_id"]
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

    def test_scoped_teardown_receipt_accepts_the_streaming_stage(self):
        foundation = {"state_empty": True, "group_absent": True, "utc": utc().isoformat()}
        save(self.run / "cleanup.json", foundation)
        stages = ["transport", "runtime", "gateway", "identity"]
        saved = workload_plan.stage_cleanup_receipt(self.run, foundation | {"workload_stages_deleted": stages})
        self.assertEqual(saved["workload_stages_deleted"], stages)
        self.assertEqual(workload_plan.stage_cleanup_receipt(self.run), saved)

    def test_all_compound_closeouts_require_original_intent_when_it_is_saved(self):
        from datetime import timedelta

        profiles = {"protected-read": protected_run.PROFILE, "network-private": network_run.NETWORK_PROFILE,
                    "catalog-deployment": "api-center-free"}
        with patch.object(workload_plan, "cost_check", return_value="1.50"):
            plans = {name: workload_plan.build(self.run, self.binding, name, profile, ("replay",), OWNER, {})
                     for name, profile in profiles.items()}
        opened = utc() - timedelta(seconds=10)
        foundation = {"state_empty": True, "group_absent": True, "utc": utc().isoformat()}
        save(self.run / "cleanup.json", foundation)
        scoped = workload_plan.stage_cleanup_receipt(self.run, foundation | {"workload_stages_deleted": []})
        for name, plan in plans.items():
            with self.subTest(workload=name):
                journal = self.run / name
                journal.mkdir(mode=0o700)
                workload_plan.record(journal, plan)
                attempt = {"run": RUN, "attempt": "b" * 32, "started_utc": opened.isoformat(),
                           "workload_plan_sha256": plan["plan_sha256"]}
                save(journal / "started.json", attempt)
                save(journal / "teardown.json", scoped)
                self.assertFalse(workload_plan.report(self.run, name)["teardown_intent_verified"])
                intent = {"run": RUN, "attempt": attempt["attempt"], "utc": (opened + timedelta(seconds=1)).isoformat()}
                save(journal / "teardown-started.json", intent)
                self.assertTrue(workload_plan.report(self.run, name)["teardown_intent_verified"])
                save(journal / "teardown-started.json", intent | {"utc": (opened - timedelta(seconds=1)).isoformat()})
                with self.assertRaisesRegex(ValueError, "teardown checkpoint differs"):
                    workload_plan.report(self.run, name)
                save(journal / "teardown-started.json", intent)
                save(journal / "started.json", attempt | {"workload_plan_sha256": "0" * 64})
                with self.assertRaisesRegex(ValueError, "teardown differs from the original workload attempt"):
                    workload_plan.report(self.run, name)

    def test_progress_records_real_child_exit_codes_and_preserves_missing_finish(self):
        scenario = "catalog-deployment"
        journal = self.run / scenario
        journal.mkdir(mode=0o700)
        plan = workload_plan.build(self.run, self.binding, scenario, "api-center-free",
                                   ("replay",), OWNER, {})
        workload_plan.record(journal, plan)
        scripts = self.root / "scripts"
        scripts.mkdir()
        (scripts / "successful.py").write_text(f"print({json.dumps(dict(unknown=True))!r})\n")
        (scripts / "failed.py").write_text("raise SystemExit(7)\n")
        (scripts / "malformed.py").write_text('print("unstructured")\n')
        (scripts / "protected_stage.py").write_text(
            f"print({json.dumps(dict(group_absent=True, state_empty=True))!r})\n")
        sensitive_value = "synthetic-private-input"

        def replay(binding, attempt):
            self.assertEqual(protected_run.child("successful.py", "apply", sensitive_value, timeout=2),
                             {"unknown": True})
            with self.assertRaisesRegex(ValueError, "failed with status 7"):
                protected_run.child("failed.py", timeout=2)
            with self.assertRaises(ValueError):
                protected_run.child("malformed.py", timeout=2)
            workload_progress.begin("interrupted.py", (sensitive_value,))
            return {"synthetic.json": "hash"}

        with patch.object(protected_run, "ROOT", self.root):
            protected_run.execute(self.binding, journal, replay=replay, approved_plan_sha256=plan["plan_sha256"])

        result = workload_progress.report(self.run, scenario)
        self.assertEqual([(step["script"], step["outcome"], step["exit_code"]) for step in result["steps"]], [
            ("successful.py", "succeeded", 0), ("failed.py", "failed", 7), ("malformed.py", "invalid_receipt", 0),
            ("interrupted.py", "unknown", None), ("protected_stage.py", "succeeded", 0),
        ])
        self.assertTrue(result["teardown_receipt_present"])
        self.assertEqual(result["observed_no_finish"], 1)
        self.assertEqual(result["steps"][0]["operation"], "apply")
        self.assertNotIn(sensitive_value, "".join(path.read_text() for path in (journal / "progress").glob("*.json")))
        bad = result["steps"][0]
        finish = journal / "progress" / f"{bad['step']}.finish.json"
        payload = json.loads(finish.read_text())
        save(finish, payload | {"exit_code": 3})
        with self.assertRaisesRegex(ValueError, "finish receipt differs"):
            workload_progress.report(self.run, scenario)

    def test_progress_failure_does_not_prevent_scoped_teardown(self):
        with patch.object(workload_progress, "begin", side_effect=OSError("progress disk failure")):
            with self.assertRaises(OSError):
                protected_run.child("protected_stage.py", "apply", timeout=1)
            scripts = self.root / "scripts"
            scripts.mkdir()
            (scripts / "protected_stage.py").write_text(f"print({json.dumps(dict(group_absent=True))!r})\n")
            with patch.object(protected_run, "ROOT", self.root):
                result = protected_run.child("protected_stage.py", "cleanup", timeout=2)
            self.assertTrue(result["group_absent"])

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

    def test_catalog_discovery_is_separate_from_local_runtime_invocation(self):
        manifest, registry = governance_replay.fixture()
        promotion = governance_replay.publish.proposal(manifest, registry)
        result = governance_replay.catalog_access(RUN, self.root, promotion)
        self.assertEqual((result["catalog_reader_http"], result["excluded_reader_http"]), (200, 403))
        self.assertEqual((result["catalog_token_at_runtime_http"], result["runtime_token_without_invoke_scope_http"]),
                         (401, 403))
        self.assertEqual((result["denied_backend_invocations"], result["authorized_backend_invocations"]), (0, 1))
        self.assertEqual(result["records_decisions"], {"attempted": 1, "completed": 1})
        self.assertFalse(result["cloud_evidence"])

    def test_team_submission_requires_its_own_rehearsal_and_saved_evidence(self):
        publisher = governance_replay.publish
        example = publisher.ROOT / "examples/team-onboarding"
        manifest = example / "manifest.yaml"
        registry = example / "registry.yaml"
        arguments = ["--run", RUN, "--expires-at", self.binding["expires_at"],
                     "--manifest", str(manifest), "--registry", str(registry)]
        with patch.object(local_scenario, "ROOT", self.root), redirect_stdout(io.StringIO()) as stream:
            self.assertEqual(governance_replay.main(arguments), 0)
            rehearsal = json.loads(stream.getvalue())["plan_sha256"]
        with patch.object(local_scenario, "ROOT", self.root), redirect_stdout(io.StringIO()):
            self.assertEqual(governance_replay.main([*arguments, "--apply", "--plan-sha256", rehearsal]), 0)
        folder = self.root / "evidence" / f"local-governance-{RUN}"
        approved_registry = publisher.load(registry)
        promotion = publisher.proposal(publisher.load(manifest), approved_registry)
        proof = governance_replay.verify_team_submission(promotion, publisher.digest(promotion), folder, rehearsal)
        self.assertEqual(proof["catalog_asset"], "service-desk-tools")
        self.assertTrue(proof["synthetic_read_and_withdrawal_verified"])
        measured = proof["first_protected_call"]
        self.assertEqual((measured["scope"], measured["records_outcome"]), ("local_rehearsal", "allow"))
        self.assertGreaterEqual(measured["elapsed_ns"], measured["request_duration_ns"])
        outage = proof["catalog_outage"]
        self.assertEqual((outage["discovery_http"], outage["known_route_invoke_http"], outage["catalog_only_invoke_http"]),
                         (503, 200, 403))
        self.assertNotEqual(outage["fresh_records_request_id"], measured["records_request_id"])

        other = publisher.proposal(publisher.load(manifest), approved_registry | {"review_note": "another approval"})
        with self.assertRaisesRegex(ValueError, "different team submission"):
            governance_replay.verify_team_submission(other, publisher.digest(other), folder, rehearsal)
        catalog_path = folder / "catalog.json"
        catalog = json.loads(catalog_path.read_text())
        catalog["local_access"]["first_protected_call"]["elapsed_ns"] = 0
        save(catalog_path, catalog)
        with self.assertRaisesRegex(ValueError, "differs from the completed receipt"):
            governance_replay.verify_team_submission(promotion, publisher.digest(promotion), folder, rehearsal)
        completion_path = folder / "complete.json"
        completion = json.loads(completion_path.read_text())
        completion["sha256"]["catalog.json"] = digest(catalog_path)
        save(completion_path, completion)
        with self.assertRaisesRegex(ValueError, "invalid first protected call timing"):
            governance_replay.verify_team_submission(promotion, publisher.digest(promotion), folder, rehearsal)

    def test_product_readiness_requires_an_eligible_origin(self):
        receipt = regional_readiness_replay.rehearse()
        observations = receipt["observations"]
        self.assertEqual(observations["gateway_still_live"]["status"], 200)
        self.assertEqual(observations["model_failure_failover"]["region"], "secondary")
        self.assertEqual(observations["both_dependencies_unready"]["status"], 503)
        self.assertEqual(observations["peer_no_eligible_origin"]["status"], 503)
        self.assertEqual(observations["secondary_refuses_peer_directly"]["status"], 403)

    def test_weighted_cutover_preserves_the_write_and_the_emergency_hold(self):
        receipt = weighted_cutover_replay.rehearse(self.root / "cutover.sqlite3")
        phases = receipt["phases"]
        self.assertEqual([phase["canary_session_region"] for phase in phases.values()],
                         ["primary", "secondary", "primary"])
        self.assertTrue(phases["rollback"]["hold_verified_on_all_paths"])
        self.assertEqual((receipt["commits"], receipt["duplicate_commits"], receipt["blocks_lost"]), (1, 0, 0))

    def test_audit_outbox_recovery_preserves_each_committed_event(self):
        receipt = recovery_replay.audit_outbox_fault(self.root)
        self.assertTrue(receipt["outbox_failure_rolled_back"])
        self.assertTrue(receipt["queue_saturation_refused"])
        self.assertTrue(receipt["lost_ack_recovered"])
        self.assertEqual((receipt["committed_writes"], receipt["delivered_unique_events"], receipt["pending_events"]),
                         (3, 3, 0))

    def test_approved_write_stops_when_the_current_policy_is_unavailable(self):
        receipt = recovery_replay.policy_lease_fault(self.root)
        self.assertEqual(receipt["http"]["expired_policy_new_operation"], 503)
        self.assertEqual(receipt["http"]["expired_policy_prior_receipt"], 503)
        self.assertEqual(receipt["http"]["current_policy_holds_writes"], 403)
        self.assertTrue(receipt["stale_policy_refused"])
        self.assertEqual((receipt["committed_writes"], receipt["duplicate_commits"]), (2, 0))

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

    def test_local_resume_rehashes_saved_steps_without_running_the_scenario(self):
        scenario = "governance"
        folder = self.root / "evidence" / f"local-{scenario}-{RUN}"
        folder.mkdir(parents=True, mode=0o700)
        approved = local_scenario.plan(RUN, self.binding["expires_at"], scenario, ("fixture",))

        def fixture(work):
            (work / "write.json").write_text("one synthetic write")
            return {"allowed": True}

        with patch.object(local_scenario, "remove_scratch", side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                local_scenario.execute(folder, approved, (("fixture.json", fixture),))
        self.assertTrue((folder / ".scratch" / "write.json").exists())
        self.assertFalse((folder / "complete.json").exists())

        prepare = Mock(side_effect=AssertionError("resume must not run the original scenario"))
        args = ["--run", RUN, "--plan-sha256", approved["plan_sha256"], "--resume-evidence"]
        with patch.object(local_scenario, "ROOT", self.root), redirect_stdout(io.StringIO()) as output:
            save(folder / "fixture.json", {"allowed": False})
            with self.assertRaises(SystemExit):
                local_scenario.main(args, scenario=scenario, names=("fixture.json",), prepare=prepare)
            self.assertTrue((folder / ".scratch").exists())
            (folder / "fixture.json").unlink()
            local_scenario.checkpoint_once(folder / "fixture.json", {"allowed": True})
            self.assertEqual(local_scenario.main(args, scenario=scenario, names=("fixture.json",), prepare=prepare), 0)
            self.assertTrue(json.loads(output.getvalue())["evidence_verified"])
        prepare.assert_not_called()
        self.assertFalse((folder / ".scratch").exists())

    def test_local_cleanup_after_incomplete_step_cannot_complete_evidence(self):
        scenario = "governance"
        folder = self.root / "evidence" / f"local-{scenario}-{RUN}"
        folder.mkdir(parents=True, mode=0o700)
        approved = local_scenario.plan(RUN, self.binding["expires_at"], scenario, ("fixture",))
        save(folder / "plan.json", approved)
        work = folder / ".scratch"
        work.symlink_to(self.root)
        prepare = Mock()
        args = ["--run", RUN, "--plan-sha256", approved["plan_sha256"]]
        with patch.object(local_scenario, "ROOT", self.root), redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(SystemExit):
                local_scenario.main(args + ["--cleanup"], scenario=scenario, names=("fixture.json",), prepare=prepare)
            self.assertTrue(self.root.is_dir())
            work.unlink()
            work.mkdir(mode=0o700)
            (work / "partial.json").touch()
            with self.assertRaises(SystemExit):
                local_scenario.main(args + ["--resume-evidence"], scenario=scenario, names=("fixture.json",), prepare=prepare)
            self.assertEqual(local_scenario.main(args + ["--cleanup"], scenario=scenario, names=("fixture.json",),
                                                 prepare=prepare), 0)
            self.assertFalse(json.loads(output.getvalue())["evidence_receipt_present"])
        prepare.assert_not_called()
        self.assertFalse(work.exists())
        self.assertFalse((folder / "complete.json").exists())
