from datetime import timedelta
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_run
import protected_gateway_diagnostics
from protected_evidence import CASES


class ProtectedRunTest(unittest.TestCase):
    def setUp(self):
        self.binding = {"run": "eg-123456789abc",
                        "expires_at": (protected_run.utc() + timedelta(hours=1)).isoformat()}
        self.cleanup = {"group_absent": True, "state_empty": True}

    def test_real_child_clis_start_before_deployment(self):
        names = protected_run.workload_plan.child_commands("protected-read", export=True, subjects=True)
        protected_run.workload_plan.verify_child_commands(names)

    def test_preserves_evidence_before_teardown(self):
        with TemporaryDirectory() as temporary:
            journal = Path(temporary)

            def cleanup(script, *args, timeout):
                self.assertEqual((script, *args), ("protected_stage.py", "cleanup", "--run", self.binding["run"]))
                self.assertTrue((journal / "evidence.json").is_file())
                return self.cleanup

            approved = "a" * 64
            result = protected_run.execute(self.binding, journal, replay=Mock(return_value={"probe.json": "hash"}),
                                           invoke=cleanup, approved_plan_sha256=approved)
            self.assertTrue(result["teardown_verified"])
            self.assertTrue((journal / "teardown.json").is_file())
            self.assertEqual(protected_run.read(journal / "started.json")["workload_plan_sha256"], approved)

    def test_durable_export_runs_before_cleanup_and_failure_preserves_the_local_index(self):
        for failed in (False, True):
            with self.subTest(failed=failed), TemporaryDirectory() as temporary:
                journal = Path(temporary)
                export = {"path": "/approved/evidence.json", "sha256": "a" * 64}
                run = self.binding["run"]
                calls = []

                def invoke(script, *args, timeout):
                    if script == "protected_stage.py":
                        calls.append("cleanup")
                        self.assertTrue((journal / "evidence.json").is_file())
                        self.assertEqual((journal / "durable-export.json").exists(), not failed)
                        return self.cleanup
                    self.assertEqual(script, "protected_export.py")
                    if args[-1] == "--check-only":
                        calls.append("preflight")
                        return {"run": run, "approval_sha256": export["sha256"], "destination_verified": True}
                    calls.append("export")
                    if failed:
                        raise ValueError("durable store unavailable")
                    index = journal / "evidence.json"
                    return {"run": run, "attempt": protected_run.read(index)["attempt"], "source_count": 1,
                            "sha256": "b" * 64, "index_sha256": protected_run.digest(index),
                            "approval_sha256": export["sha256"]}

                replay = Mock(return_value={"probe.json": "hash"})
                if failed:
                    with self.assertRaisesRegex(ValueError, "durable store unavailable"):
                        protected_run.execute(self.binding, journal, replay=replay, invoke=invoke, export=export)
                else:
                    result = protected_run.execute(self.binding, journal, replay=replay, invoke=invoke, export=export)
                    self.assertTrue(result["durable_export_verified"])
                self.assertEqual(calls, ["preflight", "export", "cleanup"])

    def test_cleans_up_after_failure_timeout_or_signin_interrupt(self):
        for error in (ValueError("missing probe"), subprocess.TimeoutExpired("probe", 1), KeyboardInterrupt()):
            with self.subTest(error=type(error).__name__), TemporaryDirectory() as temporary:
                journal = Path(temporary)
                cleanup = Mock(return_value=self.cleanup)
                with self.assertRaises(type(error)):
                    protected_run.execute(self.binding, journal, replay=Mock(side_effect=error), invoke=cleanup)
                cleanup.assert_called_once()
                self.assertTrue((journal / "teardown.json").is_file())
                self.assertFalse((journal / "evidence.json").exists())

    def test_rejects_incomplete_cleanup(self):
        with TemporaryDirectory() as temporary:
            journal = Path(temporary)
            with self.assertRaisesRegex(ValueError, "teardown did not verify"):
                protected_run.execute(self.binding, journal, replay=Mock(return_value={}),
                                      invoke=Mock(return_value={"group_absent": False, "state_empty": True}))
            self.assertFalse((journal / "teardown.json").exists())

    def test_resume_collects_only_existing_probe_then_cleans_up(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            journal = root / "journal"
            journal.mkdir()
            run, attempt = self.binding["run"], uuid4().hex
            protected_run.checkpoint_once(journal / "started.json", {"run": run, "attempt": attempt})
            folder = root / "evidence" / run / f"protected-{attempt}"
            joined = folder / "join-recovered"
            joined.mkdir(parents=True)
            cases = [{"case": case, "verified_response": True,
                      "gateway_request": None if case == "b_direct" else str(uuid4())}
                     for case in CASES]
            for case in cases:
                protected_run.checkpoint_once(folder / f"{case['case']}.json", case)
            protected_run.checkpoint_once(folder / "probe.json",
                                          {"run": run, "cases": cases, "all_expected_responses": True})
            records = folder.parent / "records-recovered.json"
            protected_run.checkpoint_once(records, {"run": run})
            protected_run.checkpoint_once(joined / "linked.json", {"run": run, "links": cases})
            invoke = Mock(side_effect=[{"evidence": str(records)}, {"evidence": str(joined), "links": len(cases)},
                                       self.cleanup])
            replay, provision = Mock(), Mock()

            with patch.object(protected_run, "ROOT", root):
                result = protected_run.execute(self.binding, journal, resume=True, invoke=invoke,
                                               replay=replay, provision=provision)

            self.assertTrue(result["teardown_verified"])
            self.assertEqual([call.args[0] for call in invoke.call_args_list],
                             ["export_records.py", "protected_evidence.py", "protected_stage.py"])
            saved = protected_run.read(journal / "evidence.json")
            self.assertEqual(saved["attempt"], attempt)
            self.assertNotIn(f"protected-{attempt}/collection-inputs.json", saved["sha256"])
            self.assertEqual(saved["sha256"][f"protected-{attempt}/probe.json"],
                             protected_run.digest(folder / "probe.json"))
            replay.assert_not_called()
            provision.assert_not_called()

    def test_resume_requires_the_original_approved_attempt_and_a_live_lease(self):
        approved = "a" * 64
        for condition in ("original", "old", "different-plan", "future-start", "expired"):
            with self.subTest(condition=condition), TemporaryDirectory() as temporary:
                journal = Path(temporary).resolve()
                binding = dict(self.binding)
                attempt = uuid4().hex
                now = protected_run.utc()
                started = {"run": binding["run"], "attempt": attempt, "started_utc": now.isoformat()}
                if condition != "old":
                    started["workload_plan_sha256"] = ("b" * 64 if condition == "different-plan" else approved)
                if condition == "future-start":
                    started["started_utc"] = (now + timedelta(hours=1)).isoformat()
                if condition == "expired":
                    binding["expires_at"] = now.isoformat()
                protected_run.checkpoint_once(journal / "started.json", started)
                cleanup = Mock(return_value=self.cleanup)
                replay, provision = Mock(), Mock()
                with patch.object(protected_run, "collect_replay", return_value={"saved.json": "hash"}) as collect:
                    if condition == "original":
                        result = protected_run.execute(binding, journal, resume=True, invoke=cleanup,
                                                       approved_plan_sha256=approved, replay=replay, provision=provision)
                        self.assertTrue(result["teardown_verified"])
                        collect.assert_called_once_with(binding, attempt, invoke=cleanup)
                        cleanup.assert_called_once()
                    else:
                        with self.assertRaisesRegex(ValueError, "original approved workload|lease"):
                            protected_run.execute(binding, journal, resume=True, invoke=cleanup,
                                                  approved_plan_sha256=approved, replay=replay, provision=provision)
                        self.assertFalse((journal / "teardown-started.json").exists())
                        collect.assert_not_called()
                        cleanup.assert_not_called()
                replay.assert_not_called()
                provision.assert_not_called()

    def test_collection_reuses_original_probe_and_records_after_ingestion_failure(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            run, attempt = self.binding["run"], uuid4().hex
            run_evidence = root / "evidence" / run
            folder = run_evidence / f"protected-{attempt}"
            folder.mkdir(parents=True)
            cases = [
                {"case": name, "verified_response": True,
                 "gateway_request": None if name == "b_direct" else str(uuid4())}
                for name in CASES
            ]
            for case in cases:
                protected_run.checkpoint_once(folder / f"{case['case']}.json", case)
            protected_run.checkpoint_once(folder / "probe.json",
                                          {"run": run, "cases": cases, "all_expected_responses": True})
            records = run_evidence / "records-original.json"
            protected_run.checkpoint_once(records, {"run": run, "events": []})
            first = Mock(side_effect=[{"evidence": str(records)}, ValueError("gateway logs pending")])
            retry = Mock(side_effect=ValueError("gateway logs pending"))
            with patch.object(protected_run, "ROOT", root):
                with self.assertRaisesRegex(ValueError, "gateway logs pending"):
                    protected_run.collect_replay(self.binding, attempt, invoke=first)
                with self.assertRaisesRegex(ValueError, "gateway logs pending"):
                    protected_run.collect_replay(self.binding, attempt, invoke=retry)
                self.assertEqual([call.args[0] for call in first.call_args_list],
                                 ["export_records.py", "protected_evidence.py"])
                self.assertEqual(retry.call_args.args[:7], first.call_args.args[:7])
                retry.assert_called_once()
                records.write_text("{}")
                with self.assertRaisesRegex(ValueError, "differ from the original"):
                    protected_run.collect_replay(self.binding, attempt, invoke=retry)
                retry.assert_called_once()

    def test_missing_probe_on_resume_goes_to_cleanup_without_a_client_request(self):
        with TemporaryDirectory() as temporary:
            journal = Path(temporary).resolve()
            protected_run.checkpoint_once(journal / "started.json",
                                          {"run": self.binding["run"], "attempt": uuid4().hex})
            invoke = Mock(return_value=self.cleanup)
            with self.assertRaisesRegex(ValueError, "private run"):
                protected_run.execute(self.binding, journal, resume=True, invoke=invoke)
            self.assertTrue((journal / "teardown.json").is_file())
            invoke.assert_called_once_with("protected_stage.py", "cleanup", "--run", self.binding["run"],
                                           timeout=2400)

    def test_resume_recognizes_durable_export_and_checks_its_digest(self):
        for tampered in (False, True):
            with self.subTest(tampered=tampered), TemporaryDirectory() as temporary:
                root = Path(temporary).resolve()
                run, attempt = self.binding["run"], uuid4().hex
                folder = root / "evidence" / run
                folder.mkdir(parents=True)
                path = folder / "probe.json"
                protected_run.checkpoint_once(path, {})
                protected_run.checkpoint_once(root / "started.json", {"run": run, "attempt": attempt})
                protected_run.checkpoint_once(root / "evidence.json", {"run": run, "attempt": attempt,
                                                                      "sha256": {path.name: protected_run.digest(path)}})
                if tampered:
                    path.write_text('{"changed":true}')
                invoke = Mock(return_value=self.cleanup)
                with patch.object(protected_run, "ROOT", root):
                    if tampered:
                        with self.assertRaisesRegex(ValueError, "differs from its checkpoint"):
                            protected_run.execute(self.binding, root, resume=True, invoke=invoke)
                    else:
                        result = protected_run.execute(self.binding, root, resume=True, invoke=invoke)
                        self.assertEqual(result["linked_evidence"], 1)
                invoke.assert_called_once_with("protected_stage.py", "cleanup", "--run", run, timeout=2400)

    def test_resume_refuses_a_run_in_teardown(self):
        with TemporaryDirectory() as temporary:
            journal = Path(temporary).resolve()
            with self.assertRaises(KeyboardInterrupt):
                protected_run.execute(self.binding, journal, replay=Mock(return_value={}),
                                      invoke=Mock(side_effect=KeyboardInterrupt))
            self.assertTrue((journal / "teardown-started.json").is_file())
            self.assertFalse((journal / "teardown.json").exists())
            invoke = Mock()
            with self.assertRaisesRegex(ValueError, "teardown starts"):
                protected_run.execute(self.binding, journal, resume=True, invoke=invoke)
            invoke.assert_not_called()

    def test_refuses_probe_from_another_attempt_before_collecting(self):
        invoke = Mock(side_effect=[{"run": self.binding["run"], "metadata_only": True},
                                   {"all_expected_responses": True, "evidence": "different-attempt"}])
        with self.assertRaisesRegex(ValueError, "this protected attempt"):
            protected_run.run_replay(self.binding, "f" * 32, invoke=invoke,
                                     verify_file=lambda root, path: root / path)
        self.assertEqual([call.args[0] for call in invoke.call_args_list],
                         ["protected_gateway_diagnostics.py", "protected_probe.py"])

    def test_staged_replay_checks_diagnostics_without_creating_them(self):
        manifest = self.binding | {"subscription_id": "a" * 8 + "-aaaa-aaaa-aaaa-" + "a" * 12}
        run = manifest["run"]
        gateway = protected_gateway_diagnostics.rg_scope(manifest) + f"/providers/Microsoft.ApiManagement/service/{run}-apim"
        workspace = "/test-workspace"
        results = [
            {"properties": {"workspaceId": workspace, "logAnalyticsDestinationType": "Dedicated",
                            "logs": [{"category": name, "enabled": True} for name in ("GatewayLogs", "GatewayMCPLogs")]}},
            {"value": []},
        ]
        outputs = [{"catalog": {"gateway_id": gateway}}, {"workspace_id": workspace}]
        with (patch.object(protected_gateway_diagnostics, "outputs", side_effect=outputs),
              patch.object(protected_gateway_diagnostics, "az", side_effect=results) as azure):
            with self.assertRaisesRegex(ValueError, "existing metadata-only diagnostics"):
                protected_gateway_diagnostics.configure(manifest, Path("."), check_only=True)
            self.assertEqual([call.args[3] for call in azure.call_args_list], ["get", "get"])
        invoke = Mock(side_effect=ValueError("test stops before probing"))
        with self.assertRaisesRegex(ValueError, "before probing"):
            protected_run.run_replay(self.binding, "f" * 32, invoke=invoke, staged_diagnostics=True)
        self.assertEqual(invoke.call_args.args, ("protected_gateway_diagnostics.py", "--run", run, "--check-only"))

    def test_expired_run_sends_no_calls(self):
        binding = self.binding | {"expires_at": protected_run.utc().isoformat()}
        invoke = Mock()
        with self.assertRaisesRegex(ValueError, "lease"):
            protected_run.run_replay(binding, "f" * 32, invoke=invoke)
        invoke.assert_not_called()

    def test_stage_plan_is_never_applied_without_reviewed_digest(self):
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            invoke = Mock(return_value={"stage": "identity", "plan_sha256": "e" * 64})
            approve = Mock(return_value="f" * 64)
            with self.assertRaisesRegex(ValueError, "digest did not match"):
                protected_run.deploy(self.binding, directory, "identity.json", "runtime.json",
                                     invoke=invoke, approve=approve)
            invoke.assert_called_once()
            self.assertEqual(invoke.call_args.args[1], "plan")
            approve.assert_called_once()

    def test_deploy_orders_artifacts_between_runtime_and_route(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "run"
            directory.mkdir()
            calls = []

            def invoke(script, action, *args, timeout):
                if script == "protected_artifacts.py":
                    calls.append("artifacts")
                    (directory / "artifact-inputs.json").write_text("{}")
                    return {"inputs": "run/artifact-inputs.json"}
                stage = args[args.index("--stage") + 1]
                if action == "plan":
                    return {"stage": stage, "plan_sha256": "e" * 64}
                self.assertEqual(args[-2:], ("--plan-sha256", "e" * 64))
                calls.append(stage)
                return {}

            with patch.object(protected_run, "ROOT", root):
                protected_run.deploy(self.binding, directory, "identity.json", "runtime.json",
                                     invoke=invoke, approve=lambda plan, timeout: plan["plan_sha256"])
            self.assertEqual(calls, ["identity", "gateway", "runtime", "artifacts",
                                     "publish-runtime", "publish-gateway"])

    def test_timed_out_child_is_interrupted_and_reaped(self):
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            scripts = root / "scripts"
            scripts.mkdir()
            flag = root / "interrupted"
            (scripts / "wait.py").write_text(
                "from pathlib import Path\n"
                "from time import sleep\n"
                "try:\n"
                "    sleep(60)\n"
                "except KeyboardInterrupt:\n"
                f"    Path({str(flag)!r}).touch()\n"
            )
            with patch.object(protected_run, "ROOT", root):
                with self.assertRaises(subprocess.TimeoutExpired):
                    protected_run.child("wait.py", timeout=1)
            self.assertTrue(flag.is_file())
