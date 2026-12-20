from datetime import timedelta
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_run


class ProtectedRunTest(unittest.TestCase):
    def setUp(self):
        self.binding = {"run": "eg-123456789abc",
                        "expires_at": (protected_run.utc() + timedelta(hours=1)).isoformat()}
        self.cleanup = {"group_absent": True, "state_empty": True}

    def test_preserves_evidence_before_teardown(self):
        with TemporaryDirectory() as temporary:
            journal = Path(temporary)

            def cleanup(script, *args, timeout):
                self.assertEqual((script, *args), ("protected_stage.py", "cleanup", "--run", self.binding["run"]))
                self.assertTrue((journal / "evidence.json").is_file())
                return self.cleanup

            result = protected_run.execute(self.binding, journal, replay=Mock(return_value={"probe.json": "hash"}),
                                           invoke=cleanup)
            self.assertTrue(result["teardown_verified"])
            self.assertTrue((journal / "teardown.json").is_file())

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

    def test_refuses_probe_from_another_attempt_before_collecting(self):
        invoke = Mock(return_value={"all_expected_responses": True, "evidence": "different-attempt"})
        with self.assertRaisesRegex(ValueError, "this protected attempt"):
            protected_run.run_replay(self.binding, "f" * 32, invoke=invoke,
                                     verify_file=lambda root, path: root / path)
        invoke.assert_called_once()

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
