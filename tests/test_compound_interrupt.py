import json
from pathlib import Path
import signal
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import monotonic, sleep
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import scenario
import workload_evidence
import workload_plan
import workload_progress

RUN = "eg-123456789abc"
WORKLOAD = "catalog-deployment"

# The fixture scripts run as real children of the compound executor. They use
# only files under the test directory as stand-ins for resources and requests.
HARNESS = """
from datetime import timedelta
from pathlib import Path
import signal
import sys
import catalog_run
import protected_run
from scenario import checkpoint_once, read, utc
import workload_evidence
import workload_plan

root, mode, run, workload = sys.argv[1:]
root = Path(root)
protected_run.ROOT = root
catalog_run.ROOT = workload_evidence.ROOT = root
catalog_run.RUNS = root
directory = root / run
journal = directory / workload

def park():
    checkpoint_once(root / "ready.json", {"mode": mode})
    while True:
        signal.pause()

def provision():
    checkpoint_once(root / "resource.json", {"run": run})
    if mode == "provisioned":
        park()

def replay(binding, attempt):
    protected_run.child("probe.py", str(root), mode, run, attempt, timeout=30)
    if mode == "before-collection":
        park()
    if mode == "teardown-saved":
        return collect(binding, attempt, invoke=protected_run.child)
    raise AssertionError("the original workload received no cancellation")

def collect(binding, attempt, *, invoke):
    path = root / "request.json"
    assert read(path) == {"run": run, "attempt": attempt, "submitted": True}
    return catalog_run.collect_saved(binding, attempt, invoke=invoke)

signal.signal(signal.SIGTERM, protected_run.interrupt)
try:
    with workload_plan.compound_lock(journal):
        if mode == "resume":
            binding = read(directory / "binding.json")
            plan = workload_plan.resume_plan(directory, workload, binding, "api-center-free")
            protected_run.execute(binding, journal, resume=True, replay=replay, provision=provision,
                                  resume_collect=collect, approved_plan_sha256=plan["plan_sha256"])
        else:
            binding = {"run": run, "expires_at": (utc() + timedelta(hours=1)).isoformat(), "region": "eastus",
                       "tenant_id": "a" * 8 + "-aaaa-aaaa-aaaa-" + "a" * 12,
                       "subscription_id": "b" * 8 + "-bbbb-bbbb-bbbb-" + "b" * 12}
            checkpoint_once(directory / "binding.json", binding)
            checkpoint_once(directory / "budget.json", {"budget_amount": 100, "thresholds_percent": [25, 50, 100],
                                                        "recipient_verified": True, "currency": "USD"})
            plan = workload_plan.build(directory, binding, workload, "api-center-free", ("replay",), "Platform", {})
            workload_plan.record(journal, plan)
            protected_run.execute(binding, journal, replay=replay, provision=provision,
                                  approved_plan_sha256=plan["plan_sha256"])
except KeyboardInterrupt:
    sys.exit(130)
"""

PROBE = """
import json
import os
from pathlib import Path
import signal
import sys
from time import sleep

sys.path.insert(0, os.environ["PYTHONPATH"])
from catalog_run import CHECKPOINTS
from catalog_deployment_fixture import ASSET, DEFINITION, DEPLOYMENT, ENDPOINT, ENVIRONMENT, EVIDENCE_SCHEMA, TOOL_DIGEST
from catalog_release import document_hash
from scenario import checkpoint_once, utc

root, mode, run, attempt = sys.argv[1:]
root = Path(root)
with (root / "request.json").open("x") as receipt:
    json.dump({"run": run, "attempt": attempt, "submitted": True}, receipt)
folder = root / "evidence" / run / f"catalog-deployment-{attempt}"
folder.mkdir(parents=True, mode=0o700)
marker = {"run": run, "evidence": str(folder.relative_to(root)), "utc": utc().isoformat()}
if mode in {"before-collection", "teardown-saved"}:
    marker["schema"] = EVIDENCE_SCHEMA
checkpoint_once(root / run / "catalog-deployment-fixture.started.json", marker)
for name, outcome in CHECKPOINTS.items():
    if mode in {"before-collection", "teardown-saved"}:
        if name == "complete.json":
            break
        baseline = document_hash([])
        version = Path(name).stem.partition("-")[2]
        if name == "asset.json":
            outcome = outcome | {"baseline_count": 0, "unrelated_sha256": baseline}
        elif name.startswith("verify-"):
            api = f"/workspaces/default/apis/{ASSET}"
            outcome = outcome | {"observed": {"deployment_path": f"{api}/deployments/{DEPLOYMENT}",
                                               "definition_path": f"{api}/versions/{version}/definitions/{DEFINITION}",
                                               "environment_path": f"/workspaces/default/environments/{ENVIRONMENT}",
                                               "endpoints": [ENDPOINT], "tool_contract_sha256": TOOL_DIGEST,
                                               "unrelated_sha256": baseline}}
        else:
            outcome = outcome | {"observed": {"version": version, "deployment_count": 0, "endpoints": [],
                                               "unrelated_sha256": baseline}}
    checkpoint_once(folder / name, outcome | {"run": run, "utc": utc().isoformat()})
if mode in {"submitted", "orphaned"}:
    signal.alarm(8)
    (root / "ready.json").touch()
    while not (root / "release.json").exists():
        sleep(0.01)
print("{}")
"""

CLEANUP = """
import json
import os
from pathlib import Path
import signal
import sys
from time import sleep

sys.path.insert(0, os.environ["PYTHONPATH"])
from protected_stage import stage_cleanup_receipt
from scenario import checkpoint_once, utc
root = Path(__file__).resolve().parents[1]
directory = root / sys.argv[-1]
(root / "resource.json").unlink()
foundation = {"state_empty": True, "group_absent": True, "utc": utc().isoformat()}
checkpoint_once(directory / "cleanup.json", foundation)
receipt = stage_cleanup_receipt(directory, foundation | {"workload_stages_deleted": ["catalog-free"]})
if (root / "hold-cleanup.json").exists():
    checkpoint_once(root / "ready.json", {"mode": "teardown-saved"})
    signal.alarm(8)
    while not (root / "release.json").exists():
        sleep(0.01)
print(json.dumps(receipt))
"""


class CompoundInterruptTest(unittest.TestCase):
    def setUp(self):
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.directory = self.root / RUN
        self.journal = self.directory / WORKLOAD
        fixtures = self.root / "scripts"
        fixtures.mkdir()
        (fixtures / "probe.py").write_text(PROBE)
        (fixtures / "protected_stage.py").write_text(CLEANUP)
        # The runner and its children import repository code, but every child
        # invoked by the runner comes from this fixture directory.
        self.env = {"PATH": "/usr/bin:/bin", "PYTHONPATH": str(SCRIPTS), "PYTHONUTF8": "1", "PYTHONUNBUFFERED": "1"}

    def run_fixture(self, mode):
        return subprocess.Popen([sys.executable, "-c", HARNESS, str(self.root), mode, RUN, WORKLOAD],
                                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                start_new_session=True, umask=0o077)

    def interrupt_at(self, mode, sig):
        with self.run_fixture(mode) as process:
            try:
                deadline = monotonic() + 10
                while not (self.root / "ready.json").exists() and process.poll() is None and monotonic() < deadline:
                    sleep(0.01)
                if not (self.root / "ready.json").exists():
                    if process.poll() is not None:
                        _, stderr = process.communicate(timeout=2)
                        self.fail(f"fixture exited before the interruption point for {mode}: {stderr}")
                    self.fail(f"fixture did not reach the interruption point for {mode}")
                process.send_signal(sig)
                _, stderr = process.communicate(timeout=10)
                self.assertEqual(process.returncode, -sig if sig == signal.SIGKILL else 130, stderr)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=5)

    def assert_closed(self):
        result = workload_plan.report(self.directory, WORKLOAD)
        self.assertTrue(result["teardown_verified"])
        self.assertFalse((self.root / "resource.json").exists())
        return result

    def test_term_after_provision_cleans_up_without_sending_a_request(self):
        self.interrupt_at("provisioned", signal.SIGTERM)
        self.assertFalse(self.assert_closed()["evidence_index_present"])
        self.assertFalse((self.root / "request.json").exists())

    def test_term_after_submission_reaps_the_probe_and_preserves_the_request(self):
        self.interrupt_at("submitted", signal.SIGTERM)
        self.assertFalse(self.assert_closed()["evidence_index_present"])
        self.assertTrue(scenario.read(self.root / "request.json")["submitted"])
        steps = workload_progress.report(self.directory, WORKLOAD)["steps"]
        self.assertEqual([(row["script"], row["outcome"]) for row in steps],
                         [("probe.py", "interrupted"), ("protected_stage.py", "succeeded")])
        self.assertNotEqual(steps[0]["exit_code"], 0)

    def test_hard_stop_after_submission_can_resume_without_replaying(self):
        self.interrupt_at("before-collection", signal.SIGKILL)
        request = self.root / "request.json"
        original = scenario.digest(request)
        started = scenario.read(self.journal / "started.json")
        self.assertFalse((self.journal / "teardown-started.json").exists())
        self.assertTrue((self.root / "resource.json").exists())
        with self.run_fixture("resume") as process:
            _, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stderr)
        self.assertTrue(self.assert_closed()["evidence_index_present"])
        self.assertEqual(scenario.digest(request), original)
        saved = scenario.read(self.journal / "evidence.json")
        self.assertEqual(saved["attempt"], started["attempt"])
        self.assertEqual(len(saved["sha256"]), 5)
        self.assertFalse(any(name.endswith("/complete.json") for name in saved["sha256"]))
        pins = (scenario.digest(self.journal / "evidence.json"), scenario.digest(self.journal / "teardown.json"))
        with patch.object(workload_evidence, "ROOT", self.root), patch.object(workload_evidence, "RUNS", self.root):
            result = workload_plan.report(self.directory, WORKLOAD, evidence_pins=pins, require_recollected=True)
            self.assertEqual((result["resume_mode"], result["indexed_files_verified"]), ("collected_saved_sources", 5))
            evidence = workload_evidence.review(RUN, WORKLOAD, *pins)
            self.assertEqual(evidence["observed"]["completion_source"], "original_readbacks")
            self.assertTrue(evidence["observed"]["exact_readback_fields_verified"])
            receipt = self.journal / "resume-completed.json"
            original_resume = scenario.read(receipt)
            receipt.write_text(json.dumps(original_resume | {"mode": "reused_index"}))
            with self.assertRaisesRegex(ValueError, "no verified collection-only rebuild"):
                workload_plan.report(self.directory, WORKLOAD, evidence_pins=pins, require_recollected=True)
            receipt.write_text(json.dumps(original_resume | {"index_sha256": "0" * 64}))
            with self.assertRaisesRegex(ValueError, "resume receipt differs"):
                workload_plan.report(self.directory, WORKLOAD, evidence_pins=pins, require_recollected=True)
        steps = workload_progress.report(self.directory, WORKLOAD)["steps"]
        self.assertEqual([(row["script"], row["mode"]) for row in steps],
                         [("probe.py", "apply"), ("protected_stage.py", "resume")])

    def test_hard_stop_after_scoped_teardown_recovers_closeout_without_another_cleanup(self):
        (self.root / "hold-cleanup.json").touch()
        with self.run_fixture("teardown-saved") as process:
            try:
                deadline = monotonic() + 5
                while not (self.root / "ready.json").exists():
                    self.assertIsNone(process.poll())
                    self.assertLess(monotonic(), deadline, "fixture did not save scoped teardown")
                    sleep(0.01)
                process.kill()
                self.assertEqual(process.wait(timeout=2), -signal.SIGKILL)
                with self.assertRaisesRegex(ValueError, "operator holds this run lock"):
                    workload_plan.recover(self.directory, WORKLOAD, local_only=True)
            finally:
                (self.root / "release.json").touch()
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=10)

        self.assertFalse((self.root / "resource.json").exists())
        self.assertFalse((self.journal / "teardown.json").exists())
        request = scenario.digest(self.root / "request.json")
        index = scenario.digest(self.journal / "evidence.json")
        scoped = scenario.digest(self.directory / "stage-cleanup.json")
        marker = self.journal / "teardown-started.json"
        saved_intent = marker.read_bytes()

        def unexpected_cleanup(*args, **kwargs):
            self.fail("local recovery must not repeat the cleanup subprocess")

        marker.write_text(json.dumps(json.loads(saved_intent) | {"attempt": "1" * 32}))
        with self.assertRaisesRegex(ValueError, "teardown checkpoint differs"):
            workload_plan.recover(self.directory, WORKLOAD, invoke=unexpected_cleanup, local_only=True)
        self.assertFalse((self.journal / "teardown.json").exists())
        marker.write_bytes(saved_intent)

        closed = workload_plan.recover(self.directory, WORKLOAD, invoke=unexpected_cleanup, local_only=True)
        self.assertTrue(closed["teardown_intent_verified"])
        self.assertEqual(closed["teardown_scope"], "scoped_stage_and_foundation")
        self.assertEqual(scenario.digest(self.root / "request.json"), request)
        self.assertEqual(scenario.digest(self.journal / "evidence.json"), index)
        self.assertEqual(scenario.digest(self.directory / "stage-cleanup.json"), scoped)
        with patch.object(workload_evidence, "ROOT", self.root), patch.object(workload_evidence, "RUNS", self.root):
            receipt = workload_plan.report(
                self.directory, WORKLOAD, evidence_pins=(index, scenario.digest(self.journal / "teardown.json")))
        self.assertTrue(receipt["evidence_verified"])
        self.assertEqual(receipt["indexed_files_verified"], 5)
        self.assertIsNone(receipt["resume_mode"])
        self.assertEqual(workload_plan.recover(self.directory, WORKLOAD, invoke=unexpected_cleanup,
                                              local_only=True), closed)
        steps = workload_progress.report(self.directory, WORKLOAD)["steps"]
        self.assertEqual([(row["script"], row["outcome"]) for row in steps],
                         [("probe.py", "succeeded"), ("protected_stage.py", "unknown")])

    def test_orphaned_probe_keeps_the_run_lock_until_it_exits(self):
        with self.run_fixture("orphaned") as process:
            try:
                deadline = monotonic() + 5
                while not (self.root / "ready.json").exists():
                    self.assertIsNone(process.poll())
                    self.assertLess(monotonic(), deadline, "fixture did not submit the request")
                    sleep(0.01)
                process.kill()
                self.assertEqual(process.wait(timeout=2), -signal.SIGKILL)
                with self.assertRaisesRegex(ValueError, "operator holds this run lock"):
                    with workload_plan.compound_lock(self.journal):
                        self.fail("recovery overlapped the existing probe")
            finally:
                (self.root / "release.json").touch()
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=10)
        with workload_plan.compound_lock(self.journal):
            self.assertTrue((self.root / "request.json").is_file())
        with self.assertRaisesRegex(ValueError, "already belongs to the catalog-deployment workload"):
            with workload_plan.compound_lock(self.directory / "network-private"):
                self.fail("another scenario reused the same run alias")
        with self.run_fixture("resume") as process:
            _, stderr = process.communicate(timeout=10)
            self.assertEqual(process.returncode, 0, stderr)
        self.assertTrue(self.assert_closed()["evidence_index_present"])
