from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from incident_reconcile import RESULTS, reconcile

ENTRYPOINT = Path(__file__).resolve().parents[1] / "scripts" / "reconcile.py"


class IncidentTest(unittest.TestCase):
    def setUp(self):
        run = "eg-123456789abc"
        self.gateway = (f"/subscriptions/{uuid4()}/resourceGroups/rg-{run}"
                        f"/providers/Microsoft.ApiManagement/service/{run}-apim")
        self.plan = {"run": run, "gateway_id": self.gateway, "start": "2026-12-20T15:00:00Z",
                     "end": "2026-12-20T15:15:00Z", "attempts": []}
        self.packet = {key: [] for key in ("client", "gateway", "backend", "agent", "commits")}
        self.identity = {"policy_revision": "a" * 16, "actor_id": str(uuid4()), "client_id": str(uuid4()),
                         "tool": "read_record"}
        self.trace = uuid4().hex

    def observation(self, source, **fields):
        row = {"run": self.plan["run"], "utc": "2026-12-20T15:03:00Z",
               "source_ref": f"{source}/{uuid4()}"} | fields
        self.packet[source].append(row)
        return row

    def attempt(self, expected, *, agent=None, business=None, receipt=None):
        case, request = str(uuid4()), str(uuid4())
        attempted = expected != "denied_before_forward"
        outcome = "allow" if attempted else "deny_before_forward"
        policy = self.identity | {"tool": "approved_write"} if business else self.identity
        plan_case = policy | {"case_ref": case, "expected": expected, "operation_id": business, "agent_id": agent}
        self.plan["attempts"].append(plan_case)
        http, protocol, backend = RESULTS[expected]
        self.observation("client", case_ref=case, request_id=request if http is not None else None,
                         http_status=http, protocol_result=protocol, receipt_id=receipt)
        self.observation("gateway", **policy, case_ref=case, request_id=request, gateway_id=self.gateway,
                         decision=outcome, trace_id=self.trace, span_id=uuid4().hex[:16],
                         utc="2026-12-20T15:02:00Z" if expected == "write_replay" else "2026-12-20T15:00:30Z",
                         forwarded=attempted, http_status=http)
        self.observation("backend", request_id=request, calls=int(attempted), window_complete=True,
                         outcome=backend, operation_id=business, receipt_id=receipt)
        if agent:
            self.observation("agent", request_id=request, agent_id=agent, status="matched",
                             actor_id=policy["actor_id"], gateway_decision=outcome,
                             tool_record_id=str(uuid4()), invocation_record_id=str(uuid4()))
        return request

    def test_parallel_identical_reads_error_and_known_negative_stay_distinct(self):
        agent = str(uuid4())
        self.attempt("read_result", agent=agent)
        self.attempt("read_result", agent=agent)
        self.attempt("read_tool_error")
        self.attempt("denied_before_forward")
        result = reconcile(self.plan, self.packet)
        self.assertTrue(result["reconciled"])
        self.assertEqual(result["counts"], {"matched": 4})
        self.packet["client"][2]["protocol_result"] = "tool_result"
        self.packet["backend"][3]["calls"] = 1
        result = reconcile(self.plan, self.packet)
        self.assertEqual(result["counts"], {"matched": 2, "conflict": 2})

    def test_timeout_and_retry_share_single_independently_read_commit(self):
        operation, receipt = str(uuid4()), str(uuid4())
        original = self.attempt("timeout_after_commit", business=operation, receipt=receipt)
        self.attempt("write_replay", business=operation, receipt=receipt)
        commit = self.observation("commits", operation_id=operation, receipt_id=receipt, commits=1,
                                  original_request_id=original, utc="2026-12-20T15:01:00Z")
        self.assertTrue(reconcile(self.plan, self.packet)["reconciled"])
        commit["commits"] = 2
        self.assertEqual(reconcile(self.plan, self.packet)["counts"], {"conflict": 2})
        commit.update(commits=1, utc="2026-12-20T15:04:00Z")
        self.assertFalse(reconcile(self.plan, self.packet)["reconciled"])

    def test_reused_spans_missing_sources_and_unmatched_records_stay_visible(self):
        self.attempt("read_result")
        self.attempt("read_result")
        self.packet["gateway"][1]["span_id"] = self.packet["gateway"][0]["span_id"]
        self.assertEqual(reconcile(self.plan, self.packet)["counts"], {"ambiguous": 2})
        self.packet["backend"][1]["request_id"] = str(uuid4())
        result = reconcile(self.plan, self.packet)
        self.assertEqual(result["counts"], {"ambiguous": 1, "missing": 1})
        self.assertEqual(result["unmatched"]["backend"], 1)

    def test_audit_delivery_joins_the_original_commit_across_write_retries(self):
        operation, receipt = str(uuid4()), str(uuid4())
        original = self.attempt("timeout_after_commit", business=operation, receipt=receipt)
        self.attempt("write_replay", business=operation, receipt=receipt)
        committed_at = "2026-12-20T15:01:00Z"
        self.observation("commits", operation_id=operation, receipt_id=receipt, commits=1,
                         original_request_id=original, utc=committed_at)
        self.plan["audit_sink"] = "regional-audit"
        self.packet["audit_delivery"] = []
        self.assertEqual(reconcile(self.plan, self.packet)["counts"], {"missing": 2})
        delivered = self.observation("audit_delivery", sink="regional-audit", operation_id=operation,
                                     receipt_id=receipt, commit_utc=committed_at, utc="2026-12-20T15:09:00Z")
        self.assertTrue(reconcile(self.plan, self.packet)["reconciled"])
        self.packet["audit_delivery"].append(delivered.copy())
        self.assertEqual(reconcile(self.plan, self.packet)["counts"], {"ambiguous": 2})
        self.packet["audit_delivery"].pop()
        for changed in ({"receipt_id": str(uuid4())}, {"sink": "another-audit"},
                        {"utc": "2026-12-20T15:00:40Z"}, {"commit_utc": "2026-12-20T15:00:40Z"}):
            with self.subTest(changed=changed):
                self.packet["audit_delivery"] = [delivered | changed]
                self.assertEqual(reconcile(self.plan, self.packet)["counts"], {"conflict": 2})
        self.packet["audit_delivery"] = [delivered | {"prompt": "unapproved field"}]
        with self.assertRaisesRegex(ValueError, "metadata-only"):
            reconcile(self.plan, self.packet)
        del self.plan["audit_sink"]
        with self.assertRaisesRegex(ValueError, "reviewed incident binding"):
            reconcile(self.plan, self.packet)

    def test_cli_rebuilds_the_incident_from_reviewed_source_files(self):
        operation, receipt = str(uuid4()), str(uuid4())
        original = self.attempt("timeout_after_commit", business=operation, receipt=receipt)
        self.attempt("write_replay", business=operation, receipt=receipt)
        committed_at = "2026-12-20T15:01:00Z"
        self.observation("commits", operation_id=operation, receipt_id=receipt, commits=1,
                         original_request_id=original, utc=committed_at)
        self.plan["audit_sink"] = "regional-audit"
        self.packet["audit_delivery"] = []
        self.observation("audit_delivery", sink="regional-audit", operation_id=operation,
                         receipt_id=receipt, commit_utc=committed_at)

        with TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()

            def save(name, value):
                path = root / f"{name}.json"
                path.write_text(json.dumps(value))
                path.chmod(0o600)
                return sha256(path.read_bytes()).hexdigest()

            binding = save("binding", self.plan)
            hashes = {name: save(name, rows) for name, rows in self.packet.items() if rows}
            index = {"run": self.plan["run"], "binding_sha256": binding, "sources_sha256": hashes}
            reviewed = save("index", index)

            def run(out, reviewed_index):
                return subprocess.run([sys.executable, str(ENTRYPOINT), "incident", "--binding", str(root / "binding.json"),
                                       "--source-index", str(root / "index.json"), "--source-index-sha256", reviewed_index,
                                       "--out", str(root / f"{out}.json")], capture_output=True, text=True)

            result = run("receipt", reviewed)
            self.assertEqual(result.returncode, 0, result.stderr)
            completed = json.loads((root / "receipt.json").read_bytes())
            self.assertTrue(completed["reconciled"])
            self.assertEqual(completed["source_sha256"], hashes)
            self.assertEqual(completed["source_index_sha256"], reviewed)

            save("audit_delivery", [self.packet["audit_delivery"][0] | {"sink": "unreviewed-sink"}])
            result = run("changed", reviewed)
            self.assertEqual(result.returncode, 2)
            self.assertIn("differs from the reviewed source digest", result.stderr)
            self.assertFalse((root / "changed.json").exists())

            missing = save("index", index | {"sources_sha256": {name: value for name, value in hashes.items()
                                                                 if name != "audit_delivery"}})
            self.assertIn("differs from the reviewed digest", run("unapproved", reviewed).stderr)
            self.assertIn("missing or unapproved source types", run("missing", missing).stderr)
