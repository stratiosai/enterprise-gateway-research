from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from collect import ServiceError, audit, collect, exact_azure_projection, poll_source, save_json
from tenant_preflight import ReadFailure


class CollectionTests(unittest.TestCase):
    def setUp(self):
        self.run = "eg-123456789abc"
        self.subscription = str(uuid4())
        self.request = str(uuid4())
        self.config = {
            "run": self.run, "scope": "lab", "subscription": self.subscription, "tenant": str(uuid4()),
            "start": "2026-12-20T15:00:00Z", "end": "2026-12-20T16:00:00Z", "requests": [self.request],
            "workspaces": {"gateway": str(uuid4())}, "policy_revision": "a" * 64,
            "insights": {"gateway": f"/subscriptions/{self.subscription}/resourceGroups/rg-{self.run}"
                                    "/providers/Microsoft.Insights/components/gateway"},
            "user": "pilot@example.com",
        }

    def test_polls_delayed_ingestion_and_stops_on_terminal_denial(self):
        fetch = Mock(side_effect=[ReadFailure("throttled"), [], [{"ready": True}]])
        sleep = Mock()
        rows, state, history = poll_source(fetch, 4, 1, sleep=sleep)
        self.assertEqual(rows, [{"ready": True}])
        self.assertEqual(state["status"], "candidate")
        self.assertEqual([poll["status"] for poll in history], ["incomplete", "no-match", "candidate"])
        self.assertEqual(sleep.call_count, 2)
        blocked = Mock(side_effect=ReadFailure("permission_denied"))
        self.assertEqual(poll_source(blocked, 6, 1, sleep=sleep)[1]["reason"], "permission_denied")
        blocked.assert_called_once()

    def test_resume_preserves_completed_source_and_validates_exact_binding(self):
        with TemporaryDirectory() as tmp, patch("collect.logs", side_effect=[[{"trace": True}], [], [{"apim": True}]]) as logs:
            output = Path(tmp)
            first = collect(self.config, ["azure"], output, config_digest="original")
            self.assertEqual(first["sources"]["apim-gateway"]["status"], "no-match")
            resumed = collect(self.config, ["azure"], output, config_digest="original", resume=True)
            self.assertEqual(resumed["sources"]["apim-gateway"]["status"], "candidate")
            self.assertEqual(logs.call_count, 3)
            self.assertEqual(len(resumed["sources"]["azure-gateway"]["polls"]), 1)
            self.assertEqual(len(resumed["sources"]["apim-gateway"]["polls"]), 2)
            with self.assertRaisesRegex(ValueError, "original configuration"):
                collect(self.config, ["azure"], output, config_digest="changed", resume=True)
            save_json(output / "azure-gateway.json", [{"changed": True}])
            with self.assertRaisesRegex(ValueError, "candidate rows changed"):
                collect(self.config, ["azure"], output, config_digest="original", resume=True)

    def test_audit_resumes_existing_job_and_never_repeats_unknown_submission(self):
        job = str(uuid4())
        with TemporaryDirectory() as tmp, patch("collect.graph", side_effect=[
            {"id": job}, {"status": "succeeded"}, {"value": []}, {"status": "succeeded"}, {"value": []},
        ]) as graph:
            output = Path(tmp)
            self.assertEqual(audit(self.config, output), [])
            self.assertEqual(audit(self.config, output), [])
            submits = [entry for entry in graph.call_args_list if len(entry.args) == 2]
            self.assertEqual(len(submits), 1)
            (output / "purview-job.json").unlink()
            with self.assertRaisesRegex(ServiceError, "submission outcome is unknown"):
                audit(self.config, output)
            self.assertEqual(graph.call_count, 5)

    def test_projected_lifecycle_and_native_queries_use_exact_reviewed_bindings(self):
        lifecycle = exact_azure_projection(self.config, "gateway", "lifecycle")
        native = exact_azure_projection(self.config, "gateway", "native")
        for query in (lifecycle, native):
            self.assertIn(self.request, query)
            self.assertIn(self.config["insights"]["gateway"].lower(), query)
            self.assertIn(self.config["policy_revision"], query)
            self.assertNotIn("<exact-request-id>", query)
        self.assertIn("join kind=inner requests on trace_id, http_span", native)
        self.assertIn("leftouter requests on trace_id, http_span", lifecycle)
