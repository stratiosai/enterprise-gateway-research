from datetime import timedelta
from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from scenario import utc
from tooling_gateway import registration, verify


class ToolingGatewayTest(unittest.TestCase):
    def setUp(self):
        start = utc() - timedelta(minutes=2)
        tenant, audience, agent, environment, native = (str(uuid4()) for _ in range(5))
        self.common = {"tenant_id": tenant, "registry_id": "approved-lab-registry", "tool": "read_record",
                       "agent_id": agent, "environment_id": environment}
        self.binding = self.common | {
            "run": "eg-123456789abc", "lane": "lab", "client": "copilot-studio", "auth_type": "EntraOAuth",
            "server_url": "https://gateway.example.com/byo/mcp", "audience_app_id": audience,
            "remote_scope": f"api://{audience}/.default", "server_name": "eg-123456789abc-byo", "publisher": "Platform",
            "start": start.isoformat(), "end": (start + timedelta(seconds=25)).isoformat(),
            "expected_result_sha256": "b" * 64, "join_kind": "request_id",
        }
        self.registry = self.common | {"status": "approved", "consent_verified": True,
                                       "observed_utc": (start - timedelta(minutes=1)).isoformat(),
                                       "server_url": self.binding["server_url"], "remote_scope": self.binding["remote_scope"]}
        self.studio = self.common | {"selection": "m365_registry", "client": "copilot-studio", "outcome": "succeeded",
                                     "result_sha256": self.binding["expected_result_sha256"], "request_id": native,
                                     "started_utc": (start + timedelta(seconds=5)).isoformat(),
                                     "finished_utc": (start + timedelta(seconds=15)).isoformat(),
                                     "execution_reference": "studio-run-01"}
        self.defender = self.common | {"action_type": "ExecuteToolByGateway", "report_id": "native-report-01",
                                       "request_id": native, "utc": (start + timedelta(seconds=10)).isoformat()}

    def verify_receipts(self, hunting=None):
        return verify(self.binding, self.registry, self.studio, [self.defender] if hunting is None else hunting)

    def test_registration_only_projects_reviewed_entra_scope_and_synthetic_tool(self):
        intent = registration(self.binding)
        self.assertEqual(intent["authType"], "EntraOAuth")
        self.assertEqual(intent["remoteScopes"], self.binding["remote_scope"])
        self.assertEqual([tool["name"] for tool in intent["tools"]], ["read_record"])
        self.assertIsNone(intent["externalOAuth"])
        self.assertIsNone(intent["apiKey"])

    def test_registration_refuses_private_or_credentialed_endpoint_and_excluded_clients(self):
        for url in ("http://public.example.com/mcp", "https://login@gateway.example.com/mcp",
                    "https://a..example.com/mcp", "https://work.internal/mcp", "https://gateway.example.com/mcp?a=b"):
            with self.subTest(url=url), self.assertRaisesRegex(ValueError, "public HTTPS"):
                registration(self.binding | {"server_url": url})
        for client in ("foundry", "codex", "m365-declarative"):
            with self.subTest(client=client), self.assertRaisesRegex(ValueError, "supported preview client"):
                registration(self.binding | {"client": client})

    def test_exact_native_gateway_event_matches_studio_execution(self):
        result = self.verify_receipts()
        self.assertTrue(result["tooling_gateway_invocation_matched"])
        self.assertEqual(result["defender_report_id"], "native-report-01")
        self.assertTrue(result["independent_source_review_required"])

    def test_pending_registry_and_direct_studio_connector_fail(self):
        self.registry["status"] = "pending"
        with self.assertRaisesRegex(ValueError, "registry approval"):
            self.verify_receipts()
        self.registry["status"] = "approved"
        self.studio["selection"] = "direct_url"
        with self.assertRaisesRegex(ValueError, "Studio must select"):
            self.verify_receipts()

    def test_nearby_or_duplicate_gateway_events_and_wrong_source_fail(self):
        cases = [[self.defender | {"request_id": str(uuid4())}], [self.defender, self.defender],
                 [self.defender | {"action_type": "ExecuteToolByMCPServer"}]]
        for events in cases:
            with self.subTest(events=events), self.assertRaisesRegex(ValueError, "exactly one Defender"):
                self.verify_receipts(events)
        with self.assertRaisesRegex(ValueError, "conflicts"):
            self.verify_receipts([self.defender | {"registry_id": "different-registry"}])

    def test_same_trace_with_a_different_span_does_not_pass(self):
        self.binding["join_kind"] = "trace_span"
        self.studio.update({"trace_id": "a" * 32, "span_id": "b" * 16})
        self.defender.update({"trace_id": "a" * 32, "span_id": "c" * 16})
        with self.assertRaisesRegex(ValueError, "exactly one Defender"):
            self.verify_receipts()
        self.defender["span_id"] = self.studio["span_id"]
        self.assertTrue(self.verify_receipts()["tooling_gateway_invocation_matched"])

