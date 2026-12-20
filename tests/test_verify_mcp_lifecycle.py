from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_mcp_lifecycle import verify


class VerifyMcpLifecycleTest(unittest.TestCase):
    def setUp(self):
        self.run = "eg-123456789abc"
        self.gateway = (f"/subscriptions/{uuid4()}/resourceGroups/rg-{self.run}"
                        f"/providers/Microsoft.ApiManagement/service/{self.run}-apim")
        self.common = {"run": self.run, "gateway": self.gateway, "route": "catalog", "revision": "a" * 16}
        self.binding = self.common | {
            "start": "2026-01-02T01:00:00Z", "end": "2026-01-02T01:10:00Z", "cases": [],
        }

    def attempt(self, outcome, stage, status, attempted=False, early=False):
        request_id = str(uuid4())
        self.binding["cases"].append({"request_id": request_id, "outcome": outcome, "http_status": status})
        event = self.common | {
            "request_id": request_id, "trace_id": uuid4().hex, "http_span": uuid4().hex[:16],
            "event_utc": "2026-01-02T01:05:00Z", "http_status": status,
            "stage": stage, "outcome": outcome, "reported_status": 0 if early else status,
            "forwarding": "attempted" if attempted else "not_attempted",
        }
        return [event, event | {"stage": "forward", "outcome": "forward_attempt",
                                "reported_status": None}] if attempted else [event]

    def test_exact_authentication_throttle_policy_and_response_stages(self):
        events = self.attempt("authentication_error", "error", 401, early=True)
        events += self.attempt("throttle", "error", 429)
        events += self.attempt("policy_denied", "decision", 403)
        events += self.attempt("upstream_http_response", "response", 200, attempted=True)
        events += self.attempt("backend_connection_error", "error", 502, attempted=True)
        self.assertTrue(verify(self.binding, events)["all_matched"])
        events[-1]["http_status"] = None
        self.assertFalse(verify(self.binding, events)["all_matched"])

    def test_denied_attempt_cannot_have_forward_trace(self):
        events = self.attempt("policy_denied", "decision", 403)
        events.append(events[0] | {"stage": "forward", "forwarding": "attempted", "outcome": "forward_attempt"})
        self.assertEqual(verify(self.binding, events)["attempts"][0]["status"], "conflict")

    def test_rejects_span_reuse_across_attempts(self):
        first = self.attempt("authentication_error", "error", 401)
        second = self.attempt("authentication_error", "error", 401)
        second[0].update({field: first[0][field] for field in ("trace_id", "http_span")})
        with self.assertRaisesRegex(ValueError, "reused a request span"):
            verify(self.binding, first + second)
