from datetime import timedelta
import unittest
from uuid import uuid4

from scenario import utc
import test_verify_sse_path
from transport import VERSION
from verify_transport_path import verify
from verify_transport_runtime import ATTEMPTS


class TransportPathTest(unittest.TestCase):
    def setUp(self):
        settings = test_verify_sse_path.VerifySsePathTest()
        settings.setUp()
        configured = settings.verify()
        route = settings.sse_route
        apim, app = (hop["resource_id"] for hop in route["hops"][-2:])
        start = utc() - timedelta(seconds=30)
        configured["ends_utc"] = (start - timedelta(minutes=1)).isoformat()
        self.binding = {
            "source_mode": "fixture", "run": settings.binding["run"], "tenant_id": settings.binding["tenant_id"],
            "api_id": route["api_id"], "operation": route["operation"], "api_revision": "1",
            "runtime_app_id": app, "runtime_log_resource_id": app, "app": "catalog",
            "url": "https://employee.example.com/catalog/mcp",
            "gateway_url": "https://platform-apim.azure-api.net/catalog/mcp",
        }
        threshold = {"hold": 200, "first_max": 1000, "gap_max": 1000, "timeout": 4000}
        self.records = {
            "configuration": configured, "configuration_binding": settings.binding,
            "timing": threshold | {"completion_max": 1500}, "gateway": [], "runtime": [],
            "probe": {"protocol": VERSION, "fixture_scope": "remote", "url": self.binding["url"],
                      "challenge_verified": True, "threshold_ms": threshold,
                      "started_utc": start.isoformat(), "finished_utc": (start + timedelta(seconds=10)).isoformat()},
        }
        for offset, (case, outcome) in enumerate(ATTEMPTS.items(), 1):
            request_id, gateway_id = uuid4().hex, str(uuid4())
            sent = start + timedelta(seconds=2 * offset)
            received = sent + timedelta(seconds=1)
            observed = (received + timedelta(milliseconds=100)).isoformat()
            self.records["probe"][case] = {
                "request_id": request_id, "gateway_request_id": gateway_id,
                "started_utc": sent.isoformat(), "finished_utc": received.isoformat(),
                "first_progress_ms": 30, "disconnect_after_progress": True, "completion_ms": 450,
                "progress_ms": [30, 250], "heartbeat_ms": [140, 350],
                "heartbeats": 2, "progress_events": 2, "max_gap_ms": 110,
            }
            self.records["runtime"].append({
                "app": "catalog", "resource_id": app, "request_id": request_id, "gateway_request_id": gateway_id,
                "event_utc": observed, "event": "transport_probe_terminal", "outcome": outcome,
            })
            self.records["gateway"].append({
                "resource_id": apim, "api_id": "catalog", "operation": "invoke", "api_revision": "1",
                "gateway_request_id": gateway_id, "url": self.binding["gateway_url"], "event_utc": observed,
                "method": "POST", "response_status": 499 if case == "client_disconnect" else 200, "backend_status": 200,
            })
        self.configuration_binding_sha = settings.digest

    def verify(self):
        return verify(self.binding, self.records, self.configuration_binding_sha)

    def test_joins_three_exact_paths_and_keeps_fixture_label(self):
        result = self.verify()
        self.assertEqual(result["source_mode"], "fixture")
        self.assertTrue(result["timing_targets_met"])
        self.assertTrue(result["server_cancellation_verified_in_packet"])
        self.assertFalse(result["azure_operations_performed"])
        self.assertEqual(set(result["attempts"]), set(ATTEMPTS))

    def test_refuses_a_gateway_id_from_another_stream(self):
        self.records["runtime"][1]["gateway_request_id"] = self.records["gateway"][0]["gateway_request_id"]
        with self.assertRaisesRegex(ValueError, "per-attempt window or correlation"):
            self.verify()

    def test_refuses_duplicate_gateway_event_and_wrong_api_revision(self):
        rows = self.records["gateway"]
        rows.append(rows[0])
        with self.assertRaisesRegex(ValueError, "one APIM log row"):
            self.verify()
        rows.pop()
        rows[0]["api_revision"] = "2"
        with self.assertRaisesRegex(ValueError, "API revision"):
            self.verify()

    def test_refuses_an_unverified_runtime_or_wrong_configuration_binding(self):
        with self.assertRaisesRegex(ValueError, "configuration receipt"):
            verify(self.binding, self.records, "c" * 64)
        self.binding["runtime_app_id"] = self.binding["runtime_app_id"].replace("catalog", "other")
        with self.assertRaisesRegex(ValueError, "SSE topology"):
            self.verify()
