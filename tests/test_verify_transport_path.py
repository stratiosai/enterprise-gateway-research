from datetime import timedelta
import unittest
from uuid import uuid4

from lab_cost import timestamp
from scenario import utc
import test_verify_sse_path
from transport import VERSION, marked_stream_path
from verify_transport_path import edge_observations, verify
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

    def enable_edge_projection(self):
        self.binding["source_mode"] = "owner_projection"
        self.binding["edge_backend_ipv4"] = "10.40.2.4"
        self.records["configuration"]["source_mode"] = "owner_projection"
        self.records["probe"]["edge_marked"] = True
        route = self.records["configuration_binding"]["routes"][0]
        edge = route["edge"]
        rows = []
        for case, gateway_record in zip(ATTEMPTS, self.records["gateway"]):
            probe = self.records["probe"][case]
            uri = marked_stream_path("/catalog/mcp", probe["request_id"])
            gateway_record["url"] = "https://platform-apim.azure-api.net" + uri
            rows.append({
                "uri": uri, "resource_id": route["hops"][0]["resource_id"],
                "listener": edge["listener_id"].rsplit("/", 1)[-1], "host": edge["listener_host"],
                "waf_policy_id": edge["waf_id"], "waf_mode": "Prevention",
                "method": "POST", "tls": "TLSv1.2", "origin_routed": "10.40.2.4:443",
                "event_utc": gateway_record["event_utc"], "transaction_id": str(uuid4()),
                "status": 499 if case == "client_disconnect" else 200, "origin_status": 200,
            })
        self.records["edge_access"] = rows

    def test_requires_and_joins_the_exact_waf_access_record_for_owner_evidence(self):
        self.enable_edge_projection()
        result = self.verify()
        self.assertTrue(result["private_edge_verified_in_packet"])
        self.assertEqual(result["attempts"]["client_disconnect"]["waf_transaction_id"],
                         self.records["edge_access"][1]["transaction_id"])
        del self.records["edge_access"]
        with self.assertRaisesRegex(ValueError, "requires exact WAF access evidence"):
            self.verify()

    def test_uses_waf_second_precision_without_accepting_a_prior_second(self):
        self.enable_edge_projection()
        case = self.records["probe"]["client_disconnect"]
        original = timestamp(case["started_utc"])
        case["started_utc"] = original.replace(microsecond=150000).isoformat()
        row = self.records["edge_access"][1]
        row["event_utc"] = (original.replace(microsecond=0) - timedelta(seconds=1)).isoformat()
        with self.assertRaisesRegex(ValueError, "private backend or request"):
            edge_observations(self.binding, self.records["configuration_binding"]["routes"][0],
                              self.records["configuration"], self.records["probe"], self.records)
        row["event_utc"] = original.replace(microsecond=0).isoformat()
        self.assertEqual(len(edge_observations(self.binding, self.records["configuration_binding"]["routes"][0],
                                               self.records["configuration"], self.records["probe"], self.records)), 3)

    def test_rejects_shadow_listener_reused_marker_wrong_ip_and_wrong_apim_url(self):
        self.enable_edge_projection()
        row = self.records["edge_access"][0]
        for name, value, expected in (
            ("listener", "shadow", "private backend or request"),
            ("origin_routed", "10.40.2.5:443", "private backend or request"),
            ("waf_mode", "Detection", "private backend or request"),
            ("uri", self.records["edge_access"][1]["uri"], "duplicated stream marker"),
        ):
            with self.subTest(field=name):
                previous = row[name]
                row[name] = value
                with self.assertRaisesRegex(ValueError, expected):
                    self.verify()
                row[name] = previous
        gateway_row = self.records["gateway"][0]
        gateway_row["url"] = self.binding["gateway_url"]
        with self.assertRaisesRegex(ValueError, "API revision, URL or outcome"):
            self.verify()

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
