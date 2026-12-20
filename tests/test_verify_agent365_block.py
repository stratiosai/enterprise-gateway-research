from datetime import timedelta
from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from guard_policy import resource_id
from scenario import rg_scope, utc
from verify_agent365_block import CASES, POLICY_WRITE, verify

POLICY = "<policies><inbound><base/></inbound><backend><base/></backend><outbound><base/></outbound><on-error><base/></on-error></policies>"
BLOCK = '<return-response><set-status code="403"/><set-body>{"error":{"code":"AccessBlockedByGateway"}}</set-body></return-response>'


class Agent365BlockTest(unittest.TestCase):
    def setUp(self):
        self.start = utc() - timedelta(minutes=10)
        self.binding = {
            "run": "eg-123456789abc", "subscription_id": str(uuid4()), "sku": "BasicV2", "api_id": "catalog",
            "unrelated_api": "unrelated", "operator_app_id": str(uuid4()), "policy_profile": "inherited",
            "endpoints": {"gateway": "a" * 64, "origin": "b" * 64, "unrelated": "c" * 64},
            "caller_sha256": "d" * 64, "tool": "synthetic-read", "unrelated_tool": "synthetic-health",
            "direct_denial_code": "origin_access_denied", "start": self.when(0), "end": self.when(95),
        }
        scope = rg_scope(self.binding)
        self.binding["backend"] = scope + "/providers/Microsoft.App/containerApps/catalog"
        self.binding["unrelated_backend"] = scope + "/providers/Microsoft.App/containerApps/other"
        resource = resource_id(self.binding, "catalog")
        gateway = resource.lower().split("/apis/")[0]
        self.evidence = {
            "policy_snapshots": [
                {"phase": phase, "resource": resource, "utc": self.when(second), "etag": version, "xml": body}
                for phase, second, version, body in (
                    ("baseline", 2, '"a"', POLICY),
                    ("blocked", 25, '"b"', POLICY.replace("<inbound>", "<inbound>" + BLOCK)),
                    ("restored", 70, '"c"', POLICY),
                )
            ],
            "policy_writes": [
                {"phase": phase, "resource": resource, "utc": self.when(second), "operation_id": str(uuid4()),
                 "actor_app_id": self.binding["operator_app_id"], "operation": POLICY_WRITE, "status": "Succeeded"}
                for phase, second in (("blocked", 20), ("restored", 65))
            ],
            "client_calls": [], "gateway_logs": [], "backend_counts": [],
        }
        for case, second in zip(CASES, (10, 32, 40, 47, 80), strict=True):
            identity, request, correlation = str(uuid4()), str(uuid4()), str(uuid4())
            direct = case == "direct"
            allow = case not in {"blocked", "direct"}
            unrelated = case == "unrelated"
            endpoint = "origin" if direct else "unrelated" if unrelated else "gateway"
            self.evidence["client_calls"].append({
                "case": case, "attempt_id": identity, "utc": self.when(second), "method": "tools/call",
                "tool": self.binding["unrelated_tool" if unrelated else "tool"],
                "endpoint_sha256": self.binding["endpoints"][endpoint], "caller_sha256": self.binding["caller_sha256"],
                "gateway_request_id": None if direct else request, "http_status": 200 if allow else 403,
                "error_code": self.binding["direct_denial_code"] if direct else "AccessBlockedByGateway",
                "error_target": self.binding["api_id"], "error_correlation_id": correlation,
                "error_header_correlation_id": correlation, "tool_result": "success" if allow else "denied",
            })
            if not direct:
                self.evidence["gateway_logs"].append({
                    "case": case, "request_id": request, "utc": self.when(second + 1),
                    "gateway": gateway, "api_id": self.binding["unrelated_api" if unrelated else "api_id"],
                    "http_status": 200 if allow else 403, "sent_backend": allow,
                })
            self.evidence["backend_counts"].append({
                "case": case, "attempt_id": identity, "resource": self.binding["unrelated_backend" if unrelated else "backend"],
                "start": self.when(second - 1), "end": self.when(second + 3), "complete_through": self.when(94),
                "executions": int(allow),
            })

    def when(self, seconds):
        return (self.start + timedelta(seconds=seconds)).isoformat()

    def test_exact_ordered_match_with_independent_source_projections(self):
        result = verify(self.binding, self.evidence)
        self.assertTrue(result["isolated_server_cycle_matched"])
        self.assertEqual(result["off_network_vendor_paths"], "out_of_scope")
        self.assertTrue(result["live_source_review_required"])

    def test_blocks_rejected_if_actor_or_baseline_is_changed(self):
        self.evidence["policy_writes"][0]["actor_app_id"] = str(uuid4())
        with self.assertRaisesRegex(ValueError, "approved Agent 365 service identity"):
            verify(self.binding, self.evidence)
        self.evidence["policy_writes"][0]["actor_app_id"] = self.binding["operator_app_id"]
        self.evidence["policy_snapshots"][2]["xml"] = POLICY.replace("<outbound><base/>",
                                                                    '<outbound><base/><trace source="changed"/>')
        with self.assertRaisesRegex(ValueError, "restored baseline"):
            verify(self.binding, self.evidence)

    def test_generic_403_and_unrelated_route_success_are_insufficient(self):
        self.evidence["client_calls"][1]["error_code"] = "Forbidden"
        with self.assertRaisesRegex(ValueError, "documented Agent 365 response"):
            verify(self.binding, self.evidence)
        self.evidence["client_calls"][1]["error_code"] = "AccessBlockedByGateway"
        self.evidence["gateway_logs"][2]["api_id"] = self.binding["api_id"]
        with self.assertRaisesRegex(ValueError, "gateway evidence disagrees"):
            verify(self.binding, self.evidence)

    def test_backend_zero_requires_complete_window_and_no_forwarding(self):
        self.evidence["backend_counts"][1]["complete_through"] = self.when(34)
        with self.assertRaisesRegex(ValueError, "complete observation window"):
            verify(self.binding, self.evidence)
        self.evidence["backend_counts"][1]["complete_through"] = self.when(94)
        self.evidence["gateway_logs"][1]["sent_backend"] = True
        with self.assertRaisesRegex(ValueError, "gateway evidence disagrees"):
            verify(self.binding, self.evidence)

    def test_restored_and_origin_checks_fail_on_false_positive(self):
        self.evidence["client_calls"][3]["http_status"] = 200
        with self.assertRaisesRegex(ValueError, "direct control"):
            verify(self.binding, self.evidence)
        self.evidence["client_calls"][3]["http_status"] = 403
        self.evidence["client_calls"][4]["tool_result"] = "denied"
        with self.assertRaisesRegex(ValueError, "successful synthetic tool result"):
            verify(self.binding, self.evidence)

    def test_request_after_unblock_write_is_too_late_for_block_evidence(self):
        self.evidence["client_calls"][1]["utc"] = self.when(66)
        with self.assertRaisesRegex(ValueError, "phase"):
            verify(self.binding, self.evidence)

