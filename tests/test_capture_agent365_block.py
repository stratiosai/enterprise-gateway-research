from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from capture_agent365_block import capture_case, check_phase_policy, DIRECT_REFUSAL
from scenario import utc

BASELINE = """<policies><inbound><validate-jwt /></inbound><backend />
<outbound /><on-error /></policies>"""
BLOCK = """<return-response><set-status code="403"/>
<set-body>{"error":{"code":"AccessBlockedByGateway"}}</set-body></return-response>"""


class Agent365CaptureTest(unittest.TestCase):
    def setUp(self):
        self.endpoint = "https://eg-123456789abc-apim.azure-api.net/catalog/mcp"
        self.vendor = str(uuid4())
        self.gateway = str(uuid4())

    def sender(self, status, native=None, policy=None, document=None, empty=False, marker=False):
        def send(endpoint, token, method, params, *, attempt_id, captured_headers):
            self.assertEqual(endpoint, self.endpoint)
            self.assertEqual(method, "tools/call")
            self.assertEqual(params, {"name": "read_record", "arguments": {"record_id": "R"}})
            self.assertTrue(attempt_id)
            captured_headers.update({"apim-request-id": native, "x-correlation-id": self.vendor, "empty_body": empty})
            return status, policy, document or {}, marker, utc(), utc()
        return send

    def test_vendor_correlation_does_not_replace_missing_native_request_id(self):
        doc = {"error": {"code": "AccessBlockedByGateway", "target": "catalog", "correlationId": self.vendor}}
        row = capture_case("blocked", self.endpoint, "dummy", "a" * 64, send=self.sender(403, document=doc))
        self.assertTrue(row["matched_response"])
        self.assertEqual(row["error_correlation_id"], self.vendor)
        self.assertIsNone(row["gateway_request_id"])
        candidate = capture_case("blocked", self.endpoint, "dummy", "a" * 64,
                                 send=self.sender(403, native=self.gateway, document=doc))
        self.assertEqual(candidate["gateway_request_id"], self.gateway)
        self.assertEqual(candidate["gateway_request_source"], "native_header_candidate")

    def test_direct_origin_requires_empty_403_and_no_gateway_headers(self):
        good = capture_case("direct", self.endpoint, "dummy", "a" * 64, send=self.sender(403, empty=True))
        self.assertEqual(good["error_code"], DIRECT_REFUSAL)
        for send in (self.sender(403), self.sender(403, native=self.gateway, empty=True)):
            with self.subTest(send=send):
                row = capture_case("direct", self.endpoint, "dummy", "a" * 64, send=send)
                self.assertFalse(row["matched_response"])

    def test_success_needs_exact_record_result_and_nonconflicting_headers(self):
        result = {"result": {"_meta": {"labCallId": str(uuid4())}, "content": [
            {"type": "text", "text": '{"id":"R","value":"synthetic restricted record"}'}]}}
        good = capture_case("baseline", self.endpoint, "dummy", "a" * 64,
                            send=self.sender(200, native=self.gateway, policy=self.gateway, document=result))
        self.assertTrue(good["matched_response"])
        self.assertNotIn("content", good)
        bad = capture_case("baseline", self.endpoint, "dummy", "a" * 64,
                           send=self.sender(200, native=str(uuid4()), policy=self.gateway, document=result))
        self.assertFalse(bad["matched_response"])
        self.assertEqual(bad["gateway_request_source"], "conflicting_headers")

    def test_policy_snapshots_must_match_the_operator_phase(self):
        baseline = {"xml": BASELINE, "etag": '"baseline"'}
        blocked = {"xml": BASELINE.replace("<inbound>", "<inbound>" + BLOCK), "etag": '"blocked"'}
        check_phase_policy("baseline", baseline)
        check_phase_policy("blocked", blocked, baseline)
        check_phase_policy("restored", baseline, baseline)
        with self.assertRaisesRegex(ValueError, "managed leading block"):
            check_phase_policy("blocked", baseline, baseline)
        with self.assertRaisesRegex(ValueError, "return the route"):
            check_phase_policy("restored", blocked, baseline)

