from pathlib import Path
import sys
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_edge_lab import direct_connection_times_out, inside, reconcile


class EdgeLabTest(TestCase):
    def setUp(self):
        self.manifest = {"run": "eg-123456789abc", "expires_at": "2026-12-20T16:30:00Z"}
        self.digest = "a" * 64
        self.request = str(uuid4())
        self.proof_path = "/network-proof/probe"
        self.target = {"listener_ip": "10.84.25.126", "listener_host": "employee.example.com",
                       "gateway_host": "eg-123456789abc-network-apim.azure-api.net",
                       "gateway_private_ip": "10.84.25.36", "probe_path": self.proof_path,
                       "edge_id": "/subscriptions/approved/resourcegroups/rg-lab/providers/microsoft.network/"
                                  "applicationgateways/employee"}
        common = {"run": self.manifest["run"], "utc": "2026-12-20T16:25:00Z", "bindings_sha256": self.digest}
        self.receipts = {
            "control": common | {"plane": "control", "observed": {
                "private_waf": True, "prevention": True, "endpoint_nsg_enforced": True,
                "private_gateway": True, "private_backend": True, "response_buffering": False,
                "approved_private_endpoints": 2,
            }},
            "inside": common | {"plane": "inside", "observed": {
                "status": 200, "empty_synthetic_container": True, "direct_apim_timeout": True,
                "listener_dns": self.target["listener_ip"], "marker": "b" * 32,
                "gateway_request": self.request,
            }},
            "outside": common | {"plane": "outside", "observed": {"status": 403, "public_network_denial": True}},
        }
        self.log = {
            "resource_id": self.target["edge_id"], "listener": "employee-private",
            "host": self.target["listener_host"], "uri": self.proof_path + "?edge_proof=" + "b" * 32,
            "status": 200, "origin_status": 200, "method": "GET", "tls": "TLSv1.2",
            "utc": "2026-12-20T16:24:59Z", "transaction_id": str(uuid4()),
        }

    def test_inside_refuses_direct_access_and_requires_a_successful_waf_response(self):
        xml = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'
        with (
            patch("verify_edge_lab.resolve", side_effect=[{"10.84.25.126"}, {"10.84.25.36"}]),
            patch("verify_edge_lab.direct_connection_times_out", return_value=True),
            patch("verify_edge_lab.request", return_value=(200, {"x-network-proof-request": self.request}, xml)),
        ):
            self.assertEqual(inside(self.target)["gateway_request"], self.request)
        with (
            patch("verify_edge_lab.resolve", side_effect=[{"10.84.25.126"}, {"10.84.25.36"}]),
            patch("verify_edge_lab.direct_connection_times_out", return_value=False),
            patch("verify_edge_lab.request") as send,
        ):
            with self.assertRaisesRegex(ValueError, "reach APIM directly"):
                inside(self.target)
            send.assert_not_called()
        with patch("verify_edge_lab.socket.create_connection", side_effect=ConnectionRefusedError):
            with self.assertRaises(ConnectionRefusedError):
                direct_connection_times_out(self.target["gateway_private_ip"])

    def test_exact_access_log_is_required(self):
        result = reconcile(self.manifest, self.digest, self.target, self.receipts, [self.log])
        self.assertEqual(result["gateway_request"], self.request)
        self.assertEqual(result["edge_transaction_id"], self.log["transaction_id"])
        for field, value in (("uri", self.proof_path), ("tls", "TLSv1.0"), ("origin_status", 502),
                             ("utc", "2026-12-20T16:20:00Z"), ("host", "other.example.com")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "exact HTTPS probe"):
                reconcile(self.manifest, self.digest, self.target, self.receipts, [self.log | {field: value}])
        with self.assertRaisesRegex(ValueError, "one scoped WAF access record"):
            reconcile(self.manifest, self.digest, self.target, self.receipts, [self.log, self.log])
