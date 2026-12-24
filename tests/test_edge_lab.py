from copy import deepcopy
from pathlib import Path
import sys
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_edge_lab import (
    SYNTHETIC_FORWARDING_HEADERS, direct_connection_times_out, inside, reconcile, verify_employee_route,
)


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
                                  "applicationgateways/employee",
                       "waf_id": "/subscriptions/approved/resourcegroups/rg-lab/providers/microsoft.network/"
                                 "applicationgatewaywebapplicationfirewallpolicies/employee"}
        common = {"run": self.manifest["run"], "utc": "2026-12-20T16:25:00Z", "bindings_sha256": self.digest}
        self.receipts = {
            "control": common | {"plane": "control", "observed": {
                "private_waf": True, "prevention": True, "synthetic_rule": True, "endpoint_nsg_enforced": True,
                "private_gateway": True, "private_backend": True, "response_buffering": False,
                "approved_private_endpoints": 2,
            }},
            "inside": common | {"plane": "inside", "observed": {
                "status": 200, "empty_synthetic_container": True, "direct_apim_timeout": True,
                "listener_dns": self.target["listener_ip"], "marker": "b" * 32,
                "block_marker": "c" * 32, "block_status": 403,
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
        self.denied = self.log | {
            "uri": self.proof_path + "?edge_proof=" + "c" * 32, "status": 403,
            "origin_status": None, "origin_routed": "-", "transaction_id": str(uuid4()),
        }
        self.firewall = {
            "resource_id": self.target["edge_id"], "policy_id": self.target["waf_id"], "rule_id": "DenySyntheticEdgeProbe",
            "action": "Blocked", "transaction_id": self.denied["transaction_id"], "utc": self.denied["utc"],
        }

    def test_inside_refuses_direct_access_and_requires_a_successful_waf_response(self):
        xml = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'
        expected_peer = "10.84.25.140"
        forwarding_request = str(uuid4())
        with (
            patch("verify_edge_lab.resolve", side_effect=[{"10.84.25.126"}, {"10.84.25.36"}]),
            patch("verify_edge_lab.direct_connection_times_out", return_value=True),
            patch("verify_edge_lab.request", side_effect=[
                (200, {"x-network-proof-request": self.request, "x-network-proof-forwarding": "matched"}, xml),
                (200, {"x-network-proof-request": forwarding_request, "x-network-proof-forwarding": "matched"}, xml),
                (403, {}, b""),
            ]) as send,
        ):
            observed = inside(self.target, expected_peer)
            self.assertEqual(observed["gateway_request"], self.request)
            self.assertEqual(observed["forwarding_control"]["gateway_request"], forwarding_request)
            self.assertEqual(observed["forwarding_peer"], expected_peer)
            self.assertEqual(send.call_args_list[1].kwargs["headers"][-3:], SYNTHETIC_FORWARDING_HEADERS)
            self.assertEqual(send.call_args.kwargs["headers"], (("x-enterprise-edge-proof", "deny-synthetic"),))
        with (
            patch("verify_edge_lab.resolve", side_effect=[{"10.84.25.126"}, {"10.84.25.36"}]),
            patch("verify_edge_lab.direct_connection_times_out", return_value=False),
            patch("verify_edge_lab.request") as send,
        ):
            with self.assertRaisesRegex(ValueError, "reach APIM directly"):
                inside(self.target, expected_peer)
            send.assert_not_called()
        with patch("verify_edge_lab.socket.create_connection", side_effect=ConnectionRefusedError):
            with self.assertRaises(ConnectionRefusedError):
                direct_connection_times_out(self.target["gateway_private_ip"])

    def test_exact_access_log_is_required(self):
        result = reconcile(self.manifest, self.digest, self.target, self.receipts,
                           [self.log, self.denied], [self.firewall])
        self.assertEqual(result["gateway_request"], self.request)
        self.assertEqual(result["edge_transaction_id"], self.log["transaction_id"])
        self.assertEqual(result["blocked_transaction_id"], self.denied["transaction_id"])
        self.assertTrue(result["waf_block_verified"])
        self.assertFalse(result["forwarding_rewrite_runtime_verified"])
        for field, value in (("tls", "TLSv1.0"), ("utc", "2026-12-20T16:20:00Z"), ("host", "other.example.com")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "exact HTTPS probe"):
                reconcile(self.manifest, self.digest, self.target, self.receipts,
                          [self.log | {field: value}, self.denied], [self.firewall])
        with self.assertRaisesRegex(ValueError, "one scoped WAF access record"):
            reconcile(self.manifest, self.digest, self.target, self.receipts, [self.log, self.log], [self.firewall])
        with self.assertRaisesRegex(ValueError, "pre-origin deny"):
            reconcile(self.manifest, self.digest, self.target, self.receipts,
                      [self.log, self.denied | {"origin_status": 403, "origin_routed": "10.84.25.36"}], [self.firewall])

    def test_rejects_wrong_firewall_rule_and_transaction(self):
        for field, value in (("rule_id", "another-rule"), ("action", "Matched"),
                             ("transaction_id", self.log["transaction_id"]), ("policy_id", "/unexpected/policy")):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "firewall record differs"):
                reconcile(self.manifest, self.digest, self.target, self.receipts,
                          [self.log, self.denied], [self.firewall | {field: value}])

    def test_requires_the_unconditional_rewrite_on_the_exact_employee_listener(self):
        listener = self.target["edge_id"] + "/httpListeners/employee-private"
        rewrite = self.target["edge_id"] + "/rewriteRuleSets/employee-forwarding"
        gateway_host = self.target["gateway_host"]
        backend = self.target["edge_id"] + "/backendHttpSettingsCollection/apim-https"
        pool = self.target["edge_id"] + "/backendAddressPools/regional-apim"
        probe = self.target["edge_id"] + "/probes/apim-status"
        control = {
            "backendHttpSettingsCollection": [{"id": backend, "properties": {
                "hostName": gateway_host, "sniName": gateway_host, "validateSNI": True,
                "validateCertChainAndExpiry": True, "port": 443, "protocol": "Https", "probe": {"id": probe},
            }}],
            "backendAddressPools": [{"id": pool, "properties": {"backendAddresses": [{"fqdn": gateway_host}]}}],
            "probes": [{"id": probe, "properties": {
                "host": gateway_host, "protocol": "Https", "path": "/status-0123456789abcdef",
                "match": {"statusCodes": ["200"]},
            }}],
            "requestRoutingRules": [{"properties": {
                "ruleType": "Basic",
                "httpListener": {"id": listener},
                "backendAddressPool": {"id": pool},
                "backendHttpSettings": {"id": backend},
                "rewriteRuleSet": {"id": rewrite},
            }}],
            "rewriteRuleSets": [{"id": rewrite, "properties": {"rewriteRules": [{
                "actionSet": {"requestHeaderConfigurations": [
                    {"headerName": "X-Forwarded-For", "headerValue": "{var_client_ip}"},
                    {"headerName": "X-Forwarded-Host", "headerValue": self.target["listener_host"]},
                    {"headerName": "X-Forwarded-Proto", "headerValue": "https"},
                ]}
            }]}}],
        }
        verify_employee_route(control, listener, self.target["listener_host"], gateway_host)
        wrong_route = deepcopy(control)
        wrong_route["requestRoutingRules"][0]["properties"]["rewriteRuleSet"]["id"] = rewrite + "-other"
        with self.assertRaisesRegex(ValueError, "forwarding header rewrite"):
            verify_employee_route(wrong_route, listener, self.target["listener_host"], gateway_host)
        wrong_value = deepcopy(control)
        rule = wrong_value["rewriteRuleSets"][0]["properties"]["rewriteRules"][0]
        headers = rule["actionSet"]["requestHeaderConfigurations"]
        headers[0]["headerValue"] = "{var_add_x_forwarded_for_proxy}"
        with self.assertRaisesRegex(ValueError, "forwarding header rewrite"):
            verify_employee_route(wrong_value, listener, self.target["listener_host"], gateway_host)
        headers[0]["headerValue"] = "{var_client_ip}"
        rule["conditions"] = [{"variable": "http_req_x_synthetic", "pattern": "true"}]
        with self.assertRaisesRegex(ValueError, "forwarding header rewrite"):
            verify_employee_route(wrong_value, listener, self.target["listener_host"], gateway_host)

        wrong_origin = deepcopy(control)
        wrong_origin["backendHttpSettingsCollection"][0]["properties"]["validateSNI"] = False
        with self.assertRaisesRegex(ValueError, "TLS origin and health probe"):
            verify_employee_route(wrong_origin, listener, self.target["listener_host"], gateway_host)

    def test_requires_apim_confirmation_before_collecting_any_positive_forwarding_receipt(self):
        xml = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'
        with (
            patch("verify_edge_lab.resolve", side_effect=[{"10.84.25.126"}, {"10.84.25.36"}]),
            patch("verify_edge_lab.direct_connection_times_out", return_value=True),
            patch("verify_edge_lab.request", return_value=(200, {"x-network-proof-request": self.request}, xml)) as send,
        ):
            with self.assertRaisesRegex(ValueError, "APIM did not confirm"):
                inside(self.target, "10.84.25.140")
            send.assert_called_once()

    def test_forwarding_proof_requires_independent_waf_peers_and_request_ids(self):
        self.receipts["control"]["observed"]["forwarding_rewrite_configured"] = True
        synthetic_marker = "d" * 32
        peer = "10.84.25.140"
        synthetic_request = str(uuid4())
        self.receipts["inside"]["observed"].update(forwarding_peer=peer, forwarding_control={
            "marker": synthetic_marker, "status": 200, "empty_synthetic_container": True,
            "gateway_request": synthetic_request,
        })
        clean = self.log | {"client_ip": peer}
        synthetic = clean | {"uri": self.proof_path + "?edge_proof=" + synthetic_marker,
                             "transaction_id": str(uuid4())}
        result = reconcile(self.manifest, self.digest, self.target, self.receipts,
                           [clean, self.denied, synthetic], [self.firewall])
        self.assertTrue(result["forwarding_rewrite_runtime_verified"])
        self.assertEqual(result["forwarding_control_gateway_request"], synthetic_request)
        self.assertNotIn("forwarding_peer", result)
        for field, value in (("client_ip", "10.84.25.141"), ("transaction_id", clean["transaction_id"]),
                             ("origin_status", 502)):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "independent WAF peer"):
                reconcile(self.manifest, self.digest, self.target, self.receipts,
                          [clean, self.denied, synthetic | {field: value}], [self.firewall])
        with self.assertRaisesRegex(ValueError, "one scoped WAF access record"):
            reconcile(self.manifest, self.digest, self.target, self.receipts, [clean, self.denied], [self.firewall])
