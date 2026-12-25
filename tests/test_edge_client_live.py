import unittest
from unittest.mock import MagicMock, patch
from urllib.parse import urlsplit
from uuid import uuid4

from edge_client_live import read_serial_log, trusted_host_key
from private_edge_probe_worker import failure_detail, perimeter, preflight, probe


class PrivateEdgeClientTest(unittest.TestCase):
    def test_dependency_preflight_stops_at_first_failure_and_keeps_prior_receipt(self):
        target = urlsplit("https://employee.test/transport/mcp")
        calls = []

        def connect(_target, _timeout):
            connection = MagicMock()
            connection.request.side_effect = lambda _method, path, headers: calls.append(
                (path, headers["X-Lab-Transport-Preflight"]))
            result = connection.getresponse.return_value.__enter__.return_value
            result.status = 204 if not calls else 502
            result.headers.get_all.return_value = [str(uuid4())]
            return connection

        receipt = preflight({"token": "fixture-secret"}, target, connect)
        self.assertFalse(receipt["preflight_passed"])
        self.assertEqual([row["phase"] for row in receipt["preflight"]], ["caller", "identity"])
        self.assertEqual([row["status"] for row in receipt["preflight"]], [204, 502])
        self.assertEqual([path for path, _ in calls], [
            "/transport/mcp?edge_preflight=" + row["marker"] for row in receipt["preflight"]])
        self.assertNotIn("fixture-secret", repr(receipt))
    def test_stream_failure_reports_a_fixed_label_and_hides_arbitrary_details(self):
        self.assertEqual(failure_detail(ValueError("expected HTTP 200 with an SSE response")),
                         "successful SSE response was missing")
        self.assertEqual(failure_detail(ValueError("payload with unapproved detail")), "ValueError")

    def test_binds_boot_host_key_to_the_run(self):
        run = "eg-123456789abc"
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAoY"
        matched = f"LABHOSTKEY {run} {key} fixture\r\n"
        self.assertEqual(trusted_host_key(matched + matched, run), key)
        with self.assertRaisesRegex(ValueError, "one stable SSH host key"):
            trusted_host_key(matched + f"LABHOSTKEY {run} ssh-ed25519 AAAAOTHER\n", run)
        with self.assertRaisesRegex(ValueError, "one stable SSH host key"):
            trusted_host_key(matched, "eg-deadbeef1234")

    @patch("edge_client_live.requests.get")
    def test_accepts_ascii_marker_in_an_azure_serial_log_with_invalid_utf8(self, get):
        run = "eg-123456789abc"
        uri = "https://managed-boot.z28.blob.storage.azure.net/log/vm.serialconsole.log?sig=fixture"
        response = get.return_value.__enter__.return_value
        response.status_code = 200
        response.iter_content.return_value = [
            b"console startup \xe2\n",
            f"LABHOSTKEY {run} ssh-ed25519 AAAAKEY fixture\r\n".encode(),
        ]
        self.assertEqual(trusted_host_key(read_serial_log(uri), run), "ssh-ed25519 AAAAKEY")
        self.assertFalse(get.call_args.kwargs["allow_redirects"])
        get.reset_mock()
        with self.assertRaisesRegex(ValueError, "unexpected serial diagnostics URL"):
            read_serial_log("https://other.example/vm.serialconsole.log?sig=fixture")
        get.assert_not_called()

    def test_rejects_resolver_substitution_and_direct_apim_access(self):
        packet = {"url": "https://employee.test/transport/mcp", "listener_ipv4": "10.40.1.4", "apim_ipv4": "10.40.2.4"}
        with patch("private_edge_probe_worker.socket.getaddrinfo", return_value=[(None, None, None, None, ("10.40.2.4", 443))]):
            with self.assertRaisesRegex(ValueError, "employee DNS"):
                probe(packet)
        with (patch("private_edge_probe_worker.socket.getaddrinfo", return_value=[(None, None, None, None, ("10.40.1.4", 443))]),
              patch("private_edge_probe_worker.socket.create_connection") as connect):
            with self.assertRaisesRegex(ValueError, "private APIM bypass"):
                probe(packet)
            connect.assert_called_once_with(("10.40.2.4", 443), timeout=5)

    def test_distinguishes_forwarding_controls_from_the_blocked_request(self):
        target = urlsplit("https://employee.test")
        requests = []
        first, rewritten = str(uuid4()), str(uuid4())
        body = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'

        def connect(_target, _timeout):
            connection = MagicMock()
            connection.request.side_effect = lambda _method, _path, headers: requests.append(headers)
            def response():
                item = MagicMock()
                if len(requests) == 3:
                    item.status, item.headers = 403, {}
                    item.read.return_value = b"blocked"
                else:
                    item.status = 200
                    item.headers = {"x-network-proof-forwarding": "matched",
                                    "x-network-proof-request": first if len(requests) == 1 else rewritten}
                    item.read.return_value = body
                return item
            connection.getresponse.return_value.__enter__.side_effect = response
            return connection

        result = perimeter({"run": "eg-123456789abc", "path": "/network-proof/probe",
                            "client_ipv4": "10.40.1.5", "listener_ipv4": "10.40.2.4"}, target, connect)
        self.assertEqual(result["gateway_request"], first)
        self.assertEqual(result["forwarding_control"]["gateway_request"], rewritten)
        self.assertEqual(result["block_status"], 403)
        self.assertNotIn("X-Forwarded-For", requests[0])
        self.assertIn("X-Forwarded-For", requests[1])
        self.assertEqual(requests[2], {"x-enterprise-edge-proof": "deny-synthetic"})

    def test_forwarding_mismatch_reports_only_the_three_comparison_bits(self):
        target = urlsplit("https://employee.test")
        connect = MagicMock()
        response = connect.return_value.getresponse.return_value.__enter__.return_value
        response.status = 200
        response.read.return_value = b"synthetic"
        packet = {"client_ipv4": "10.40.1.5", "path": "/network-proof/probe"}
        response.headers = {"x-network-proof-forwarding-checks": "101"}
        with self.assertRaisesRegex(ValueError, "^forwarding checks 101$"):
            perimeter(packet, target, connect)
        response.headers = {"x-network-proof-forwarding-checks": "unapproved content"}
        with self.assertRaisesRegex(ValueError, "^forwarding or synthetic read$"):
            perimeter(packet, target, connect)
