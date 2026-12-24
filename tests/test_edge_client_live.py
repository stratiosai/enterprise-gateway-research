import unittest
from unittest.mock import patch

from edge_client_live import trusted_host_key
from private_edge_probe_worker import probe


class PrivateEdgeClientTest(unittest.TestCase):
    def test_binds_boot_host_key_to_the_run(self):
        run = "eg-123456789abc"
        key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAoY"
        matched = f"LABHOSTKEY {run} {key} fixture\r\n"
        self.assertEqual(trusted_host_key(matched + matched, run), key)
        with self.assertRaisesRegex(ValueError, "one stable SSH host key"):
            trusted_host_key(matched + f"LABHOSTKEY {run} ssh-ed25519 AAAAOTHER\n", run)
        with self.assertRaisesRegex(ValueError, "one stable SSH host key"):
            trusted_host_key(matched, "eg-deadbeef1234")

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
