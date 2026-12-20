from datetime import datetime, timedelta, timezone
import importlib.util
import json
from pathlib import Path
import sys
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
spec = importlib.util.spec_from_file_location("network_guest_probe", ROOT / "infra/lab/network/private_probe.py")
guest = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guest)

from verify_network_lab import binding, private, public, reconcile, serial_receipt

RUN = "eg-123456789abc"
SUB = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
REQUEST = "dddddddd-dddd-dddd-dddd-dddddddddddd"
GROUP = f"/subscriptions/{SUB}/resourcegroups/rg-{RUN}/providers/"


class NetworkLabTest(TestCase):
    def setUp(self):
        self.manifest = {"run": RUN, "subscription_id": SUB, "expires_at": "2026-12-20T04:00:00Z"}
        self.outputs = {
            "private_only": True, "gateway_id": GROUP + f"microsoft.apimanagement/service/{RUN}-network-apim",
            "gateway_host": f"{RUN}-network-apim.azure-api.net",
            "gateway_endpoint_id": GROUP + f"microsoft.network/privateendpoints/{RUN}-gateway-private",
            "storage_id": GROUP + "microsoft.storage/storageaccounts/eg123456789abcnet",
            "storage_endpoint_id": GROUP + f"microsoft.network/privateendpoints/{RUN}-storage-private",
            "storage_host": "eg123456789abcnet.blob.core.windows.net",
            "integration_id": GROUP + f"microsoft.network/virtualnetworks/{RUN}-network/subnets/apim-integration",
            "client_subnet_id": GROUP + f"microsoft.network/virtualnetworks/{RUN}-network/subnets/private-test-clients",
            "probe_path": "/network-proof/probe", "gateway_private_ip": "10.84.25.36", "storage_private_ip": "10.84.25.37",
        }
        self.target = binding(self.manifest, self.outputs)

    def test_binding_rejects_wrong_backend_scope_and_public_ip(self):
        with self.assertRaisesRegex(ValueError, "private-only route"):
            binding(self.manifest, self.outputs | {"storage_id": "/wrong/subscription"})
        with self.assertRaisesRegex(ValueError, "two distinct lab private"):
            binding(self.manifest, self.outputs | {"gateway_private_ip": "8.8.8.8"})

    def test_private_success_needs_exact_dns_and_response(self):
        payload = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'
        with patch("verify_network_lab.resolve", side_effect=[{"10.84.25.36"}, {"10.84.25.37"}]),                 patch("verify_network_lab.request", return_value=(200, {"x-network-proof-request": REQUEST}, payload)):
            self.assertEqual(private(self.target)["gateway_request"], REQUEST)
        with patch("verify_network_lab.resolve", return_value={"8.8.8.8"}),                 patch("verify_network_lab.request") as send:
            with self.assertRaisesRegex(ValueError, "DNS did not return"):
                private(self.target)
            send.assert_not_called()

    def test_public_403_must_be_the_network_denial(self):
        with patch("verify_network_lab.resolve", return_value={"8.8.8.8"}),                 patch("verify_network_lab.request", return_value=(403, {}, b"Public network access is disabled.")):
            self.assertTrue(public(self.target)["public_network_denial"])
        with patch("verify_network_lab.resolve", return_value={"8.8.8.8"}),                 patch("verify_network_lab.request", return_value=(403, {}, b"Missing permission")):
            with self.assertRaisesRegex(ValueError, "public-network-disabled"):
                public(self.target)

    def test_reconcile_disallows_mixing_output_bindings(self):
        binding_hash = "a" * 64
        receipts = {
            "control": {"sku": "StandardV2", "capacity": 1, "private_gateway": True, "private_backend": True,
                        "approved_private_endpoints": 2},
            "private": {"status": 200, "gateway_dns": "10.84.25.36", "storage_dns": "10.84.25.37",
                        "empty_synthetic_container": True, "gateway_request": REQUEST},
            "public": {"status": 403, "public_network_denial": True, "public_dns": ["8.8.8.8"]},
        }
        entries = {name: {"run": RUN, "plane": name, "bindings_sha256": binding_hash, "observed": value,
                          "utc": "2026-12-20T03:30:00Z"} for name, value in receipts.items()}
        self.assertEqual(reconcile(self.manifest, binding_hash, self.target, entries)["control"]["capacity"], 1)
        entries["private"]["bindings_sha256"] = "b" * 64
        with self.assertRaisesRegex(ValueError, "same leased snapshot"):
            reconcile(self.manifest, binding_hash, self.target, entries)

    def test_vm_receipt_requires_same_nonce_and_fresh_run(self):
        now = datetime.now(timezone.utc)
        manifest = self.manifest | {"expires_at": (now + timedelta(minutes=10)).isoformat()}
        started = (now - timedelta(minutes=1)).isoformat()
        expected = {"nonce": "7" * 32}
        data = {"run": RUN, "nonce": expected["nonce"], "utc": now.isoformat(),
                "observed": {"status": 200, "empty_synthetic_container": True, "gateway_request": REQUEST,
                             "gateway_dns": self.target["gateway_private_ip"],
                             "storage_dns": self.target["storage_private_ip"]}}
        log = "boot message\nNETWORK_PROOF_V1 " + json.dumps(data) + "\n"
        self.assertEqual(serial_receipt(log, manifest, self.target, expected, started), data["observed"])
        with self.assertRaisesRegex(ValueError, "repeated VM probe"):
            serial_receipt(log + log, manifest, self.target, expected, started)
        with self.assertRaisesRegex(ValueError, "nonce and lease"):
            serial_receipt(log, manifest, self.target, {"nonce": "8" * 32}, started)
        self.assertIsNone(serial_receipt("boot only", manifest, self.target, expected, started))

    def test_guest_checks_private_dns_and_checks_storage_response(self):
        payload = b'<EnumerationResults ContainerName="synthetic"><Blobs /></EnumerationResults>'
        with patch.object(guest, "lookup", side_effect=[{"10.84.25.36"}, {"10.84.25.37"}]), \
                patch.object(guest, "request", return_value=(200, REQUEST, payload)) as send:
            self.assertEqual(guest.measure(self.target)["gateway_request"], REQUEST)
            send.assert_called_once_with(self.target["gateway_host"], "10.84.25.36", "/network-proof/probe")
        with patch.object(guest, "lookup", return_value={"10.84.25.37"}), patch.object(guest, "request") as send:
            with self.assertRaisesRegex(ValueError, "DNS did not match"):
                guest.measure(self.target)
            send.assert_not_called()
