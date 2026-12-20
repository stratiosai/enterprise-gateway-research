from unittest import TestCase
from unittest.mock import patch

from verify_network_lab import binding, private, public, reconcile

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
