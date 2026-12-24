from base64 import urlsafe_b64encode
from datetime import timedelta
from hashlib import sha1
from unittest import TestCase

from issue_edge_lab_certificate import bind_subnet, issue
from scenario import rg_scope, utc


class EdgeCertificateTest(TestCase):
    def setUp(self):
        self.manifest = {"run": "eg-123456789abc", "subscription_id": "22222222-2222-4222-8222-222222222222"}
        self.vault_name = "eg123456789abcedge"
        self.vault_id = f"{rg_scope(self.manifest)}/providers/Microsoft.KeyVault/vaults/{self.vault_name}"
        self.base = f"https://{self.vault_name}.vault.azure.net"
        self.target = {"hostname": "eg-123456789abc.employee.test", "certificate_secret_id": self.base + "/secrets/employee"}

    def test_issues_and_binds_only_the_public_certificate(self):
        certificate = b"fixture certificate bytes"
        thumb = sha1(certificate, usedforsecurity=False).hexdigest()
        version = "a" * 32

        def fetch(manifest, *args):
            if args[:2] == ("keyvault", "show"):
                return {"id": self.vault_id, "properties": {"enableRbacAuthorization": True}}
            if args[:3] == ("keyvault", "certificate", "create"):
                self.assertNotIn("-----BEGIN", args[-1])
                return {"status": "completed"}
            if args[:3] == ("keyvault", "certificate", "show"):
                return {"id": f"{self.base}/certificates/employee/{version}",
                        "sid": f"{self.target['certificate_secret_id']}/{version}",
                        "policy": {"x509CertificateProperties": {"subjectAlternativeNames": {"dnsNames": [self.target["hostname"]]}}},
                        "attributes": {"enabled": True, "expires": (utc() + timedelta(days=28)).isoformat()},
                        "cer": urlsafe_b64encode(certificate).decode(), "x509ThumbprintHex": thumb}
            self.fail(f"unexpected Azure call {args}")

        result = issue(self.manifest, self.target, fetch)
        self.assertTrue(result["certificate_issued"])
        self.assertEqual(result["certificate_thumbprint_sha1"], thumb.upper())
        self.assertIn("BEGIN CERTIFICATE", result["public_certificate_pem"])

    def test_subnet_binding_rejects_an_unrelated_vault_rule(self):
        def fetch(manifest, *args):
            if args[:4] == ("network", "vnet", "subnet", "show"):
                return {"id": args[-1], "serviceEndpoints": [{"service": "Microsoft.KeyVault"}],
                        "delegations": [{"serviceName": "Microsoft.Network/applicationGateways"}]}
            if args[:2] == ("keyvault", "show"):
                return {"id": self.vault_id, "properties": {"networkAcls": {"defaultAction": "Deny",
                        "bypass": "AzureServices", "virtualNetworkRules": [{"id": "different-subnet"}]}}}
            self.fail(f"unexpected Azure mutation {args}")

        with self.assertRaisesRegex(ValueError, "unrelated subnet"):
            bind_subnet(self.manifest, self.target, fetch)
