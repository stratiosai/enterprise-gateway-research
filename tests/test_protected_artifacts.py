from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_artifacts as artifacts


class ArtifactTest(unittest.TestCase):
    def setUp(self):
        self.vault = "https://eg-123456789abc-kv.vault.azure.net"
        self.version = "a" * 32
        self.expiry = 1797730000

    def test_secret_write_binds_version_and_expiry_without_redirect(self):
        session = Mock()
        session.put.return_value = Mock(status_code=200)
        session.put.return_value.json.return_value = {
            "id": f"{self.vault}/secrets/catalog-client/{self.version}",
            "attributes": {"exp": self.expiry},
        }
        result = artifacts.store_secret(session, "test-token", self.vault, "catalog-client",
                                        "test-value", self.expiry)
        self.assertEqual(result, self.version)
        self.assertEqual(session.put.call_args.kwargs["json"]["attributes"], {"exp": self.expiry})
        self.assertFalse(session.put.call_args.kwargs["allow_redirects"])

    def test_secret_version_cannot_come_from_another_vault(self):
        session = Mock()
        session.put.return_value = Mock(status_code=200)
        session.put.return_value.json.return_value = {
            "id": f"https://unrelated.vault.azure.net/secrets/catalog-client/{self.version}",
            "attributes": {"exp": self.expiry},
        }
        with self.assertRaisesRegex(ValueError, "wrong URI"):
            artifacts.store_secret(session, "test-token", self.vault, "catalog-client", "test-value", self.expiry)

    def test_push_never_opens_docker_if_credential_server_mismatches(self):
        with (
            patch.object(artifacts, "az", return_value={"loginServer": "unrelated.azurecr.io"}),
            patch.object(artifacts, "command") as docker,
        ):
            with self.assertRaisesRegex(ValueError, "token does not match"):
                artifacts.publish_image({}, "test", "test.azurecr.io", "test.azurecr.io/protected-read:lab")
            docker.assert_not_called()
