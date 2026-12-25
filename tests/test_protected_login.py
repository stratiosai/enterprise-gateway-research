from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_login


class ProtectedLoginTest(unittest.TestCase):
    config = {
        "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "catalog_app_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        "records_app_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "public_client_id": "dddddddd-dddd-dddd-dddd-dddddddddddd",
        "subjects": {
            "A": "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
            "B": "ffffffff-ffff-ffff-ffff-ffffffffffff",
        },
    }

    @patch("protected_login.DelegatedTokens")
    def test_verified_catalog_identity_must_match_subject(self, validator):
        factory = Mock()
        factory.return_value.acquire_token_interactive.return_value = {"access_token": "delegated-test"}
        validator.return_value.verify.return_value = (self.config["subjects"]["A"], "delegated-test")
        self.assertEqual(protected_login.sign_in(self.config, "A", client_factory=factory), "delegated-test")
        factory.return_value.acquire_token_interactive.assert_called_once_with(
            scopes=[f"api://{self.config['catalog_app_id']}/Catalog.Invoke"],
            prompt="select_account", timeout=180,
        )
        with self.assertRaisesRegex(ValueError, "did not match"):
            protected_login.sign_in(self.config, "B", client_factory=factory)

    @patch("protected_login.DelegatedTokens")
    def test_preflight_token_is_revalidated_for_transport_and_exact_subject(self, validator):
        config = {**self.config, "transport_app_id": self.config["records_app_id"]}
        validator.return_value.verify.return_value = (config["subjects"]["A"], "delegated-test")
        self.assertEqual(
            protected_login.verify_subject(config, "A", "delegated-test", transport=True),
            "delegated-test",
        )
        validator.assert_called_once_with(
            config["tenant_id"], config["transport_app_id"], config["public_client_id"],
            "Transport.Probe", role="Lab.Caller",
        )
        validator.return_value.verify.assert_called_once_with("Bearer delegated-test")
        with self.assertRaisesRegex(ValueError, "did not match"):
            protected_login.verify_subject(config, "B", "delegated-test", transport=True)

    def test_failed_interactive_sign_in_does_not_return_token(self):
        factory = Mock()
        factory.return_value.acquire_token_interactive.return_value = {"error": "interaction_required"}
        with self.assertRaisesRegex(RuntimeError, "did not issue"):
            protected_login.sign_in(self.config, "A", client_factory=factory)
