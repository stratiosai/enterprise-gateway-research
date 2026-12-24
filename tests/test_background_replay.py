from datetime import timedelta
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from background_replay import prepare
from scenario import utc


class BackgroundReplayTest(unittest.TestCase):
    def test_approved_workload_scope_budget_and_records_denial(self):
        args = SimpleNamespace(run="eg-123456789abc", expires_at=(utc() + timedelta(minutes=4)).isoformat())
        approved, ((name, execute),) = prepare(args)
        self.assertEqual(name, "workload-identity.json")
        with TemporaryDirectory() as directory:
            receipt = execute(Path(directory))
        self.assertEqual(receipt["fixture_sponsor"], approved["sponsor"])
        self.assertEqual(receipt["role"], approved["role"])
        self.assertEqual(receipt["allowed_tool"], approved["allowed_tool"])
        self.assertEqual(receipt["grant_expires_at"], approved["expires_at"])
        self.assertEqual(receipt["completed_background_actions"], approved["invocation_budget"])
        self.assertEqual(receipt["last_slot_concurrent_http"], [200, 429])
        self.assertEqual(receipt["workload_http"], 200)
        self.assertEqual(receipt["revoked_still_valid_http"], 403)
        self.assertEqual(receipt["expired_grant_http"], 403)
        self.assertEqual(receipt["prohibited_tool_http"], 403)
        self.assertEqual(receipt["direct_user_records_http"], 401)
        self.assertEqual(receipt["user_records_released"], 0)
        self.assertFalse(receipt["token_exchange_performed"])
        self.assertFalse(receipt["vendor_acl_verified"])
