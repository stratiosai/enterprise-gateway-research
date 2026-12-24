from datetime import timedelta
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from lifecycle_replay import request
from scenario import utc
from services.catalog_mcp.vendor import CONTRACT, CONTRACT_REVISION, RECORD_ID, RECORD_TOOL, create_app
from types import SimpleNamespace
from vendor_replay import prepare


class VendorEntitlementsTest(unittest.TestCase):
    def test_two_user_source_parity_revocation_and_app_only_boundary(self):
        args = SimpleNamespace(run="eg-123456789abc", expires_at=(utc() + timedelta(minutes=4)).isoformat())
        approved, ((name, execute),) = prepare(args)
        self.assertEqual(name, "vendor-entitlements.json")
        self.assertEqual(approved["permission_model"], "consented_delegation")
        with TemporaryDirectory() as directory:
            receipt = execute(Path(directory))
        self.assertEqual(receipt["per_user"], {"A": {"direct_http": 200, "adapter_http": 200},
                                               "B": {"direct_http": 403, "adapter_http": 403}})
        self.assertEqual(receipt["direct_after_source_revocation_http"], 403)
        self.assertEqual(receipt["adapter_after_source_revocation_http"], 403)
        self.assertEqual(receipt["adapter_consent_withdrawn_http"], 403)
        self.assertEqual(receipt["app_only_sensitive_http"], 403)
        self.assertEqual(receipt["app_only_health_http"], 200)
        self.assertEqual(receipt["sensitive_source_calls_after_refusal"], 0)
        self.assertEqual(receipt["schema_drift_http"], 503)
        self.assertEqual(receipt["revision_drift_http"], 503)
        self.assertEqual(receipt["revision_changed_after_discovery_http"], 503)
        self.assertEqual(receipt["unknown_tool_http"], 403)
        self.assertFalse(receipt["vendor_acl_verified"])

    def test_no_vendor_call_when_exchange_repeats_assertion_or_consent_is_unknown(self):
        verify = Mock(return_value=("subject", "original-assertion", "caller"))
        consent = Mock(side_effect=[None, True])
        exchange = Mock(return_value="original-assertion")
        read = Mock()
        discover = Mock(return_value=(CONTRACT_REVISION, [{
            "request_id": 1, "cursor": None,
            "response": {"jsonrpc": "2.0", "id": 1, "result": {"tools": CONTRACT["tools"]}},
        }]))
        app = create_app(verify, Mock(), consent, exchange, read, Mock(), discover=discover)
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": RECORD_TOOL, "arguments": {"record_id": RECORD_ID}}}
        self.assertEqual(request(app, "/mcp", "original-assertion", payload=call), (403, None))
        self.assertEqual(request(app, "/mcp", "original-assertion", payload=call), (503, None))
        exchange.assert_called_once_with("original-assertion")
        read.assert_not_called()
        discover.assert_called_once_with()
