import json
from pathlib import Path
import sys
import unittest
from datetime import datetime
from unittest.mock import Mock
from uuid import uuid4

from azure.core import MatchConditions
from azure.core.exceptions import ResourceModifiedError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import suspend
from services.shared.suspension import suspension_check, validate


class Row(dict):
    def __init__(self, rules, tag):
        super().__init__(Rules=json.dumps(rules))
        self.metadata = {"etag": tag}


class SuspensionControlTest(unittest.TestCase):
    def test_competing_write_cannot_reinstate_access(self):
        client = Mock()
        subject = str(uuid4())
        client.get_entity.return_value = Row({"server": ["catalog"], "subject": [subject], "tool": []}, "exact")
        client.update_entity.side_effect = ResourceModifiedError("stale")
        with self.assertRaises(ResourceModifiedError):
            suspend.change(client, "eg-123456789abc", "release",
                           kind="subject", value=subject, expected="exact")
        self.assertIs(client.update_entity.call_args.kwargs["match_condition"], MatchConditions.IfNotModified)
        self.assertEqual(client.update_entity.call_args.kwargs["etag"], "exact")
        proposed = json.loads(client.update_entity.call_args.args[0]["Rules"])
        self.assertEqual(proposed, {"server": ["catalog"], "subject": [], "tool": [], "client": []})

    def test_client_and_server_scopes_preserve_unrelated_access(self):
        client = Mock()
        oauth_client, control, user = (str(uuid4()) for _ in range(3))
        client.get_entity.return_value = Row(
            {"server": ["catalog"], "subject": [], "tool": [], "client": [oauth_client]}, "exact")
        federated = suspension_check(client, "eg-123456789abc", server="federation")
        catalog = suspension_check(client, "eg-123456789abc")
        self.assertTrue(federated(user, "hf_repo_info", oauth_client=oauth_client))
        self.assertFalse(federated(user, "hf_repo_info", oauth_client=control))
        self.assertTrue(catalog(user, "read_record", oauth_client=control))
        client.get_entity.return_value = Row({"server": [], "subject": [], "tool": []}, "old")
        self.assertFalse(federated(user, "hf_repo_info", oauth_client=oauth_client))

    def test_refuses_unreviewed_release(self):
        client = Mock()
        client.get_entity.return_value = Row({"server": ["catalog"], "subject": [], "tool": []}, "exact")
        with self.assertRaisesRegex(ValueError, "exact reviewed ETag"):
            suspend.change(client, "eg-123456789abc", "release", kind="server", value="catalog", expected="*")
        client.update_entity.assert_not_called()
        with self.assertRaises(ValueError):
            validate({"server": [], "subject": ["bad"], "tool": []})

    def test_actual_client_transition_carries_control_decision_time(self):
        client = Mock()
        target = str(uuid4())
        rules = {"server": [], "subject": [], "tool": [], "client": []}
        client.get_entity.side_effect = [Row(rules, "prior"), Row(rules | {"client": [target]}, "next")]
        receipt = suspend.change(client, "eg-123456789abc", "block", kind="client", value=target, expected="prior")
        decided = datetime.fromisoformat(receipt["decision_utc"])
        self.assertEqual(client.update_entity.call_args.args[0]["ChangedUtc"], decided)
        self.assertLessEqual(decided, datetime.fromisoformat(receipt["readback_utc"]))
        self.assertEqual((receipt["previous_etag"], receipt["etag"], receipt["target"]), ("prior", "next", target))
