import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

from azure.core import MatchConditions
from azure.core.exceptions import ResourceModifiedError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import suspend
from services.shared.suspension import validate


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
        self.assertEqual(proposed, {"server": ["catalog"], "subject": [], "tool": []})

    def test_refuses_unreviewed_release(self):
        client = Mock()
        client.get_entity.return_value = Row({"server": ["catalog"], "subject": [], "tool": []}, "exact")
        with self.assertRaisesRegex(ValueError, "exact reviewed ETag"):
            suspend.change(client, "eg-123456789abc", "release", kind="server", value="catalog", expected="*")
        client.update_entity.assert_not_called()
        with self.assertRaises(ValueError):
            validate({"server": [], "subject": ["bad"], "tool": []})
