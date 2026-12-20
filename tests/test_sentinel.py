import copy
import json
from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import verify_sentinel as sentinel


class SentinelTest(unittest.TestCase):
    def setUp(self):
        self.alert_id = str(uuid4())
        self.decision = {key: str(uuid4()) for key in ("request", "tenant", "principal", "client")}
        self.decision.update(gateway="eg-0123456789ab-apim", revision="f" * 16)
        values = {
            "RequestId": [self.decision["request"]], "ClientId": [self.decision["client"]],
            "Gateway": [self.decision["gateway"]], "PolicyRevision": [self.decision["revision"]],
            "ToolClass": ["unapproved"], "Denials": ["1"],
        }
        self.alert = {
            "SystemAlertId": self.alert_id, "ProductName": "Azure Sentinel",
            "ExtendedProperties": json.dumps({"Custom Details": json.dumps(values)}),
            "Entities": json.dumps([{"Type": "account", "AadTenantId": self.decision["tenant"],
                                     "AadUserId": self.decision["principal"]}]),
        }

    def test_matches_incident_linked_alert_and_account(self):
        self.assertEqual(sentinel.verify_alert([self.alert], {self.alert_id}, self.decision), self.alert)

    def test_rejects_unlinked_duplicate_or_different_request(self):
        for rows, ids, decision in (
            ([self.alert], {str(uuid4())}, self.decision),
            ([self.alert, self.alert], {self.alert_id}, self.decision),
            ([self.alert], {self.alert_id}, self.decision | {"request": str(uuid4())}),
        ):
            with self.subTest(rows=len(rows), ids=ids, request=decision["request"]), self.assertRaises(ValueError):
                sentinel.verify_alert(rows, ids, decision)

    def test_requires_account_and_sentinel_source(self):
        for change in ("wrong account", "wrong source"):
            row = copy.deepcopy(self.alert)
            if change == "wrong account":
                row["Entities"] = row["Entities"].replace(self.decision["principal"], str(uuid4()))
            else:
                row["ProductName"] = "Microsoft Defender for Endpoint"
            with self.subTest(change=change), self.assertRaises(ValueError):
                sentinel.verify_alert([row], {self.alert_id}, self.decision)
