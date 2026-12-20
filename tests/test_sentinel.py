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

    def test_defender_reads_exact_objects_and_requires_the_original_alert_and_account(self):
        incident_id, alert_id = "1842", "sn-evidence_123"
        binding = {"subscription_id": str(uuid4())}
        account = {"azureAdUserId": self.decision["principal"], "tenantId": self.decision["tenant"]}
        alert = {"id": alert_id, "incidentId": incident_id, "tenantId": self.decision["tenant"],
                 "serviceSource": "microsoftSentinel", "providerAlertId": self.alert_id,
                 "evidence": [{"@odata.type": "#microsoft.graph.security.userEvidence", "userAccount": account}]}
        incident = {"id": incident_id}
        reads = []

        def graph(*args):
            self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
            self.assertEqual(args[5:], ("--subscription", binding["subscription_id"],
                                        "--headers", "Prefer=include-unknown-enum-members"))
            reads.append(args[4])
            return alert if "/alerts_v2/" in args[4] else incident

        def verify():
            return sentinel.verify_defender(binding, incident_id, alert_id, self.alert_id, self.decision, graph)

        self.assertTrue(verify()["provider_alert_matches"])
        self.assertEqual(reads, [f"{sentinel.GRAPH}/security/alerts_v2/{alert_id}",
                                 f"{sentinel.GRAPH}/security/incidents/{incident_id}"])
        for key, replacement in (
            ("providerAlertId", str(uuid4())), ("incidentId", "1843"), ("tenantId", str(uuid4())),
            ("serviceSource", "microsoftDefenderForEndpoint"), ("evidence", []),
            ("evidence", alert["evidence"] * 2),
        ):
            previous = alert[key]
            with self.subTest(key=key), self.assertRaises(ValueError):
                alert[key] = replacement
                verify()
            alert[key] = previous
        account["tenantId"] = str(uuid4())
        with self.assertRaises(ValueError):
            verify()
        account["tenantId"] = self.decision["tenant"]
        incident["redirectIncidentId"] = "1843"
        with self.assertRaises(ValueError):
            verify()
