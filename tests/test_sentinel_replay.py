from datetime import timedelta
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import sentinel_replay as replay
from sentinel_fixture import resource_ids, scope


class SentinelReplayTest(unittest.TestCase):
    def setUp(self):
        self.case = str(uuid4())

    def alert(self, kind="synthetic_signal"):
        return {"ProductName": "Azure Sentinel",
                "ExtendedProperties": json.dumps({"Custom Details": json.dumps({
                    "LabCase": [self.case], "CaseKind": [kind],
                })})}

    def test_verifies_one_exact_synthetic_alert(self):
        expected = self.alert()
        self.assertEqual(replay.alert_record([expected], self.case), expected)
        with self.assertRaises(replay.Pending):
            replay.alert_record([expected], str(uuid4()))

    def test_control_or_duplicate_alert_fails(self):
        with self.assertRaisesRegex(ValueError, "negative control"):
            replay.alert_record([self.alert("negative_control")], self.case)
        with self.assertRaisesRegex(ValueError, "duplicate alerts"):
            replay.alert_record([self.alert(), self.alert()], self.case)

    def test_incident_and_workspace_alert_share_exact_rule_and_alert(self):
        binding = {"run": "eg-123456789abc", "subscription_id": str(uuid4())}
        rule = resource_ids(binding)["azapi_resource.disabled_rule"]
        workspace = scope(binding)
        incident, alert_id, customer = (str(uuid4()) for _ in range(3))
        start = replay.utc()
        alert = self.alert() | {"SystemAlertId": alert_id, "TimeGenerated": start.isoformat()}

        def read(_binding, *args):
            if args[:3] == ("rest", "--method", "get") and "workspaces/" in args[4] and "/incidents?" not in args[4]:
                return {"id": workspace, "properties": {"customerId": customer}}
            if args[:3] == ("rest", "--method", "post"):
                self.assertIn(f"/incidents/{incident}/alerts?", args[4])
                return {"value": [{"name": alert_id, "properties": {
                    "systemAlertId": alert_id, "alertDisplayName": f"Disposable configuration proof | {binding['run']}",
                    "productName": "Azure Sentinel", "timeGenerated": start.isoformat(),
                    "additionalData": {"Search Query Results Overall Count": "1"},
                }}]}
            if args[:3] == ("rest", "--method", "get"):
                return {"value": [{"id": f"{workspace}/providers/Microsoft.SecurityInsights/incidents/{incident}",
                                   "name": incident,
                                   "properties": {"relatedAnalyticRuleIds": [rule], "incidentNumber": 1}}]}
            self.assertIn(customer, args)
            return [alert]

        result = replay.observe(binding, self.case, start, rule, start + timedelta(minutes=1), fetch=read)
        self.assertEqual((result["incident_id"], result["alert_id"]), (incident, alert_id))
        self.assertEqual((result["positive_matches"], result["negative_matches"]), (1, 0))
        self.assertEqual(result["workspace_alert_state"], "verified")

        now = [start]

        def advance(seconds):
            now[0] += timedelta(seconds=seconds + 1)

        with patch.object(replay, "utc", side_effect=lambda: now[0]):
            arm_only = replay.observe(binding, self.case, start, rule, start + timedelta(seconds=1),
                                      fetch=read, query=lambda _: [], pause=advance)
        self.assertTrue(arm_only["arm_incident_alert_verified"])
        self.assertEqual(arm_only["workspace_alert_state"], "not_observed")
