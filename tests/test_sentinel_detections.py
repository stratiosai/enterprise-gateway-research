from copy import deepcopy
from datetime import timedelta
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from scenario import utc
from sentinel_detections import execute, render


class SentinelDetectionsTest(unittest.TestCase):
    def setUp(self):
        self.now = utc()
        subscription = str(uuid4())
        tenant = str(uuid4())
        scope = f"/subscriptions/{subscription}/resourcegroups/approved/providers"
        self.gateway = scope + "/microsoft.apimanagement/service/lab-apim"
        workspace = scope + "/microsoft.operationalinsights/workspaces/regional-soc"
        self.policy = self.gateway + "/apis/catalog/policies/policy"
        self.binding = {"tenant_id": tenant, "subscriptions": [subscription], "workspace": workspace,
                        "start": (self.now - timedelta(minutes=15)).isoformat(), "end": self.now.isoformat(),
                        "routes": [{"component": scope + "/microsoft.insights/components/lab",
                                    "gateway": self.gateway, "revision": "a" * 16}],
                        "policy_ids": [self.policy],
                        "reviewed_changes": [{"policy_id": self.policy, "correlation_id": str(uuid4())}],
                        "approved_access": [{"gateway": self.gateway, "user": str(uuid4()),
                                             "client": str(uuid4()), "tool": "read_record"}],
                        "expected_probes": [{"gateway": self.gateway, "request_id": str(uuid4()), "revision": "a" * 16,
                                             "sent_at": (self.now - timedelta(minutes=10)).isoformat()}],
                        "denial_min": 6, "client_min": 2}

    def test_render_keeps_scope_and_detection_controls_without_querying(self):
        scope, workspace, query = render(self.binding, self.now)
        self.assertEqual(scope["tenant_id"], self.binding["tenant_id"])
        self.assertEqual(workspace, self.binding["workspace"])
        self.assertNotIn("${", query)
        for value in ("denial_burst", "unapproved_tool", "unexpected_forwarded_access", "cross_client_activity",
                      "unreviewed_policy_change", "unexpected_policy_revision", "expected_telemetry_missing",
                      "join kind=leftanti ApprovedAccess", "where array_length(Variants) == 1",
                      "TimeGenerated >= WindowStart and TimeGenerated < WindowEnd",
                      self.policy + "|" + self.binding["reviewed_changes"][0]["correlation_id"]):
            self.assertIn(value, query)
        self.assertNotIn("RequestBody", query)

    def test_rejects_immature_or_duplicate_probe_and_unapproved_change(self):
        current = deepcopy(self.binding)
        current["expected_probes"][0]["sent_at"] = (self.now - timedelta(seconds=30)).isoformat()
        with self.assertRaisesRegex(ValueError, "five-minute"):
            render(current, self.now)
        current = deepcopy(self.binding)
        current["expected_probes"].append(current["expected_probes"][0])
        with self.assertRaisesRegex(ValueError, "unique"):
            render(current, self.now)
        current = deepcopy(self.binding)
        current["reviewed_changes"][0]["policy_id"] = self.gateway + "/apis/other/policies/policy"
        with self.assertRaisesRegex(ValueError, "outside the policy inventory"):
            render(current, self.now)

    def test_rejects_scope_widening_or_empty_access_matrix(self):
        current = deepcopy(self.binding)
        current["routes"][0]["gateway"] = self.gateway.replace(current["subscriptions"][0], str(uuid4()))
        with self.assertRaisesRegex(ValueError, "outside the reviewed subscription"):
            render(current, self.now)
        with self.assertRaisesRegex(ValueError, "approved access baseline"):
            render(self.binding | {"approved_access": []}, self.now)

    def test_read_only_execution_confirms_workspace_before_querying_and_fails_on_truncation(self):
        manifest, workspace, query = render(self.binding, self.now)
        account = {"tenantId": manifest["tenant_id"], "id": manifest["subscription_id"],
                   "state": "Enabled", "environmentName": "AzureCloud"}
        workspace_guid = str(uuid4())
        wrong = Mock(side_effect=[account, {"id": workspace + "-different", "properties": {"customerId": workspace_guid}}])
        with self.assertRaisesRegex(ValueError, "different workspace"):
            execute(manifest, workspace, query, self.binding["start"], self.binding["end"], fetch=wrong)
        self.assertEqual(wrong.call_count, 2)
        full = Mock(side_effect=[account, {"id": workspace, "properties": {"customerId": workspace_guid}}, [{}] * 501])
        with self.assertRaisesRegex(ValueError, "exceeded 500"):
            execute(manifest, workspace, query, self.binding["start"], self.binding["end"], fetch=full)
        self.assertEqual(full.call_args.args[1:4], ("monitor", "log-analytics", "query"))

