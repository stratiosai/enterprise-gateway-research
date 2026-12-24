import copy
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import Mock
from uuid import NAMESPACE_URL, uuid4, uuid5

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

    def incident_packet(self):
        subscription, domain, incident_id = (str(uuid4()) for _ in range(3))
        workspace = (f"/subscriptions/{subscription}/resourceGroups/security/providers/"
                     "Microsoft.OperationalInsights/workspaces/central")
        now = datetime.now(timezone.utc)
        args = SimpleNamespace(run="eg-0123456789ab", tenant=self.decision["tenant"], subscription=subscription,
                               source_subscription=domain, workspace=workspace, request=self.decision["request"],
                               incident=incident_id, defender_incident="1842", defender_alert="sn-evidence_123",
                               start=(now - timedelta(hours=1)).isoformat(), end=(now - timedelta(minutes=1)).isoformat())
        rule_id = uuid5(NAMESPACE_URL, f"{workspace.lower()}|enterprise-mcp-denials|{args.request}")
        prefix = workspace + "/providers/Microsoft.SecurityInsights"
        common = {"tenantId": args.tenant, "state": "Enabled", "environmentName": "AzureCloud"}
        observed = (now - timedelta(minutes=5)).isoformat()
        stamp = {"request_id": args.request, "observed_utc": observed}
        sources = {
            "account_1": common | {"id": subscription}, "account_2": common | {"id": domain},
            "workspace": {"id": workspace, "properties": {"customerId": str(uuid4())}},
            "policy_decisions": [self.decision | stamp | {"event": "mcp_pre_forward_denial", "outcome": "unapproved_tool",
                                                   "tool": "unapproved"}],
            "gateway_logs": [stamp | {"status": 403, "forwarded": False}],
            "sentinel_incident": {"id": f"{prefix}/incidents/{incident_id}",
                                  "properties": {"relatedAnalyticRuleIds": [f"{prefix}/alertRules/{rule_id}"]}},
            "incident_alert_links": {"value": [{"name": self.alert_id, "properties": {"systemAlertId": self.alert_id}}]},
            "security_alerts": [self.alert | {"TimeGenerated": observed}],
            "defender_alert": {"id": args.defender_alert, "incidentId": args.defender_incident,
                               "tenantId": args.tenant, "serviceSource": "microsoftSentinel",
                               "providerAlertId": self.alert_id, "evidence": [{
                                   "@odata.type": "#microsoft.graph.security.userEvidence",
                                   "userAccount": {"azureAdUserId": self.decision["principal"], "tenantId": args.tenant},
                               }]},
            "defender_incident": {"id": args.defender_incident},
        }
        return args, sources

    def test_offline_incident_replay_checks_exact_sources_without_network(self):
        args, sources = self.incident_packet()
        remote = Mock(side_effect=AssertionError("no network reads"))
        review = sentinel.verify(args, remote, remote, snapshot=sources)
        self.assertTrue(review["gateway_pre_forward_403"])
        self.assertEqual(review["defender"]["service_source"], "microsoftSentinel")
        with self.assertRaisesRegex(ValueError, "unexpected evidence sources"):
            sentinel.verify(args, remote, remote, snapshot=sources | {"unreviewed": {}})
        logs = sources["gateway_logs"]
        sources["gateway_logs"] = [logs[0] | {"request_id": str(uuid4())}]
        with self.assertRaisesRegex(ValueError, "outside the reviewed request"):
            sentinel.verify(args, remote, remote, snapshot=sources)
        sources["gateway_logs"] = logs
        sources["incident_alert_links"]["value"] *= 2
        with self.assertRaisesRegex(ValueError, "duplicated"):
            sentinel.verify(args, remote, remote, snapshot=sources)
        remote.assert_not_called()

    def test_federated_role_snapshot_uses_the_known_tool_and_policy_revision(self):
        args, sources = self.incident_packet()
        args.denial_class = "federated_role"
        trace, = sources["policy_decisions"]
        trace.update(event="mcp.decision", outcome="missing_analyst", tool="hf_models_search", revision="d" * 64)
        details = json.loads(json.loads(self.alert["ExtendedProperties"])["Custom Details"])
        details.update(ToolClass=["hf_models_search"], PolicyRevision=["d" * 64])
        sources["security_alerts"][0]["ExtendedProperties"] = {"Custom Details": details}
        receipt = sentinel.verify(args, snapshot=sources)
        self.assertEqual(receipt["federated_denial"]["reason"], "missing_analyst")
        self.assertEqual(receipt["federated_denial"]["policy_revision"], "d" * 64)
        trace["outcome"] = "unapproved_tool"
        with self.assertRaisesRegex(ValueError, "authenticated 403"):
            sentinel.verify(args, snapshot=sources)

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
