from datetime import datetime, timezone
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from egress_inventory import MAX_GROUPS, collect, scope, summarize


class EgressInventoryTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 20, 17, tzinfo=timezone.utc)
        self.tenant, self.firewall_subscription, self.workspace_subscription = [str(uuid4()) for _ in range(3)]
        self.config = {
            "tenant_id": self.tenant, "start": "2026-12-20T16:00:00Z", "end": "2026-12-20T16:50:00Z",
            "sources": {"agent": "10.84.25.0/27", "gateway": "10.84.25.96/27"},
            "firewall_id": f"/subscriptions/{self.firewall_subscription}/resourceGroups/lab"
                           "/providers/Microsoft.Network/azureFirewalls/lab",
            "workspace_id": f"/subscriptions/{self.workspace_subscription}/resourceGroups/logs"
                            "/providers/Microsoft.OperationalInsights/workspaces/approved-logs",
        }
        self.window = {"first_utc": "2026-12-20T16:10:00Z", "last_utc": "2026-12-20T16:18:00Z", "events": 7}
        self.application = self.window | {
            "source": "agent", "target": "model.example.com", "protocol": "https", "port": 443,
            "action": "allow", "collection": "reviewed-app", "rule": "model",
        }
        self.network = self.window | {
            "source": "gateway", "target": "192.0.2.5", "protocol": "tcp", "port": 443,
            "action": "allow", "collection": "port-egress", "rule": "broad-https",
        }

    def test_reads_both_tables_without_collecting_source_addresses_or_payload(self):
        def query(*args):
            if args[:2] == ("account", "show"):
                return {"id": args[-1], "tenantId": self.tenant, "state": "Enabled", "environmentName": "AzureCloud"}
            self.assertEqual(args[args.index("--subscription") + 1], self.workspace_subscription)
            if args[:2] == ("resource", "show"):
                return {"id": self.config["workspace_id"], "properties": {"customerId": str(uuid4())}}
            statement = args[args.index("--analytics-query") + 1]
            self.assertIn(self.config["firewall_id"].lower(), statement)
            self.assertIn("10.84.25.0/27", statement)
            self.assertNotIn("TargetUrl", statement)
            self.assertIn(f"take {MAX_GROUPS + 1}", statement)
            return [self.application] if statement.startswith("AZFWApplicationRule") else [self.network]

        report = collect(self.config, self.now, query)
        application, network = report["observations"]
        self.assertEqual(report["state"], "observations_collected")
        self.assertTrue(application["exact_hostname_observed"])
        self.assertFalse(network["exact_hostname_observed"])
        self.assertEqual(network["rule"], "broad-https")
        self.assertNotIn("SourceIp", str(report))

    def test_rejects_out_of_scope_and_truncated_projection(self):
        start, end, _, sources = scope(self.config, self.now)
        for changes in ({"source": "unapproved"}, {"target": "*.example.com"},
                        {"last_utc": "2026-12-20T16:50:00Z"}, {"events": 0}):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                summarize({"application": [self.application | changes]}, sources, start, end)
        with self.assertRaisesRegex(ValueError, "exceeded"):
            summarize({"network": [self.network] * (MAX_GROUPS + 1)}, sources, start, end)

    def test_wrong_tenant_stops_before_workspace_or_log_queries(self):
        query = Mock(side_effect=lambda *args: {
            "id": args[-1], "tenantId": str(uuid4()), "state": "Enabled", "environmentName": "AzureCloud",
        })
        with self.assertRaisesRegex(ValueError, "does not match"):
            collect(self.config, self.now, query)
        self.assertEqual(query.call_count, 1)
