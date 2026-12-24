from datetime import timedelta
import unittest
from unittest.mock import Mock
from urllib.parse import urlsplit
from uuid import uuid4

from collect_edge_stream_access import access_query, collect
from scenario import rg_scope, utc
from verify_transport_runtime import ATTEMPTS


class EdgeStreamAccessTest(unittest.TestCase):
    def setUp(self):
        run = "eg-123456789abc"
        self.manifest = {"run": run, "subscription_id": str(uuid4())}
        scope = rg_scope(self.manifest)
        self.edge = scope + f"/providers/Microsoft.Network/applicationGateways/{run}-employee"
        self.workspace = scope + "/providers/Microsoft.OperationalInsights/workspaces/lab-logs"
        self.binding = {"run": run, "listener_host": "employee.example.com", "edge_id": self.edge,
                        "workspace_id": self.workspace}
        now = utc()
        self.probe = {
            "run": run, "url": "https://employee.example.com/transport/mcp", "edge_marked": True,
            "fixture_scope": "remote", "started_utc": (now - timedelta(minutes=1)).isoformat(),
            "finished_utc": (now - timedelta(seconds=10)).isoformat(),
        } | {case: {"request_id": uuid4().hex} for case in ATTEMPTS}

    def fetch(self, rows, *, workspace=None):
        settings = self.edge + "/providers/Microsoft.Insights/diagnosticSettings/edge-access-and-firewall"

        def azure(_manifest, *args):
            if args[0] == "monitor":
                return rows
            path = urlsplit(args[4]).path
            if path == settings:
                return {"id": settings, "properties": {
                    "workspaceId": workspace or self.workspace, "logAnalyticsDestinationType": "Dedicated",
                    "logs": [{"category": "ApplicationGatewayAccessLog", "enabled": True}],
                }}
            self.assertEqual(path, self.workspace)
            return {"id": path, "properties": {"customerId": str(uuid4())}}

        return Mock(side_effect=azure)

    def test_collects_only_the_three_reviewed_markers_and_normalizes_http_codes(self):
        query, paths = access_query(self.probe, self.binding, utc())
        self.assertNotIn("ClientIp", query)
        self.assertIn(self.edge, query)
        rows = [{"uri": path, "status": "200", "origin_status": "200"} for path in paths]
        result = collect(self.manifest, self.binding, self.probe, attempts=1, fetch=self.fetch(rows))
        self.assertEqual({row["uri"] for row in result}, paths)
        self.assertTrue(all(row["status"] == 200 and row["origin_status"] == 200 for row in result))

    def test_refuses_workspace_drift_and_duplicate_access_records(self):
        wrong_workspace = self.fetch([], workspace=self.workspace + "-unapproved")
        with self.assertRaisesRegex(ValueError, "approved WAF diagnostic workspace"):
            collect(self.manifest, self.binding, self.probe, attempts=1, fetch=wrong_workspace)
        self.assertEqual(wrong_workspace.call_count, 1)
        _, paths = access_query(self.probe, self.binding, utc())
        duplicate = [{"uri": next(iter(paths))}] * 2
        with self.assertRaisesRegex(ValueError, "duplicate or unrelated"):
            collect(self.manifest, self.binding, self.probe, attempts=1, fetch=self.fetch(duplicate))
