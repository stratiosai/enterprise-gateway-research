import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from regional_locality import verify as verify_locality
from regional_access import (
    AUDIENCE, MATRIX, approved_scope, query_row, reader_token, reconcile, run_cross_workspace, run_reader,
)


class RegionalAccessTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 12, 20, 18, 0, tzinfo=timezone.utc)
        self.subscription = str(uuid4())
        self.tenant = str(uuid4())
        base = f"/subscriptions/{self.subscription}/resourceGroups/approved/providers"
        self.binding = {
            "run": "eg-123456789abc", "start": "2026-12-20T17:00:00Z", "end": "2026-12-20T17:30:00Z",
            "tenant_id": self.tenant, "login_subscription": self.subscription,
            "principals": {role: str(uuid4()) for role in MATRIX},
            "workspaces": {
                alias: {"workspace_id": f"{base}/Microsoft.OperationalInsights/workspaces/{alias}-workspace",
                        "insights_id": f"{base}/Microsoft.Insights/components/{alias}", "workspace_guid": str(uuid4()),
                        "region": "westeurope" if alias == "restricted" else "eastus",
                        "trace_id": uuid4().hex, "span_id": uuid4().hex[:16]}
                for alias in ("team", "shared", "restricted")
            },
        }

    def test_reader_uses_exact_approved_principal_and_queries_only_its_matrix(self):
        token = Mock(return_value="fixture")
        results = Mock(side_effect=["visible", "denied", "denied"])
        receipt = run_reader(self.binding, "team", self.now, token, results)
        token.assert_called_once_with(self.tenant, self.subscription, self.binding["principals"]["team"])
        self.assertTrue(receipt["passed"])
        self.assertEqual([call.args[1]["workspace_guid"] for call in results.call_args_list],
                         [scope["workspace_guid"] for scope in self.binding["workspaces"].values()])

    def test_wrong_principal_stops_before_workspace_query(self):
        account = {"id": self.subscription, "tenantId": self.tenant, "state": "Enabled", "environmentName": "AzureCloud",
                   "user": {"type": "user"}}
        claims = {"oid": str(uuid4()), "tid": self.tenant, "aud": AUDIENCE}
        payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
        az = Mock(side_effect=[account, {"accessToken": f"fixture.{payload}.fixture"}])
        with self.assertRaisesRegex(ValueError, "different test principal"):
            reader_token(self.tenant, self.subscription, self.binding["principals"]["team"], az)

    def test_only_explicit_authorization_error_counts_as_denied(self):
        _, _, _, scopes, start, end = approved_scope(self.binding, self.now)
        target = scopes["team"]
        with patch("regional_access.http.client.HTTPSConnection") as connection:
            http = connection.return_value
            response = http.getresponse.return_value
            for status, code, state in ((403, "InsufficientAccessError", "denied"),
                                        (403, "InvalidAuthenticationTokenAudience", "query_failed"),
                                        (200, "PartialError", "query_failed")):
                response.status = status
                response.read.return_value = json.dumps({"error": {"code": code}}).encode()
                self.assertEqual(query_row("fixture", target, start, end), state)
            response.read.return_value = json.dumps({"tables": [{"columns": [{"name": "matches"}], "rows": [[0]]}]}).encode()
            self.assertEqual(query_row("fixture", target, start, end), "missing")
            method, path, body, _ = http.request.call_args.args
            self.assertEqual(method, "POST")
            self.assertEqual(path, f"/v1/workspaces/{target['workspace_guid']}/query")
            self.assertIn("summarize matches=count()", body)

    def test_central_query_returns_only_team_and_shared_counts(self):
        token = Mock(return_value="fixture")
        table = {"columns": [{"name": "scope"}, {"name": "matches"}], "rows": [["team", 1], ["shared", 1]]}
        query = Mock(return_value=(200, {"tables": [table]}))
        receipt = run_cross_workspace(self.binding, self.now, token, query)
        token.assert_called_once_with(self.tenant, self.subscription, self.binding["principals"]["central"])
        self.assertTrue(receipt["passed"])
        _, workspace, statement = query.call_args.args
        self.assertEqual(workspace, self.binding["workspaces"]["team"]["workspace_guid"])
        for name in ("team", "shared"):
            self.assertIn(self.binding["workspaces"][name]["workspace_guid"], statement)
        self.assertNotIn(self.binding["workspaces"]["restricted"]["workspace_guid"], statement)
        for changed in (table | {"columns": table["columns"] + [{"name": "raw"}]},
                        table | {"rows": table["rows"] + [["restricted", 1]]},
                        table | {"rows": table["rows"] + [["team", 1]]}):
            query.return_value = (200, {"tables": [changed]})
            with self.assertRaises(ValueError):
                run_cross_workspace(self.binding, self.now, token, query)
        query.return_value = (200, {"tables": [table], "error": {"code": "PartialError"}})
        with self.assertRaisesRegex(ValueError, "complete count table"):
            run_cross_workspace(self.binding, self.now, token, query)

    def test_locality_requires_bound_retention_and_count_only_export(self):
        stamp = {"binding_sha256": "access-pin", "utc": self.now.isoformat(), "run": self.binding["run"]}
        locations = stamp | {"verified": True, "regions": {
            name: row["region"] for name, row in self.binding["workspaces"].items()}}
        readers = {role: stamp | {"role": role, "observed": observed.copy(),
                                   "passed": True, "principal_id": self.binding["principals"][role]}
                   for role, observed in MATRIX.items()}
        table = {"columns": [{"name": "scope"}, {"name": "matches"}], "rows": [["team", 1], ["shared", 1]]}
        cross = run_cross_workspace(self.binding, self.now, Mock(return_value="fixture"),
                                    Mock(return_value=(200, {"tables": [table]}))) | stamp
        desired = {"plan": "Analytics", "analytics_days": 30, "total_days": 30}
        retention = {"tenant_id": self.tenant, "workspaces": [
            {"id": row["workspace_id"], "region": row["region"], "tables": {"AppRequests": desired}}
            for row in self.binding["workspaces"].values()
        ]}
        readback = {"binding_sha256": "retention-pin", "observed_utc": stamp["utc"],
                    "all_configured_checks_match": True, "workspaces": [
                        {"workspace_id": row["id"], "region": row["region"], "tables": {
                            "AppRequests": {"matched": True, "expected": desired, "observed": desired}
                        }} for row in retention["workspaces"]]}
        restricted = self.binding["workspaces"]["restricted"]
        packet = {"run": self.binding["run"], "workspace_counts": {"team": 1, "shared": 1},
                  "regional_pointer": {"workspace_id": restricted["workspace_id"].lower(),
                                       "region": restricted["region"], "artifact_sha256": "a" * 64}}

        def check(export):
            return verify_locality(self.binding, "access-pin", locations, readers, cross, retention,
                                   "retention-pin", readback, export, "a" * 64, self.now)

        self.assertTrue(check(packet)["reviewed_export_matches_projection"])
        with self.assertRaisesRegex(ValueError, "approved counts and regional pointer"):
            check(packet | {"raw": ["restricted request payload"]})
        with self.assertRaisesRegex(ValueError, "approved counts and regional pointer"):
            check(packet | {"regional_pointer": packet["regional_pointer"] | {"artifact_sha256": "b" * 64}})
        readback["workspaces"][-1]["tables"]["AppRequests"]["observed"] = desired | {"analytics_days": 60}
        with self.assertRaisesRegex(ValueError, "approved table values"):
            check(packet)

    def test_reconcile_requires_positive_restricted_owner_control(self):
        stamp = {"binding_sha256": "digest", "utc": self.now.isoformat()}
        locations = stamp | {"verified": True, "regions": {
            name: row["region"] for name, row in self.binding["workspaces"].items()}}
        readers = {role: stamp | {"run": self.binding["run"], "role": role, "observed": observed.copy(),
                                   "passed": True, "principal_id": self.binding["principals"][role]}
                   for role, observed in MATRIX.items()}
        self.assertTrue(reconcile(self.binding, "digest", locations, readers, self.now)["passed"])
        cross = run_cross_workspace(self.binding, self.now, Mock(return_value="fixture"), Mock(return_value=(
            200, {"tables": [{"columns": [{"name": "scope"}, {"name": "matches"}],
                              "rows": [["team", 1], ["shared", 1]]}]},
        ))) | stamp
        result = reconcile(self.binding, "digest", locations, readers, self.now, cross_workspace=cross)
        self.assertEqual(result["scoped_queries"], 1)
        self.assertEqual(result["workspaces"], 2)
        with self.assertRaisesRegex(ValueError, "approved count query"):
            reconcile(self.binding, "digest", locations, readers, self.now,
                      cross_workspace=cross | {"query_sha256": "0" * 64})
        readers["regional_owner"]["observed"]["restricted"] = "missing"
        with self.assertRaisesRegex(ValueError, "regional_owner"):
            reconcile(self.binding, "digest", locations, readers, self.now)
