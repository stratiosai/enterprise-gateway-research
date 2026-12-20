import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from regional_access import AUDIENCE, MATRIX, approved_scope, query_row, reader_token, reconcile, run_reader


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

    def test_reconcile_requires_positive_restricted_owner_control(self):
        stamp = {"binding_sha256": "digest", "utc": self.now.isoformat()}
        locations = stamp | {"verified": True, "regions": {
            name: row["region"] for name, row in self.binding["workspaces"].items()}}
        readers = {role: stamp | {"run": self.binding["run"], "role": role, "observed": observed.copy(),
                                   "passed": True, "principal_id": self.binding["principals"][role]}
                   for role, observed in MATRIX.items()}
        self.assertTrue(reconcile(self.binding, "digest", locations, readers, self.now)["passed"])
        readers["regional_owner"]["observed"]["restricted"] = "missing"
        with self.assertRaisesRegex(ValueError, "regional_owner"):
            reconcile(self.binding, "digest", locations, readers, self.now)
