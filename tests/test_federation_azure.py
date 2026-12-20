import json
import unittest
from datetime import timedelta
from unittest.mock import patch

import test_federation
from federation import reconcile
from federation_azure import collect, normalize, recover_request, scopes
from scenario import utc


class FederationAzureTest(unittest.TestCase):
    def setUp(self):
        _, self.plan, self.bundle = test_federation.fixture()
        self.plan["environment"] = "lab"
        self.config = {
            "start": (utc() - timedelta(minutes=20)).isoformat(),
            "end": (utc() - timedelta(minutes=10)).isoformat(),
            "routes": {},
        }
        for route in ("platform", "domain"):
            subscription = self.plan["cases"][f"foundry/{route}/reader-lookup"]["subscription_id"]
            base = f"/subscriptions/{subscription}/resourcegroups/{route}/providers/"
            self.config["routes"][route] = {
                "workspace_id": base + f"microsoft.operationalinsights/workspaces/{route}-logs",
                "insights_id": base + f"microsoft.insights/components/{route}-insights",
            }

    def rows(self, index):
        row = self.bundle["attempts"][index]
        rid = row["request_id"]
        expected = self.plan["cases"][row["slot"]]
        sample = self.bundle["gateway"][index]
        allow = sample["forwarded"]
        return expected, rid, {
            "decision": [expected | {"rid": rid, "case_ref": row["case_ref"], "operation": "tools/call",
                                     "OperationId": sample["trace_id"], "ParentId": sample["span_id"],
                                     "roles": json.dumps(["Mcp." + expected["role"].title()]),
                                     "verdict": "allow" if allow else "deny", "reason": "observed",
                                     "stage": "allow_pre_forward" if allow else "deny_pre_forward",
                                     "TimeGenerated": sample["timestamp"]}],
            "http": [{"OperationId": sample["trace_id"], "Id": sample["span_id"], "ResultCode": sample["status"]}],
            "gateway": [{"rid": rid, "forwarded": allow, "status": sample["status"], "backend": 200 if allow else 0}],
        }

    def test_normalizes_gateway_source_but_requires_telemetry_and_exact_spans(self):
        for index in (0, 1):
            expected, rid, rows = self.rows(index)
            receipts, gaps = normalize("platform", {rid: expected}, rows)
            self.assertEqual(gaps, {})
            self.assertEqual(receipts[0]["source_ref"], f"platform/{rid}")
            self.assertEqual(receipts[0]["decision"], self.bundle["gateway"][index]["decision"])
            rows["decision"][0]["arguments_sha256"] = ""
            receipts, gaps = normalize("platform", {rid: expected}, rows)
            self.assertEqual(receipts, [])
            self.assertEqual(gaps[rid], "required policy telemetry fields absent")
        expected, rid, rows = self.rows(1)
        rows["http"].append(rows["http"][0])
        self.assertEqual(normalize("platform", {rid: expected}, rows)[1][rid], "requires one matching HTTP span")

    def test_native_mcp_dimensions_correlate_without_raw_session_values(self):
        expected, rid, rows = self.rows(0)
        rows["http"][0].update(native_operation="tools/call", native_tool="hf_repo_info",
                               native_session_sha256="a" * 64, duration_ms=45)
        receipts, gaps = normalize("platform", {rid: expected}, rows)
        self.assertEqual(gaps, {})
        self.assertEqual(receipts[0]["native_mcp"]["native_session_sha256"], "a" * 64)
        rows["http"][0]["native_tool"] = "hf_models_search"
        receipts, gaps = normalize("platform", {rid: expected}, rows)
        self.assertEqual(receipts, [])
        self.assertIn("native MCP tool dimension", gaps[rid])

    def test_recovers_only_one_request_for_the_original_role_and_case(self):
        _, expected_id, rows = self.rows(0)
        attempt = self.bundle["attempts"][0] | {"request_id": None}
        started, finished = utc() - timedelta(minutes=18), utc() - timedelta(minutes=12)
        row = rows["decision"][0] | {"TimeGenerated": (started + timedelta(minutes=1)).isoformat()}
        matches = [row]
        receipt = {"attempt": attempt, "started_utc": started.isoformat(), "finished_utc": finished.isoformat(),
                   "observation_sha256": "a" * 64}
        env = {"LAB_TENANT": test_federation.ident(1), "LAB_PLATFORM_SUBSCRIPTION": test_federation.ident(4),
               "LAB_DOMAIN_SUBSCRIPTION": test_federation.ident(5)}

        def azure(*args):
            self.assertEqual(args[-1] if args[0] != "monitor" else args[args.index("--subscription") + 1], env["LAB_PLATFORM_SUBSCRIPTION"])
            if args[:2] == ("account", "show"):
                return {"id": env["LAB_PLATFORM_SUBSCRIPTION"], "tenantId": env["LAB_TENANT"],
                        "state": "Enabled", "environmentName": "AzureCloud"}
            if args[:2] == ("resource", "show"):
                return {"id": args[3], "properties": {"customerId": test_federation.ident(600),
                                                       "WorkspaceResourceId": self.config["routes"]["platform"]["workspace_id"]}}
            kql = args[args.index("--analytics-query") + 1]
            self.assertIn(attempt["case_ref"], kql)
            self.assertNotIn(expected_id, kql)
            return matches

        with patch.dict("os.environ", env):
            result = recover_request(self.plan, self.config, receipt, query=azure)
            self.assertEqual(result["request_id"], expected_id)
            matches.append(row)
            with self.assertRaisesRegex(ValueError, "exactly one"):
                recover_request(self.plan, self.config, receipt, query=azure)
            matches[:] = [row | {"roles": '["Mcp.Analyst"]'}]
            with self.assertRaisesRegex(ValueError, "wrong role"):
                recover_request(self.plan, self.config, receipt, query=azure)

    def test_collection_reads_only_two_bound_workspaces_and_exact_requests(self):
        selected = [self.bundle["attempts"][0], self.bundle["attempts"][9]]
        data = dict(platform=self.rows(0)[2], domain=self.rows(9)[2])
        query_subscriptions = []

        def azure(*args):
            sub = args[args.index("--subscription") + 1]
            if args[:2] == ("account", "show"):
                return dict(id=sub, tenantId=test_federation.ident(1), state="Enabled", environmentName="AzureCloud")
            route = "platform" if sub == test_federation.ident(4) else "domain"
            config = self.config["routes"][route]
            if args[:2] == ("resource", "show"):
                return {"id": args[3], "properties": {"customerId": test_federation.ident(800 if route == "platform" else 801),
                                                     "WorkspaceResourceId": config["workspace_id"]}}
            kql = args[args.index("--analytics-query") + 1]
            expected = selected[0 if route == "platform" else 1]
            other = selected[1 if route == "platform" else 0]
            self.assertIn(expected["request_id"], kql)
            self.assertNotIn(other["request_id"], kql)
            self.assertIn(self.plan["cases"][expected["slot"]]["gateway_id"], kql)
            query_subscriptions.append(sub)
            if "Message in ('mcp.transport', 'mcp.error')" in kql:
                return []
            key = {"AppTraces": "decision", "AppRequests": "http", "ApiManagementGatewayLogs": "gateway"}[kql.splitlines()[0]]
            return data[route][key]

        with patch("federation_azure.call", side_effect=azure):
            result = collect(self.plan, self.config, selected)
        self.assertEqual(query_subscriptions, [test_federation.ident(4)] * 4 + [test_federation.ident(5)] * 4)
        self.assertEqual(result["gaps"], {})
        self.assertEqual(len(result["gateway"]), 2)

    def test_azure_normalized_rows_feed_all_eighteen_verification_cases(self):
        receipts = []
        for index in range(len(self.bundle["attempts"])):
            expected, rid, rows = self.rows(index)
            gateway, gaps = normalize(expected["route"], {rid: expected}, rows)
            self.assertEqual(gaps, {})
            receipts.extend(gateway)
        result = reconcile(self.plan, self.bundle | {"environment": "lab", "gateway": receipts})
        self.assertEqual((result["primary_grants"], result["primary_refusals"]), (12, 6))

    def test_out_of_scope_and_future_windows_are_rejected_before_query(self):
        workspace = self.config["routes"]["domain"]["workspace_id"]
        self.config["routes"]["domain"]["workspace_id"] = workspace.replace(test_federation.ident(5), test_federation.ident(6))
        with self.assertRaisesRegex(ValueError, "outside the two approved"):
            scopes(self.plan, self.config)
        self.config["routes"]["domain"]["workspace_id"] = workspace
        self.config["end"] = (utc() + timedelta(hours=1)).isoformat()
        with self.assertRaisesRegex(ValueError, "past UTC"):
            scopes(self.plan, self.config)
