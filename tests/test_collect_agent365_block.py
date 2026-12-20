from datetime import timedelta
from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from collect_agent365_block import assemble_counts, collect, projected_writes
from guard_policy import resource_id
from lab_cost import timestamp
from scenario import rg_scope
from verify_agent365_block import POLICY_WRITE, verify
import test_verify_agent365_block


class Agent365CollectionTest(unittest.TestCase):
    def setUp(self):
        fixture = test_verify_agent365_block.Agent365BlockTest()
        fixture.setUp()
        self.fixture = fixture
        self.binding = fixture.binding
        self.binding["tenant_id"] = str(uuid4())
        self.binding["unrelated_api"] = "agent365-control"
        self.binding["backend"] = rg_scope(self.binding) + "/providers/Microsoft.App/containerApps/" + self.binding["run"] + "-catalog"
        self.binding["unrelated_backend"] = self.binding["backend"]
        self.manifest = {key: self.binding[key] for key in ("run", "tenant_id", "subscription_id")}
        self.evidence = fixture.evidence
        self.calls = self.evidence["client_calls"]
        self.policy = resource_id(self.manifest, self.binding["api_id"])
        self.snapshots = self.evidence["policy_snapshots"]
        self.workspace = rg_scope(self.manifest) + "/providers/Microsoft.OperationalInsights/workspaces/" + self.binding["run"] + "-logs"
        self.workspace_guid = str(uuid4())
        self.catalog = []
        for call in self.calls:
            when = timestamp(call["utc"])
            call["finished_utc"] = (when + timedelta(seconds=1)).isoformat()
            if call["case"] in {"baseline", "unrelated", "restored"}:
                call["catalog_call_id"] = str(uuid4())
                self.catalog.append({
                    "attempt_id": call["attempt_id"], "event_utc": call["finished_utc"], "outcome": "allow",
                    "catalog_call_id": call["catalog_call_id"], "gateway_request_id": call["gateway_request_id"],
                })
        self.logs = [row | {"api_id": "agent365-control"} if row["case"] == "unrelated" else row
                     for row in self.evidence["gateway_logs"]]
        self.watermark = {"run": self.binding["run"], "workspace_id": self.workspace, "resource": self.binding["backend"],
                          "window_start": fixture.when(0), "complete_through": fixture.when(94),
                          "source_reference": "reviewed workspace ingestion evidence"}

    def activity(self):
        return [{"resourceId": item["resource"], "operationId": item["operation_id"], "eventTimestamp": item["utc"],
                 "status": {"value": "Succeeded"}, "operationName": {"value": POLICY_WRITE},
                 "claims": {"appid": item["actor_app_id"], "other": "not projected"}}
                for item in self.evidence["policy_writes"]]

    def azure(self, manifest, *args):
        self.assertEqual(manifest, self.manifest)
        if args[:2] == ("account", "show"):
            return {"id": manifest["subscription_id"], "tenantId": manifest["tenant_id"],
                    "state": "Enabled", "environmentName": "AzureCloud"}
        if args[:4] == ("monitor", "log-analytics", "workspace", "show"):
            return {"id": self.workspace, "customerId": self.workspace_guid}
        if args[:3] == ("monitor", "activity-log", "list"):
            self.assertEqual(args[args.index("--resource-id") + 1], self.policy)
            return self.activity()
        query = args[args.index("--analytics-query") + 1]
        if "ApiManagementGatewayLogs" in query:
            self.assertIn('"agent365-control"', query)
            return self.logs
        self.assertIn("attempt_ref", query)
        return self.catalog

    def test_combines_all_three_scoped_azure_sources_to_verify_the_cycle(self):
        projection, sources = collect(self.manifest, self.binding, self.snapshots, self.calls, self.watermark,
                                      fetch=self.azure)
        self.assertEqual(sources["source_errors"], {})
        self.assertTrue(verify(self.binding, projection)["isolated_server_cycle_matched"])
        self.assertNotIn("claims", projection["policy_writes"][0])

    def test_empty_results_never_become_negative_evidence_without_source_completeness(self):
        self.assertEqual(assemble_counts(self.calls, [], self.binding, None, self.workspace), [])
        early = self.watermark | {"complete_through": self.fixture.when(34)}
        result = assemble_counts(self.calls, self.catalog, self.binding, early, self.workspace)
        self.assertEqual([row["case"] for row in result], ["baseline"])

    def test_wrong_catalog_correlation_is_withheld_as_projection_error(self):
        self.catalog[0]["gateway_request_id"] = str(uuid4())
        projection, sources = collect(self.manifest, self.binding, self.snapshots, self.calls, self.watermark,
                                      fetch=self.azure)
        self.assertIn("backend_projection", sources["source_errors"])
        self.assertEqual(projection["backend_counts"], [])
        self.assertEqual(len(projection["gateway_logs"]), 4)

    def test_conflicting_activity_claims_and_duplicate_writes_do_not_look_approved(self):
        rows = self.activity()
        rows[0]["claims"]["azp"] = str(uuid4())
        duplicate = rows[0] | {"operationId": str(uuid4())}
        writes = projected_writes([*rows, duplicate], self.policy, self.snapshots)
        self.assertEqual(len(writes), 3)
        self.assertIsNone(writes[0]["actor_app_id"])

