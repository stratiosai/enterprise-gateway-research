from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from diagnostic_inventory import container_log_route, inspect, routing, target_scope


class DiagnosticInventoryTest(unittest.TestCase):
    def setUp(self):
        self.subscription, self.tenant = str(uuid4()), str(uuid4())
        self.resource = f"/subscriptions/{self.subscription}/resourcegroups/lab/providers/microsoft.apimanagement/service/lab"
        self.workspace = (f"/subscriptions/{self.subscription}/resourcegroups/lab"
                          "/providers/microsoft.operationalinsights/workspaces/approved")
        self.categories = [
            {"name": "GatewayLogs", "properties": {"categoryType": "Logs", "categoryGroups": ["audit"]}},
            {"name": "AllMetrics", "properties": {"categoryType": "Metrics"}},
        ]

    def setting(self, name, logs, **overrides):
        return {"name": name, "properties": {
            "workspaceId": self.workspace.upper(), "logAnalyticsDestinationType": "Dedicated", "logs": logs,
        } | overrides}

    def test_group_routes_count_and_duplicate_sinks_are_detected(self):
        group = self.setting("existing", [{"categoryGroup": "audit", "enabled": True}])
        direct = self.setting("duplicate", [{"category": "GatewayLogs", "enabled": True}])
        result = routing(self.categories, [group], self.workspace, "Dedicated", {"GatewayLogs"})
        self.assertEqual(result["requested"]["GatewayLogs"]["state"], "configured")
        result = routing(self.categories, [group, direct], self.workspace, "Dedicated", {"GatewayLogs"})
        self.assertEqual(result["requested"]["GatewayLogs"]["state"], "multiple_or_external_sinks")
        direct["properties"]["eventHubAuthorizationRuleId"] = "/existing/eventhub"
        self.assertEqual(routing(self.categories, [direct], self.workspace, "Dedicated", {"GatewayLogs"})
                         ["requested"]["GatewayLogs"]["state"], "multiple_or_external_sinks")

    def test_missing_unsupported_and_legacy_workspace_modes_are_distinct(self):
        requested = {"GatewayLogs", "UnknownLogs"}
        offline = self.setting("disabled", [{"category": "GatewayLogs", "enabled": False}])
        result = routing(self.categories, [offline], self.workspace, "Dedicated", requested)
        self.assertEqual(result["requested"]["GatewayLogs"]["state"], "missing")
        self.assertEqual(result["requested"]["UnknownLogs"]["state"], "unsupported")
        legacy = self.setting("legacy", [{"category": "GatewayLogs", "enabled": True}],
                              logAnalyticsDestinationType=None)
        result = routing(self.categories, [legacy], self.workspace, "Dedicated", requested)
        self.assertEqual(result["requested"]["GatewayLogs"]["state"], "different_destination_or_mode")
        unknown = self.setting("unresolved", [{"categoryGroup": "unverified", "enabled": True}])
        result = routing(self.categories, [unknown], self.workspace, "Dedicated", requested)
        self.assertEqual(result["requested"]["GatewayLogs"]["state"], "unresolved_category_group")

    def test_reads_metadata_only_after_workspace_region_check(self):
        config = {"tenant_id": self.tenant, "workspace_id": self.workspace,
                  "workspace_region": "eastus", "resource_ids": [self.resource]}
        account = {"id": self.subscription, "tenantId": self.tenant, "state": "Enabled",
                   "environmentName": "AzureCloud"}
        query = Mock(side_effect=[account, {"id": self.workspace, "location": "eastus"},
                                  {"value": self.categories}, {"value": []}])
        self.assertEqual(inspect(config, query)["resources"][self.resource]["requested"]["GatewayLogs"]["state"],
                         "missing")
        self.assertEqual(query.call_count, 4)
        for arguments in query.call_args_list[2:]:
            self.assertEqual(arguments.args[:3], ("rest", "--method", "get"))
            self.assertIn(self.resource, arguments.args[4])
        blocked = Mock(side_effect=[account, {"id": self.workspace, "location": "westus"}])
        with self.assertRaisesRegex(ValueError, "approved regional"):
            inspect(config, blocked)
        self.assertEqual(blocked.call_count, 2)

    def test_targets_table_service_and_not_storage_parent(self):
        account = f"/subscriptions/{self.subscription}/resourceGroups/scr/providers/Microsoft.Storage/storageAccounts/scr"
        self.assertEqual(target_scope(account + "/tableServices/default")[3], {"StorageWrite", "StorageDelete"})
        with self.assertRaisesRegex(ValueError, "no reviewed diagnostic profile"):
            target_scope(account)

    def test_reads_direct_container_app_logs_and_keeps_secret_out_of_report(self):
        environment = (f"/subscriptions/{self.subscription}/resourcegroups/lab"
                       "/providers/microsoft.app/managedenvironments/lab")
        customer = str(uuid4())
        account = {"id": self.subscription, "tenantId": self.tenant, "state": "Enabled",
                   "environmentName": "AzureCloud"}
        workspace = {"id": self.workspace, "location": "eastus", "properties": {"customerId": customer}}
        app = {"id": environment, "properties": {"appLogsConfiguration": {
            "destination": "log-analytics",
            "logAnalyticsConfiguration": {"customerId": customer.upper(), "sharedKey": "unprojected-test-value"},
        }}}
        query = Mock(side_effect=[account, workspace, app, {"value": []}, {"value": []}])
        result = inspect({"tenant_id": self.tenant, "workspace_id": self.workspace,
                          "workspace_region": "eastus", "resource_ids": [environment]}, query)
        route = result["resources"][environment]["container_apps_log_route"]
        self.assertEqual(route, {"mode": "log-analytics", "state": "configured_direct_workspace",
                                "tables": ["ContainerAppConsoleLogs_CL", "ContainerAppSystemLogs_CL"]})
        self.assertNotIn("unprojected-test-value", str(result))
        self.assertEqual(container_log_route(environment, app, str(uuid4()))["state"],
                         "different_or_unverified_direct_workspace")

    def test_container_monitor_mode_requires_diagnostic_route_and_distinguishes_disabled(self):
        environment = (f"/subscriptions/{self.subscription}/resourcegroups/lab"
                       "/providers/microsoft.app/managedenvironments/lab")
        logs = {"destination": "azure-monitor"}
        app = {"id": environment, "properties": {"appLogsConfiguration": logs}}
        route = container_log_route(environment, app, str(uuid4()))
        self.assertEqual(route["state"], "inspect_diagnostic_routes")
        self.assertEqual(route["tables"], ["ContainerAppConsoleLogs", "ContainerAppSystemLogs"])
        logs["destination"] = "none"
        self.assertEqual(container_log_route(environment, app, str(uuid4()))["state"], "disabled")
        with self.assertRaisesRegex(ValueError, "differs from the approved resource"):
            container_log_route(environment + "-other", app, str(uuid4()))
