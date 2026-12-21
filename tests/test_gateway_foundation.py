from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit

from test_federation import ident
from prove_gateway_foundation import inspect_live, rg_scope, run_tags


class GatewayFoundationTest(TestCase):
    def setUp(self):
        self.manifest = {
            "run": "eg-123456789abc", "subscription_id": ident(4), "tenant_id": ident(5),
            "region": "eastus", "expires_at": "2026-12-19T18:00:00Z",
        }
        group = rg_scope(self.manifest).lower()
        self.gateway = group + "/providers/microsoft.apimanagement/service/eg-123456789abc-apim"
        workspace = group + "/providers/microsoft.operationalinsights/workspaces/eg-123456789abc-logs"
        component = group + "/providers/microsoft.insights/components/eg-123456789abc-insights"
        logger = self.gateway + "/providers/microsoft.insights/diagnosticsettings/protected-read"
        self.rows = {
            self.gateway: {
                "id": self.gateway, "tags": run_tags(self.manifest), "location": "East US",
                "sku": {"name": "Developer", "capacity": 1}, "identity": {"type": "UserAssigned", "userAssignedIdentities": {
                    group + "/providers/microsoft.managedidentity/userassignedidentities/eg-123456789abc-gateway": {},
                }},
                "properties": {"provisioningState": "Succeeded", "gatewayUrl": "https://eg-123456789abc-apim.azure-api.net"},
            },
            self.gateway + "/policies/policy": {"id": self.gateway + "/policies/policy", "properties": {
                "value": '<policies><inbound><return-response><set-status code="403" reason="Forbidden" />'
                         '</return-response></inbound></policies>',
            }},
            self.gateway + "/apis": {"value": []},
            logger: {"id": logger, "properties": {
                "workspaceId": workspace, "logAnalyticsDestinationType": "Dedicated",
                "logs": [{"category": name, "enabled": True} for name in ("GatewayLogs", "GatewayMCPLogs")],
            }},
            component: {"id": component, "properties": {"WorkspaceResourceId": workspace}},
        }

    def azure(self, _manifest, *arguments):
        return self.rows[urlsplit(arguments[-1]).path.lower()]

    def test_requires_real_gateway_shape_scope_and_unpublished_mcp(self):
        with patch("prove_gateway_foundation.az", side_effect=self.azure), \
                patch("prove_gateway_foundation.https_status", return_value=404) as connection:
            observation = inspect_live(self.manifest)
            self.assertEqual(observation["unpublished_path_status"], 404)
            self.assertEqual(observation["units"], 1)
            self.assertEqual(observation["published_mcp_routes"], 0)
            self.assertEqual(observation["enabled_resource_log_categories"], ["GatewayLogs", "GatewayMCPLogs"])
            connection.assert_called_once_with("https://eg-123456789abc-apim.azure-api.net/hf-lab/mcp")

    def test_refuses_higher_cost_sku_and_premature_route(self):
        with patch("prove_gateway_foundation.az", side_effect=self.azure):
            self.rows[self.gateway]["sku"]["capacity"] = 2
            with self.assertRaisesRegex(ValueError, "single Developer"):
                inspect_live(self.manifest)
            self.rows[self.gateway]["sku"]["capacity"] = 1
            self.rows[self.gateway + "/apis"]["value"].append({"name": "hf-lab", "properties": {"type": "mcp"}})
            with self.assertRaisesRegex(ValueError, "published prematurely"):
                inspect_live(self.manifest)
