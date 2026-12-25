from pathlib import Path
from string import Template
import unittest
from xml.etree import ElementTree

from protected_stage import EDGE_TRANSPORT_STAGE, cleanup_identity_scope, review_removal, review_transport_stage
from scenario import rg_scope
from verify_sse_path import verify_policy


class TransportDeploymentPolicyTest(unittest.TestCase):
    def test_rendered_operation_policy_is_stream_safe_and_preserves_identity_boundaries(self):
        root = Path(__file__).resolve().parents[1]
        template = Template((root / "infra/lab/transport/invoke.xml.tftpl").read_text())
        xml = template.substitute(tenant_id="tenant", transport_app_id="app", public_client="client",
                                  gateway_client_id="gateway", metadata_url="https://apim.example.com/metadata",
                                  backend_url="https://runtime.example.com", caller_preflight="", origin_preflight="")
        verify_policy(xml)
        policy = ElementTree.fromstring(xml)
        inbound = policy.find("inbound")
        outbound = policy.find("outbound")
        self.assertEqual(inbound.find('validate-jwt/required-claims/claim[@name="scp"]/value').text, "Transport.Probe")
        self.assertEqual(inbound.find('validate-jwt/required-claims/claim[@name="roles"]/value').text, "Lab.Caller")
        self.assertEqual(inbound.find("authentication-managed-identity").get("resource"), "api://app")
        restore = inbound.find('set-header[@name="Authorization"]/value')
        self.assertIn("transport-caller-authorization", restore.text)
        gateway = inbound.find('set-header[@name="X-Catalog-Gateway-Authorization"]/value')
        self.assertIn("transport-gateway-token", gateway.text)
        self.assertEqual(inbound.find('set-header[@name="X-Transport-Gateway-Request-Id"]/value').text,
                         outbound.find('set-header[@name="X-MCP-Request-Id"]/value').text)

        transport_path = root / "infra/lab/transport"
        caller = (transport_path / "caller-preflight.xml").read_text()
        origin = Template((transport_path / "origin-preflight.xml.tftpl").read_text()).substitute(
            origin_health_url="https://runtime.example.com/healthz")
        private_xml = template.substitute(tenant_id="tenant", transport_app_id="app", public_client="client",
                                          gateway_client_id="gateway", metadata_url="https://apim.example.com/metadata",
                                          backend_url="https://runtime.example.com", caller_preflight=caller,
                                          origin_preflight=origin)
        verify_policy(private_xml)
        steps = list(ElementTree.fromstring(private_xml).find("inbound"))
        self.assertEqual([node.tag for node in steps][:8], ["choose", "validate-jwt", "choose", "set-variable",
                         "set-backend-service", "rewrite-uri", "authentication-managed-identity", "choose"])
        check = steps[7].find("when/send-request")
        self.assertEqual(check.get("mode"), "new")
        self.assertEqual(check.findtext("set-url"), "https://runtime.example.com/healthz")
        self.assertEqual(check.findtext("set-method"), "GET")
        self.assertIsNone(check.find("set-header"))

    def test_plan_refuses_overprovisioning_or_a_different_image(self):
        run = "eg-123456789abc"
        digest = "sha256:" + "a" * 64
        address = "module.transport.azurerm_container_app.service"
        parameters = {"transport": {"image_digest": digest}}
        manifest = {"run": run, "subscription_id": "22222222-2222-4222-8222-222222222222"}
        environment = rg_scope(manifest) + f"/providers/Microsoft.App/managedEnvironments/{run}-apps"
        container = {"image": f"eg123456789abcacr.azurecr.io/protected-read@{digest}",
                     "args": ["services.transport_mcp.app:from_environment()"]}
        plan = {"name": f"{run}-transport", "workload_profile_name": "Consumption",
                "container_app_environment_id": environment,
                "template": [{"min_replicas": 0, "max_replicas": 1, "container": [container]}]}
        review_transport_stage(address, plan, parameters, manifest)
        for field, value in (("max_replicas", 2), ("min_replicas", 1)):
            changed = plan | {"template": [plan["template"][0] | {field: value}]}
            with self.assertRaisesRegex(ValueError, "scale-to-zero"):
                review_transport_stage(address, changed, parameters, manifest)
        container["image"] = "eg123456789abcacr.azurecr.io/protected-read:lab"
        with self.assertRaisesRegex(ValueError, "reviewed image"):
            review_transport_stage(address, plan, parameters, manifest)

    def test_private_diagnostics_and_cleanup_stay_in_the_leased_scope(self):
        run = "eg-123456789abc"
        manifest = {"run": run, "subscription_id": "22222222-2222-4222-8222-222222222222"}
        scope = rg_scope(manifest)
        gateway = f"{scope}/providers/Microsoft.ApiManagement/service/{run}-network-apim"
        workspace = f"{scope}/providers/Microsoft.OperationalInsights/workspaces/reviewed"
        identity = f"{scope}/providers/Microsoft.ManagedIdentity/userAssignedIdentities/{run}-network-gateway"
        params = {"transport": {"principal_id": "resource", "gateway_role_id": "role"},
                  "gateway_principal_id": "gateway", "private_edge": {"workspace_id": workspace}}
        state = {"gateway": {"type": "azurerm_user_assigned_identity",
                             "values": {"id": identity, "principal_id": "gateway"}}}
        identities = cleanup_identity_scope(manifest, {}, state, gateway_suffix="-network-gateway")
        address = "azurerm_monitor_diagnostic_setting.edge_transport[0]"
        setting = {"target_resource_id": gateway, "log_analytics_workspace_id": workspace,
                   "log_analytics_destination_type": "Dedicated", "enabled_log": [{"category": "GatewayLogs"}]}
        review_transport_stage(address, setting, params, manifest)
        with self.assertRaisesRegex(ValueError, "approved resource-specific workspace"):
            review_transport_stage(address, setting | {"log_analytics_workspace_id": workspace + "-other"},
                                   params, manifest)
        assignment = {"principal_object_id": "gateway", "resource_object_id": "resource", "app_role_id": "role"}
        rows = [
            {"mode": "managed", "address": address, "type": "azurerm_monitor_diagnostic_setting",
             "change": {"actions": ["delete"], "before": {"id": gateway + "|employee-stream-gateway"}}},
            {"mode": "managed", "address": "azuread_app_role_assignment.gateway",
             "type": "azuread_app_role_assignment", "change": {"actions": ["delete"], "before": assignment}},
        ]
        plan = {"resource_changes": rows}
        self.assertEqual(review_removal(plan, manifest, EDGE_TRANSPORT_STAGE, identities, transport=params), rows)
        assignment["principal_object_id"] = "other"
        with self.assertRaisesRegex(ValueError, "unowned Entra resource"):
            review_removal(plan, manifest, EDGE_TRANSPORT_STAGE, identities, transport=params)
