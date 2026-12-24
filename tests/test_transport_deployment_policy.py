from pathlib import Path
from string import Template
import unittest
from xml.etree import ElementTree

from protected_stage import review_transport_stage
from scenario import rg_scope
from verify_sse_path import verify_policy


class TransportDeploymentPolicyTest(unittest.TestCase):
    def test_rendered_operation_policy_is_stream_safe_and_preserves_identity_boundaries(self):
        root = Path(__file__).resolve().parents[1]
        template = Template((root / "infra/lab/transport/invoke.xml.tftpl").read_text())
        xml = template.substitute(tenant_id="tenant", transport_app_id="app", public_client="client",
                                  gateway_client_id="gateway", metadata_url="https://apim.example.com/metadata",
                                  backend_url="https://runtime.example.com")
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
