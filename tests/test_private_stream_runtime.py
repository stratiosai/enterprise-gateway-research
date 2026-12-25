from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from uuid import uuid4

from protected_stage import (
    EDGE_PROFILE, EDGE_RUNTIME_STAGE, STAGES, check_stream_managed_group_absent, review_edge_stream_runtime,
    stage_inputs, verify_stream_runtime_reservation,
)
from scenario import checkpoint_once, rg_scope, run_tags
from recover_private_stream_teardown import teardown_target
import verify_private_stream_runtime as readback


class PrivateStreamRuntimeTest(TestCase):
    def setUp(self):
        self.manifest = {"run": "eg-123456789abc", "region": "eastus", "subscription_id": str(uuid4()),
                         "tenant_id": str(uuid4()), "contact_email": "lab@example.invalid",
                         "expires_at": "2099-01-01T00:00:00+00:00"}
        run = self.manifest["run"]
        scope = rg_scope(self.manifest)
        vnet = scope + f"/providers/Microsoft.Network/virtualNetworks/{run}-network"
        self.workspace = scope + "/providers/Microsoft.OperationalInsights/workspaces/edge"
        self.parameters = {"address_space": "10.84.25.0/24", "employee_edge": {"workspace_id": self.workspace}}
        self.env = scope + f"/providers/Microsoft.App/managedEnvironments/{run}-stream-apps"
        self.gateway = scope + f"/providers/Microsoft.ApiManagement/service/{run}-network-apim"
        domain = "example-fixture.eastus.azurecontainerapps.io"
        self.zone = scope + "/providers/Microsoft.Network/privateDnsZones/" + domain
        self.address = self.zone + "/A/*"
        registry = scope + "/providers/Microsoft.ContainerRegistry/registries/eg123456789abcacr"
        infra = f"rg-{run}-stream-infra"
        self.bootstrap = {"environment_id": self.env, "gateway_id": self.gateway, "registry_id": registry,
                          "infrastructure_resource_group_name": infra, "default_domain": domain,
                          "private_ip": "10.84.25.140"}
        customer = str(uuid4())
        self.resources = {
            self.env: {"location": "East US", "tags": run_tags(self.manifest), "properties": {
                "staticIp": "10.84.25.140", "defaultDomain": domain, "provisioningState": "Succeeded",
                "publicNetworkAccess": "Disabled", "infrastructureResourceGroup": infra,
                "vnetConfiguration": {"internal": True, "infrastructureSubnetId": vnet + "/subnets/employee-stream-runtime"},
                "workloadProfiles": [{"name": "Consumption", "workloadProfileType": "Consumption"}],
                "appLogsConfiguration": {"destination": "log-analytics",
                                         "logAnalyticsConfiguration": {"customerId": customer}},
            }},
            self.workspace: {"properties": {"customerId": customer}},
            self.address: {"properties": {"aRecords": [{"ipv4Address": "10.84.25.140"}]}},
            self.zone + f"/virtualNetworkLinks/{run}-stream-runtime": {"properties": {
                "virtualNetwork": {"id": vnet}, "registrationEnabled": False, "virtualNetworkLinkState": "Completed",
            }},
            self.gateway: {"sku": {"name": "StandardV2", "capacity": 1}, "properties": {
                "provisioningState": "Succeeded", "publicNetworkAccess": "Disabled",
                "virtualNetworkConfiguration": {"subnetResourceId": vnet + "/subnets/apim-integration"},
            }},
        }

    def fetch(self, manifest, _rest, _method, verb, _url, url):
        self.assertEqual(manifest, self.manifest)
        self.assertEqual(verb, "get")
        resource = url.removeprefix("https://management.azure.com").split("?", 1)[0]
        return deepcopy(self.resources[resource]) | {"id": resource}

    def verify(self):
        return readback.verify(self.manifest, self.parameters, self.bootstrap, fetch=self.fetch)

    def test_readback_binds_private_origin_dns_and_closed_gateway(self):
        self.assertTrue(self.verify()["private_runtime_verified"])
        self.resources[self.address]["properties"]["aRecords"][0]["ipv4Address"] = "10.84.25.141"
        with self.assertRaisesRegex(ValueError, "private DNS"):
            self.verify()

    def test_rejects_public_environment_and_wrong_workspace(self):
        properties = self.resources[self.env]["properties"]
        properties["publicNetworkAccess"] = "Enabled"
        with self.assertRaisesRegex(ValueError, "private Consumption environment"):
            self.verify()
        properties["publicNetworkAccess"] = "Disabled"
        properties["appLogsConfiguration"]["logAnalyticsConfiguration"]["customerId"] = str(uuid4())
        with self.assertRaisesRegex(ValueError, "approved workspace"):
            self.verify()

    def test_stage_preserves_the_reviewed_employee_configuration(self):
        publisher = str(uuid4())
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            work = directory / STAGES[EDGE_RUNTIME_STAGE]
            work.mkdir(parents=True)
            (work / "edge.tf").touch()
            (work / "stream-runtime.tf").touch()
            checkpoint_once(directory / "cost-binding.json", {"profile": EDGE_PROFILE})
            checkpoint_once(directory / "network-foundation.inputs.json", {"address_space": "10.84.25.0/24"})
            checkpoint_once(directory / "network-employee-edge.inputs.json", {"employee_edge": self.parameters["employee_edge"]})
            base = stage_inputs(directory, self.manifest, "network-foundation", {"address_space": "10.84.25.0/24"})
            self.assertIsNone(base["stream_runtime"])
            staged = stage_inputs(directory, self.manifest, EDGE_RUNTIME_STAGE, {"image_publisher_id": publisher})
            self.assertEqual(staged["employee_edge"], self.parameters["employee_edge"])
            self.assertEqual(staged["stream_runtime"], {"image_publisher_id": publisher})
            self.assertTrue(staged["publish_probe"])

    def test_plan_guard_refuses_broader_publisher(self):
        run = self.manifest["run"]
        publisher = str(uuid4())
        attrs = {"scope": self.bootstrap["registry_id"], "role_definition_name": "AcrPush", "principal_id": publisher}
        params = {"stream_runtime": {"image_publisher_id": publisher}}
        address = "azurerm_role_assignment.stream_publisher[0]"
        review_edge_stream_runtime(address, attrs, self.manifest, params)
        with self.assertRaisesRegex(ValueError, "approved principal"):
            review_edge_stream_runtime(address, attrs | {"scope": rg_scope(self.manifest)}, self.manifest, params)

    def test_rejects_zeroed_runtime_quote_and_pending_managed_group(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp)
            checkpoint_once(directory / "cost-estimate.json", {"components": {
                "runtime": {"usd": "0"}, "registry": {"usd": "1"},
                "private_dns": {"usd": "1"}, "diagnostics": {"usd": "1"},
            }})
            with self.assertRaisesRegex(ValueError, "reserve private runtime"):
                verify_stream_runtime_reservation(directory)
        with patch("protected_stage.az", return_value=True) as az:
            with self.assertRaisesRegex(ValueError, "infrastructure group still exists"):
                check_stream_managed_group_absent(self.manifest)
            az.assert_called_once_with(self.manifest, "group", "exists", "--name", f"rg-{self.manifest['run']}-stream-infra")

    def test_delete_recovery_scopes_the_empty_vnet_and_rejects_remaining_dependencies(self):
        env_props = self.resources[self.env]["properties"]
        env_props["provisioningState"] = "ScheduledForDelete"
        subnet = env_props["vnetConfiguration"]["infrastructureSubnetId"]
        vnet = subnet.split("/subnets/")[0]
        self.resources[vnet] = {"tags": run_tags(self.manifest), "properties": {
            "subnets": [{"id": subnet, "properties": {}}], "virtualNetworkPeerings": [],
        }}
        resources = [{"type": "Microsoft.App/managedEnvironments"}, {"type": "Microsoft.Network/virtualNetworks"}]
        managed_group_exists = False

        def fetch(_manifest, *args):
            if args[:2] == ("group", "exists"):
                return managed_group_exists
            if args[:2] == ("resource", "list"):
                return resources
            return self.resources[args[3]] | {"id": args[3]}

        self.assertEqual(teardown_target(self.manifest, fetch=fetch)["vnet_id"], vnet)
        subnets = self.resources[vnet]["properties"]["subnets"]
        subnets[0]["properties"]["serviceAssociationLinks"] = [{"name": "managed runtime"}]
        with self.assertRaisesRegex(ValueError, "must be empty"):
            teardown_target(self.manifest, fetch=fetch)
        subnets[0]["properties"].clear()
        resources.append({"type": "Microsoft.App/containerApps"})
        with self.assertRaisesRegex(ValueError, "active workload"):
            teardown_target(self.manifest, fetch=fetch)
        resources.pop()
        managed_group_exists = True
        with self.assertRaisesRegex(ValueError, "still removing"):
            teardown_target(self.manifest, fetch=fetch)
