from copy import deepcopy
from decimal import Decimal
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import protected_stage


class ProtectedStageTest(unittest.TestCase):
    def setUp(self):
        self.manifest = {"run": "eg-123456789abc", "region": "eastus"}
        self.parameters = {"run": self.manifest["run"]}
        self.plan = {
            "variables": {"run": {"value": self.parameters["run"]}},
            "resource_changes": [
                self.change("azurerm_api_management", {"resource_group_name": "rg-eg-123456789abc",
                                                       "location": "eastus", "sku_name": "Developer_1"}),
                self.change("azurerm_api_management_policy", {}),
                self.change("azuread_app_role_assignment", {}),
            ],
        }

    @staticmethod
    def change(kind, after):
        return {"address": f"{kind}.test", "mode": "managed", "type": kind,
                "change": {"actions": ["create"], "after": after}}

    def verify(self, data=None):
        return protected_stage.review(data or self.plan, "gateway", self.manifest, self.parameters)

    def test_public_client_only_plans_bind_nullable_hosted_client_fields(self):
        manifest = self.manifest | {"subscription_id": "subscription", "tenant_id": "tenant",
                                    "contact_email": "lab@example.com", "expires_at": "expiry"}
        route = {key: key for key in ("catalog_app_id", "catalog_principal_id", "catalog_gateway_role_id",
                                      "public_client_id", "records_app_id")}
        gateway = {"catalog": {key: key for key in ("gateway_client_id", "gateway_principal_id")}}
        publisher = {key: key for key in ("digest", "audit_secret_version", "catalog_secret_version")}
        with TemporaryDirectory() as temp:
            directory = Path(temp)
            with (patch.object(protected_stage, "outputs",
                               side_effect=[{"protected_route": route}, {"protected_route": route}, gateway]),
                  patch.object(protected_stage, "protected_profile", return_value="apim-developer-mcp"),
                  patch.object(protected_stage, "read", side_effect=[{}, {"subjects": {"A": "a", "B": "b"}}])):
                direct_gateway = protected_stage.stage_inputs(directory, manifest, "gateway", {})
                direct_runtime = protected_stage.stage_inputs(directory, manifest, "publish-runtime", publisher)
        self.assertIsNone(direct_gateway["hosted_client_id"])
        self.assertIsNone(direct_runtime["workload"]["hosted_client_id"])

    def test_unrecorded_developer_waits_and_deletes_only_empty_reviewed_service(self):
        import json

        manifest = self.manifest | {"subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                                    "expires_at": "2026-12-21T20:00:00Z"}
        name = manifest["run"] + "-apim"
        scope = protected_stage.rg_scope(manifest)
        tags = protected_stage.run_tags(manifest)
        service = {"id": scope + "/providers/Microsoft.ApiManagement/service/" + name,
                   "tags": tags, "sku": {"name": "Developer", "capacity": 1},
                   "provisioningState": "Activating"}
        group = {"id": scope, "tags": tags}
        plan = deepcopy(self.plan)
        plan["resource_changes"][0]["address"] = "azurerm_api_management.lab"
        plan["resource_changes"][0]["change"]["after"]["name"] = name
        with TemporaryDirectory() as directory:
            root = Path(directory)
            work = root / protected_stage.STAGES["gateway"]
            work.mkdir(parents=True)
            saved = work / "gateway.tfplan"
            saved.write_text("approved plan")
            (root / "gateway.started.json").write_text(json.dumps({"sha256": protected_stage.digest(saved)}))
            (root / "gateway.inputs.json").write_text(json.dumps(self.parameters))
            with patch("protected_stage.group_exists", return_value=True), \
                    patch("protected_stage.terraform_json", return_value=plan), \
                    patch("protected_stage.az", side_effect=[
                        [service], group, [service | {"provisioningState": "Succeeded"}], [], [],
                    ]), patch("protected_stage.command") as delete:
                self.assertTrue(protected_stage.recover_unrecorded_developer(root, manifest, "gateway", {},
                                                                           pause=lambda _: None, attempts=4))
                delete.assert_called_once_with("az", "apim", "delete", "--subscription", manifest["subscription_id"],
                                               "--resource-group", "rg-" + manifest["run"], "--name", name, "--yes",
                                               "--no-wait", "--only-show-errors", "--output", "none")
            with patch("protected_stage.group_exists", return_value=True), \
                    patch("protected_stage.terraform_json", return_value=plan), \
                    patch("protected_stage.az", side_effect=[
                        [service | {"provisioningState": "Succeeded"}], group, [{"name": "catalog"}],
                    ]), patch("protected_stage.command") as delete:
                with self.assertRaisesRegex(ValueError, "refuses a published API"):
                    protected_stage.recover_unrecorded_developer(root, manifest, "gateway", {},
                                                                 pause=lambda _: None, attempts=1)
                delete.assert_not_called()

    def test_one_developer_gateway_review(self):
        self.assertEqual(len(self.verify()), 3)

    def test_basic_v2_gateway_requires_exact_sku_and_isolated_footprint(self):
        params = self.parameters | {"agent365_server_control": True}
        plan = {"variables": {name: {"value": value} for name, value in params.items()}, "resource_changes": []}
        expected = protected_stage.FOUNDATION_CREATES | {"azuread_app_role_assignment.forward[0]"}
        for address in sorted(expected):
            kind = address.split(".")[0]
            item = self.change(kind, {"sku_name": "BasicV2_1"} if kind == "azurerm_api_management" else {})
            item["address"] = address
            plan["resource_changes"].append(item)
        self.assertEqual(protected_stage.review(plan, "gateway", self.manifest, params), sorted(expected))
        gateway = next(row for row in plan["resource_changes"] if row["type"] == "azurerm_api_management")
        gateway["change"]["after"]["sku_name"] = "BasicV2_2"
        with self.assertRaisesRegex(ValueError, "reserved one-unit"):
            protected_stage.review(plan, "gateway", self.manifest, params)
        gateway["change"]["after"]["sku_name"] = "BasicV2_1"
        with self.assertRaisesRegex(ValueError, "limited to the protected gateway"):
            protected_stage.review(plan, protected_stage.FOUNDATION_STAGE, self.manifest, params)

    def test_rejects_shared_group_wrong_region_and_higher_sku(self):
        for key, value in (("resource_group_name", "production"), ("location", "westus"),
                           ("sku_name", "Premium_1")):
            with self.subTest(field=key), self.assertRaises(ValueError):
                plan = deepcopy(self.plan)
                plan["resource_changes"][0]["change"]["after"][key] = value
                self.verify(plan)

    def test_rejects_updates_removal_and_unexpected_creation(self):
        for actions in (["update"], ["delete", "create"], ["delete"]):
            with self.subTest(actions=actions), self.assertRaises(ValueError):
                plan = deepcopy(self.plan)
                plan["resource_changes"][0]["change"]["actions"] = actions
                self.verify(plan)
        plan = deepcopy(self.plan)
        plan["resource_changes"].append(self.change("azurerm_resource_group", {}))
        with self.assertRaises(ValueError):
            self.verify(plan)

    def test_rejects_changed_inputs(self):
        self.plan["variables"]["run"]["value"] = "other"
        with self.assertRaisesRegex(ValueError, "variables differ"):
            self.verify()

    def test_cleanup_refuses_resource_outside_group(self):
        from protected_stage import review_removal
        manifest = self.manifest | {"subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"}
        row = self.change("azurerm_container_app", {})
        row["change"] = {"actions": ["delete"], "before": {"id": "/subscriptions/shared/production"}}
        with self.assertRaisesRegex(ValueError, "outside the run group"):
            review_removal({"resource_changes": [row]}, manifest, "runtime", {})

    def test_campaign_estimate_preserves_historical_spend_context(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            prior = root / "eg-aaaaaaaaaaaa"
            prior.mkdir()
            (prior / "cost-binding.json").write_text('{"reserved_usd":"30.00"}')
            self.assertEqual(protected_stage.campaign_reservations(root)[prior.name],
                             (Decimal("30.00"), Decimal("30.00")))

    def test_only_verified_budget_activity_releases_unused_reservation(self):
        manifest = self.manifest | {"subscription_id": "lab-sub", "tenant_id": "lab-tenant"}
        account = {"id": "lab-sub", "tenantId": "lab-tenant", "state": "Enabled", "environmentName": "AzureCloud"}
        operations = {
            protected_stage.rg_scope(manifest): "Microsoft.Resources/subscriptions/resourceGroups",
            protected_stage.budget_scope(manifest): "Microsoft.Consumption/budgets",
        }
        events = [{"resourceId": resource, "operationName": {"value": operation + "/" + action},
                   "status": {"value": "Succeeded"}}
                  for resource, operation in operations.items() for action in ("write", "delete")]
        with TemporaryDirectory() as directory:
            root = Path(directory)
            run = root / manifest["run"]
            bootstrap = run / "infra/lab/bootstrap"
            bootstrap.mkdir(parents=True)
            (bootstrap / "terraform.tfstate").touch()
            (run / "budget.json").touch()
            (run / "cleanup.json").write_text('{"group_absent":true,"state_empty":true}')
            (run / "apply-started.json").write_text('{"utc":"2026-12-20T04:00:00Z"}')
            cost = run / "cost-binding.json"
            cost.write_text('{"reserved_usd":"8.37"}')
            with patch("protected_stage.group_exists", return_value=False), patch("protected_stage.terraform_state", return_value={}):
                with patch("protected_stage.az", side_effect=[account, events + [events[0] | {"resourceId": "/other"}]]):
                    with self.assertRaisesRegex(ValueError, "outside the budget foundation"):
                        protected_stage.release_unused_cost(run, manifest)
                with patch("protected_stage.az", side_effect=[account, events]):
                    receipt = protected_stage.release_unused_cost(run, manifest)
            self.assertEqual(receipt["released_usd"], "8.37")
            self.assertEqual(protected_stage.campaign_reservations(root)[run.name][1], Decimal("0"))
            cost.write_text('{"reserved_usd":"0.01"}')
            with self.assertRaisesRegex(ValueError, "does not match"):
                self.assertEqual(protected_stage.campaign_reservations(root)[run.name][1], Decimal("0"))

    def test_catalog_plan_requires_streamable_route_under_exact_gateway(self):
        manifest = self.manifest | {"subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"}
        origin = "https://catalog.example.invalid"
        params = self.parameters | {"catalog_origin": origin}
        gateway = protected_stage.rg_scope(manifest) + "/providers/Microsoft.ApiManagement/service/" + manifest["run"] + "-apim"
        route = self.change("azapi_resource", {
            "name": "catalog", "parent_id": gateway, "body": {"properties": {
                "path": "catalog", "type": "mcp", "protocols": ["https"], "backendId": "catalog",
                "subscriptionRequired": False,
                "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}},
            }},
        }) | {"address": "azapi_resource.catalog[0]"}
        expected = protected_stage.CATALOG_ROUTE_CREATES
        backend = "azurerm_api_management_backend.catalog[0]"
        controls = [self.change(address.split(".", 1)[0], {
            "name": "catalog", "api_management_name": manifest["run"] + "-apim", "url": origin,
        } if address == backend else {}) | {"address": address} for address in expected - {route["address"]}]
        plan = {"variables": {k: {"value": v} for k, v in params.items()}, "resource_changes": [route, *controls]}
        self.assertEqual(set(protected_stage.review(plan, "publish-gateway", manifest, params)), expected)
        old_address = route["address"]
        module_address = "module.catalog_route[0].azapi_resource.route"
        route["address"] = module_address
        self.assertEqual(set(protected_stage.review(plan, "publish-gateway", manifest, params)),
                         expected - {old_address} | {module_address})
        plan["resource_changes"].append(route | {"address": old_address})
        with self.assertRaisesRegex(ValueError, "both addresses for the same route"):
            protected_stage.review(plan, "publish-gateway", manifest, params)
        plan["resource_changes"].pop()
        props = route["change"]["after"]["body"]["properties"]
        props["mcpProperties"]["endpoints"] = [{"name": "message", "uriTemplate": "/mcp"}]
        with self.assertRaisesRegex(ValueError, "Catalog passthrough origin"):
            protected_stage.review(plan, "publish-gateway", manifest, params)
        props["mcpProperties"]["endpoints"] = {"mcp": {"uriTemplate": "/mcp"}}
        route["change"]["after"]["parent_id"] += "-other"
        with self.assertRaisesRegex(ValueError, "Catalog passthrough origin"):
            protected_stage.review(plan, "publish-gateway", manifest, params)

    def test_free_catalog_cannot_change_plan_or_scope(self):
        manifest = self.manifest | {"subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                                    "expires_at": "2026-12-20T04:00:00Z"}
        identity_scope = protected_stage.rg_scope(manifest)
        row = self.change("azapi_resource", {
            "type": "Microsoft.ApiCenter/services@2024-03-01",
            "name": manifest["run"] + "-inventory", "parent_id": identity_scope,
            "location": "eastus", "body": {"sku": {"name": "Free"}, "properties": {}},
            "identity": [],
            "tags": protected_stage.run_tags(manifest) | {"expires_at": f"utc:{manifest['expires_at']}"},
        })
        row["address"] = "module.catalog.azapi_resource.catalog"
        plan = {"variables": self.plan["variables"], "resource_changes": [row]}
        self.assertEqual(protected_stage.review(plan, "catalog-free", manifest, self.parameters),
                         ["module.catalog.azapi_resource.catalog"])
        attrs = row["change"]["after"]
        changes = ({"identity": [{"type": "SystemAssigned"}]},
                   {"tags": attrs["tags"] | {"run": "eg-ffffffffffff"}},
                   {"body": {"sku": {"name": "Standard"}, "properties": {}}})
        for change in changes:
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "Free API Center"):
                row["change"]["after"] = attrs | change
                protected_stage.review(plan, "catalog-free", manifest, self.parameters)


class FederationStageTest(unittest.TestCase):
    def test_plan_chains_verified_identity_gateway_and_registry_receipt(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        manifest = {"run": "eg-123456789abc", "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                    "subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb", "expires_at": "2026-12-20T03:00:00Z",
                    "contact_email": "lab@example.invalid"}
        clients = {name: {"client_id": f"{i:08x}-0000-0000-0000-000000000000"}
                   for i, name in enumerate(protected_stage.CLIENTS, 1)}
        identity = {
            "tenant_id": manifest["tenant_id"], "catalog_app_id": "catalog", "catalog_principal_id": "catalog principal",
            "catalog_gateway_role_id": "forward role", "clients": clients,
        }
        stages = {
            "federation-identity": {"federation_identity": identity},
            "federation-gateway": {"catalog": {"gateway_client_id": "managed application",
                                              "gateway_principal_id": "managed principal"}},
            "federation-runtime": {"bootstrap": {"registry": "fixture.azurecr.io"}},
            "federation-publish-runtime": {"federation_backend": {"origin": "https://fixture.azurecontainerapps.io"}},
        }
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            runtime = {"workload": None, "federation": None, "run": manifest["run"]}
            protected_stage.write_once(directory / "federation-runtime.inputs.json", runtime)
            receipt = {"run": manifest["run"], "subscription_id": manifest["subscription_id"],
                       "registry": "fixture.azurecr.io", "digest": "sha256:" + "a" * 64}
            protected_stage.write_once(directory / "federation-image.json", receipt)
            with patch.object(protected_stage, "outputs", side_effect=lambda _, stage: stages[stage]):
                origin_plan = protected_stage.stage_inputs(directory, manifest, "federation-publish-runtime", {})
                gateway_plan = protected_stage.stage_inputs(directory, manifest, "federation-publish-gateway", {})
                self.assertEqual(origin_plan["federation"]["digest"], receipt["digest"])
                self.assertEqual(origin_plan["federation"]["gateway_client_id"], "managed application")
                self.assertEqual(origin_plan["federation"]["clients"], gateway_plan["federation"]["client_ids"])
                self.assertIsNone(gateway_plan["catalog_origin"])
                self.assertEqual(gateway_plan["federation"]["origin"], "https://fixture.azurecontainerapps.io")
                with self.assertRaisesRegex(ValueError, "accepts exactly"):
                    protected_stage.stage_inputs(directory, manifest, "federation-publish-runtime", {"digest": "other"})
                (directory / "federation-runtime.inputs.json").unlink()
                protected_stage.write_once(directory / "federation-runtime.inputs.json",
                                           runtime | {"security_operator_id": "operator"})
                with self.assertRaisesRegex(ValueError, "initialize federation suspension state"):
                    protected_stage.stage_inputs(directory, manifest, "federation-publish-runtime", {})
                protected_stage.write_once(directory / "suspension-initialized.json",
                                           {"run": manifest["run"], "runtime_stage": "federation-runtime"})
                self.assertEqual(protected_stage.stage_inputs(directory, manifest, "federation-publish-runtime", {})
                                 ["security_operator_id"], "operator")
                (directory / "federation-image.json").unlink()
                protected_stage.write_once(directory / "federation-image.json", receipt | {"registry": "other.azurecr.io"})
                with self.assertRaisesRegex(ValueError, "image receipt is outside"):
                    protected_stage.stage_inputs(directory, manifest, "federation-publish-runtime", {})

    def test_lab_boundary_and_run_mode_are_enforced(self):
        import os
        from tempfile import TemporaryDirectory
        from unittest.mock import patch
        from uuid import UUID

        tenant, a, b, other = [str(UUID(int=i)) for i in range(1, 5)]
        env = {"LAB_TENANT": tenant, "LAB_PLATFORM_SUBSCRIPTION": a, "LAB_DOMAIN_SUBSCRIPTION": b}
        with patch.dict(os.environ, env), TemporaryDirectory() as temporary:
            directory = Path(temporary)
            manifest = {"tenant_id": tenant, "subscription_id": b}
            protected_stage.scoped_federation_stage(directory, manifest, "federation-identity")
            with self.assertRaisesRegex(ValueError, "outside"):
                protected_stage.scoped_federation_stage(directory, manifest | {"subscription_id": other}, "federation-identity")
            (directory / "identity.inputs.json").touch()
            with self.assertRaisesRegex(ValueError, "separate run"):
                protected_stage.scoped_federation_stage(directory, manifest, "federation-identity")

    def test_route_review_and_cleanup_refuse_other_resources(self):
        stage = "federation-publish-gateway"
        manifest = {"run": "eg-123456789abc", "subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                    "region": "eastus"}
        origin = "https://federation.example.invalid"
        parameters = {"federation": {"origin": origin}}
        gateway = protected_stage.rg_scope(manifest) + "/providers/Microsoft.ApiManagement/service/" + manifest["run"] + "-apim"
        attributes = {
            "azapi_resource.federation[0]": {
                "name": "hf-lab", "parent_id": gateway, "body": {"properties": {
                    "path": "hf-lab", "type": "mcp", "protocols": ["https"], "backendId": "hf-lab",
                    "subscriptionRequired": False, "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}},
                }},
            },
            "azurerm_api_management_backend.federation[0]": {
                "name": "hf-lab", "api_management_name": manifest["run"] + "-apim", "url": origin,
            },
        }
        rows = {address: ProtectedStageTest.change(address.split(".", 1)[0], attributes.get(address, {}))
                | {"address": address} for address in protected_stage.FEDERATION_CREATES[stage]}
        plan = {"variables": {"federation": {"value": parameters["federation"]}}, "resource_changes": list(rows.values())}
        self.assertEqual(len(protected_stage.review(plan, stage, manifest, parameters)), 4)
        row = rows["azapi_resource.federation[0]"]
        row["address"] = "azapi_resource.other"
        with self.assertRaisesRegex(ValueError, "approved isolated resources"):
            protected_stage.review(plan, stage, manifest, parameters)
        row.update(type="azapi_resource", change={
            "actions": ["delete"], "before": {"id": protected_stage.rg_scope(manifest) + "/providers/test/x"},
        })
        with self.assertRaisesRegex(ValueError, "outside the federation route"):
            protected_stage.review_removal({"resource_changes": [row]}, manifest, "detach", {}, federation=True)


class FederationCallbackTest(unittest.TestCase):
    def test_only_previously_empty_redirects_can_be_bound(self):
        manifest = {"run": "eg-123456789abc"}
        uri = "https://fixture.example/oauth"
        parameters = {"clients": {"foundry": {"kind": "web", "redirect_uri": uri}}}
        before = {"display_name": "eg-123456789abc-foundry", "sign_in_audience": "AzureADMyOrg",
                  "web": [{"redirect_uris": [], "logout_url": None}]}
        after = before | {"web": [before["web"][0] | {"redirect_uris": [uri]}]}
        row = ProtectedStageTest.change("azuread_application", after)
        row.update(address='azuread_application.client["foundry"]', index="foundry")
        row["change"].update(actions=["update"], before=before)
        plan = {"variables": {"clients": {"value": parameters["clients"]}}, "resource_changes": [row]}
        self.assertEqual(protected_stage.review(plan, "federation-callbacks", manifest, parameters), [row["address"]])
        after["sign_in_audience"] = "AzureADMultipleOrgs"
        with self.assertRaisesRegex(ValueError, "previously empty"):
            protected_stage.review(plan, "federation-callbacks", manifest, parameters)
        after["sign_in_audience"] = "AzureADMyOrg"
        before["web"][0]["redirect_uris"] = ["https://original.example/oauth"]
        with self.assertRaisesRegex(ValueError, "previously empty"):
            protected_stage.review(plan, "federation-callbacks", manifest, parameters)


class GeneratedActionGroupTest(unittest.TestCase):
    def test_only_the_verified_generated_action_group_is_removed(self):
        from tempfile import TemporaryDirectory
        from unittest.mock import patch

        manifest = {"run": "eg-123456789abc", "subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
                    "expires_at": "2026-12-20T04:00:00Z"}
        scope = protected_stage.rg_scope(manifest)
        action_id = scope + "/providers/Microsoft.Insights/actionGroups/Application Insights Smart Detection"
        record = {"id": action_id, "location": "Global", "type": "Microsoft.Insights/ActionGroups",
                  "properties": {"groupShortName": "SmartDetect", "armRoleReceivers": [{}, {}]}}
        history = [{"operationName": {"value": "Microsoft.Insights/actionGroups/write"}, "status": {"value": "Succeeded"},
                    "resourceId": action_id, "eventTimestamp": "2026-12-20T02:30:00Z"}]
        group = {"id": scope, "tags": protected_stage.run_tags(manifest)}
        with TemporaryDirectory() as temporary:
            directory = Path(temporary)
            protected_stage.write_once(directory / "gateway.started.json", {"utc": "2026-12-20T02:00:00Z"})
            with patch.object(protected_stage, "az", side_effect=[[{"id": action_id}], group, record, history]), \
                    patch.object(protected_stage, "command") as run:
                self.assertEqual(protected_stage.cleanup_generated_action_group(directory, manifest, "gateway"), {action_id.lower()})
                args = run.call_args.args
                self.assertEqual(args[:5], ("az", "resource", "delete", "--ids", action_id))
            with patch.object(protected_stage, "command") as run:
                self.assertEqual(protected_stage.cleanup_generated_action_group(directory, manifest, "gateway"),
                                 {action_id.lower()})
                run.assert_not_called()
            (directory / "generated-action-group-cleanup.json").unlink()
            record["properties"]["emailReceivers"] = [dict(name="unexpected")]
            with patch.object(protected_stage, "az", side_effect=[[{"id": action_id}], group, record, history]), \
                    patch.object(protected_stage, "command") as run:
                with self.assertRaisesRegex(ValueError, "cannot establish ownership"):
                    protected_stage.cleanup_generated_action_group(directory, manifest, "gateway")
                run.assert_not_called()
