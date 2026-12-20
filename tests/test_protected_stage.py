from copy import deepcopy
from pathlib import Path
import sys
import unittest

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

    def test_one_developer_gateway_review(self):
        self.assertEqual(len(self.verify()), 3)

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

    def test_campaign_reservation_combines_prior_run_estimates(self):
        from decimal import Decimal
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as directory:
            root = Path(directory)
            prior = root / "eg-aaaaaaaaaaaa"
            prior.mkdir()
            (prior / "cost-binding.json").write_text('{"reserved_usd":"30.00"}')
            protected_stage.validate_campaign_reservation(root / "eg-bbbbbbbbbbbb", Decimal("20.00"))
            with self.assertRaisesRegex(ValueError, "combined"):
                protected_stage.validate_campaign_reservation(root / "eg-bbbbbbbbbbbb", Decimal("20.01"))

    def test_free_catalog_cannot_change_plan_or_scope(self):
        manifest = self.manifest | {"subscription_id": "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"}
        identity_scope = protected_stage.rg_scope(manifest)
        row = self.change("azapi_resource", {
            "type": "Microsoft.ApiCenter/services@2024-03-01",
            "name": manifest["run"] + "-inventory", "parent_id": identity_scope,
            "location": "eastus", "body": {"sku": {"name": "Free"}},
        })
        plan = {"variables": self.plan["variables"], "resource_changes": [row]}
        self.assertEqual(protected_stage.review(plan, "catalog-free", manifest, self.parameters),
                         ["azapi_resource.test"])
        row["change"]["after"]["body"]["sku"]["name"] = "Standard"
        with self.assertRaisesRegex(ValueError, "Free API Center"):
            protected_stage.review(plan, "catalog-free", manifest, self.parameters)
