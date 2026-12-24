import copy
import unittest

from review_model_cutover import MODEL_CHILDREN, ROLE_ADDRESS, review


class ModelCutoverTest(unittest.TestCase):
    def setUp(self):
        self.module = 'module.gateway_model["model-router-model"]'
        self.baseline = {
            "destination_module": self.module,
            "children": {
                name: {"source": f"module.model-router-model.{kind}.{name}", "id": f"fixture-{name}"}
                for name, kind in MODEL_CHILDREN.items()
            },
            "role": {
                "application_object_id": "10000000-0000-0000-0000-000000000001",
                "role_id": "10000000-0000-0000-0000-000000000002",
                "value": "model.router.access",
            },
        }
        app = "/applications/" + self.baseline["role"]["application_object_id"]
        role = self.baseline["role"]["role_id"]
        self.plan = {
            "format_version": "1.2", "complete": True, "errored": False, "resource_changes": [
                self.row(f"{self.module}.{kind}.{name}", kind, {"id": item["id"]}, item["source"])
                for name, item in self.baseline["children"].items()
                for kind in [MODEL_CHILDREN[name]]
            ] + [self.row(ROLE_ADDRESS, "azuread_application_app_role", {
                "application_id": app, "role_id": role, "id": f"{app}/appRoles/{role}",
                "value": "model.router.access",
            })],
        }

    @staticmethod
    def row(address, kind, values, source=None):
        row = {
            "address": address, "type": kind, "mode": "managed",
            "change": {"actions": ["no-op"], "before": values, "after": values.copy()},
        }
        if source:
            row["previous_address"] = source
        return row

    def test_accepts_only_five_moves_and_an_existing_role(self):
        receipt = review(self.plan, self.baseline)
        self.assertEqual(receipt["verified_state_moves"], 5)
        self.assertEqual(receipt["verified_resources"], 6)
        self.assertFalse(receipt["runtime_verified"])

    def test_denies_changed_resource_source_identity_or_assignment(self):
        for field, value in (
            ("previous_address", "module.other.azurerm_api_management_api.api"),
            ("type", "azapi_resource"),
            ("address", "module.unreviewed.azurerm_api_management_api.api"),
        ):
            with self.subTest(field=field):
                plan = copy.deepcopy(self.plan)
                plan["resource_changes"][0][field] = value
                with self.assertRaises(ValueError):
                    review(plan, self.baseline)

        for change in (
            {"actions": ["delete", "create"]}, {"actions": ["update"]},
            {"importing": {"id": "fixture-role"}},
        ):
            with self.subTest(change=change):
                plan = copy.deepcopy(self.plan)
                plan["resource_changes"][-1]["change"].update(change)
                with self.assertRaises(ValueError):
                    review(plan, self.baseline)

        self.plan["resource_changes"].append({
            "address": "azuread_app_role_assignment.unreviewed", "mode": "managed",
            "change": {"actions": ["create"]},
        })
        with self.assertRaises(ValueError):
            review(self.plan, self.baseline)

    def test_denies_drift_partial_plan_missing_resource_and_output_update(self):
        for extra in (
            {"resource_drift": [self.plan["resource_changes"][0]]},
            {"complete": False}, {"deferred_changes": [{"reason": "unknown"}]},
            {"resource_changes": self.plan["resource_changes"][1:]},
            {"output_changes": {"gateway": {"actions": ["update"]}}},
        ):
            with self.subTest(keys=tuple(extra)), self.assertRaises(ValueError):
                review(self.plan | extra, self.baseline)
