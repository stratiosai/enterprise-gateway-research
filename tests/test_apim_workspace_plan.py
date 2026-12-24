from copy import deepcopy
import json
from pathlib import Path
import unittest

from review_apim_workspace_plan import review


class WorkspaceFoundationPlanTest(unittest.TestCase):
    def setUp(self):
        inputs_path = (Path(__file__).resolve().parents[1] /
                       "infra/modules/apim-workspace-pilot/tests/example-inputs.json")
        self.inputs = json.loads(inputs_path.read_text())
        self.plan = {
            "resource_changes": [
                {
                    "address": f'azapi_resource.workspace["{name}"]',
                    "mode": "managed",
                    "type": "azapi_resource",
                    "change": {"actions": ["create"], "before": None, "after": {
                        "name": name,
                        "parent_id": self.inputs["service_id"],
                        "type": "Microsoft.ApiManagement/service/workspaces@2024-05-01",
                        "body": {"properties": {
                            "description": "Platform-owned isolation pilot", "displayName": display,
                        }},
                    }},
                }
                for name, display in self.inputs["workspaces"].items()
            ]
        }

    def test_rehearsal_is_distinct_from_a_complete_saved_plan(self):
        receipt = review(self.plan, self.inputs, mock=True)
        self.assertEqual(receipt["workspace_creates"], 2)
        self.assertFalse(receipt["runtime_verified"])
        with self.assertRaises(ValueError):
            review(self.plan, self.inputs)
        completed = dict(self.plan, complete=True, errored=False)
        self.assertEqual(review(completed, self.inputs)["source"], "saved-terraform-plan")

    def test_refuses_extra_grant_wrong_parent_and_omitted_workspace(self):
        extra = deepcopy(self.plan)
        extra["resource_changes"].append({
            "address": "azurerm_role_assignment.unreviewed", "mode": "managed", "change": {"actions": ["create"]},
        })
        wrong_parent = deepcopy(self.plan)
        wrong_parent["resource_changes"][0]["change"]["after"]["parent_id"] = "/foreign"
        missing = {"resource_changes": self.plan["resource_changes"][:1]}
        for invalid in (extra, wrong_parent, missing):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                review(invalid, self.inputs, mock=True)
