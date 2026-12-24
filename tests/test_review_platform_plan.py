from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from review_platform_plan import review


class PlatformPlanTests(unittest.TestCase):
    def setUp(self):
        self.gateway = {"address": "module.platform.azapi_resource.amsv2", "mode": "managed",
                        "change": {"actions": ["no-op"], "before": {"id": "synthetic-id"},
                                   "after": {"id": "synthetic-id"}}}
        self.route = {"address": "module.pilot.azapi_resource.route", "mode": "managed",
                      "change": {"actions": ["create"]}}
        self.plan = {"format_version": "1.2", "errored": False, "applyable": True, "complete": True,
                     "resource_changes": [self.gateway, self.route]}
        self.scope = {"environment": "SCR", "protected": {self.gateway["address"]: "synthetic-id"},
                      "changes": {self.route["address"]: "create"}}

    def test_approved_create_preserves_gateway(self):
        self.assertEqual(review(self.plan, self.scope), {"environment": "SCR", "protected_count": 1,
                                                        "create_count": 1, "update_count": 0})

    def test_refuses_protected_replacement_and_wrong_identity(self):
        for change in ({"actions": ["delete", "create"]}, {"actions": ["create", "delete"]},
                       self.gateway["change"] | {"after": {"id": "other"}}):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, "protected"):
                review(self.plan | {"resource_changes": [self.gateway | {"change": change}, self.route]}, self.scope)

    def test_refuses_import_move_drift_missing_and_extra_changes(self):
        for altered in (
            self.plan | {"resource_changes": [self.gateway]},
            self.plan | {"resource_changes": [self.route]},
            self.plan | {"resource_changes": [self.gateway, self.route, self.route | {"address": "other"}]},
            self.plan | {"resource_changes": [self.gateway | {"previous_address": "old"}, self.route]},
            self.plan | {"resource_changes": [self.gateway, self.route | {"change": {"actions": ["create"],
                                                                                      "importing": {"id": "x"}}}]},
            self.plan | {"resource_drift": [self.gateway]},
            self.plan | {"complete": False},
        ):
            with self.subTest(altered=altered), self.assertRaises(ValueError):
                review(altered, self.scope)
