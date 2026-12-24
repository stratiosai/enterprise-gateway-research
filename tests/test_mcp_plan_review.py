from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from catalog_release import document_hash
from mcp_plan_review import PROVIDER, RESOURCE_TYPE, review


class McpPlanReviewTest(unittest.TestCase):
    def setUp(self):
        gateway = ("/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/lab"
                   "/providers/Microsoft.ApiManagement/service/platform")
        self.handoff = {"apim_api_id": gateway + "/apis/catalog-tools", "deployment_performed": False,
                        "terraform_inputs": {"gateway_id": gateway, "route": {
                            "name": "catalog-tools", "path": "catalog", "display_name": "Catalog tools",
                            "backend": "catalog-backend",
                        }}}
        self.pinned = document_hash(self.handoff)
        self.attrs = {"parent_id": gateway, "name": "catalog-tools", "type": RESOURCE_TYPE, "body": {
            "properties": {"type": "mcp", "path": "catalog", "displayName": "Catalog tools",
                           "protocols": ["https"], "backendId": "catalog-backend", "subscriptionRequired": False,
                           "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}}},
        }}
        self.change = {"actions": ["create"], "after": self.attrs}
        self.row = {"address": "module.catalog.azapi_resource.route", "mode": "managed",
                    "type": "azapi_resource", "provider_name": PROVIDER, "change": self.change}

    def check(self, *extra):
        return review(self.handoff, self.pinned, {"resource_changes": [self.row, *extra]})

    def test_binds_create_and_in_place_change_to_reviewed_target(self):
        receipt = self.check()
        self.assertEqual(receipt["terraform_route"], {"address": self.row["address"], "action": "create"})
        self.assertFalse(receipt["policy_deployment_verified"])
        self.change.update(actions=["update"], before=deepcopy(self.attrs))
        self.assertEqual(self.check()["terraform_route"]["action"], "update")
        self.change["before"]["parent_id"] += "-other"
        with self.assertRaisesRegex(ValueError, "different APIM resource"):
            self.check()

    def test_refuses_other_changes_replacement_and_body_drift(self):
        extra = self.row | {"address": "module.peer.azapi_resource.route"}
        extra["change"] = self.change | {"after": self.attrs | {"name": "peer"}}
        with self.assertRaisesRegex(ValueError, "outside the selected"):
            self.check(extra)
        self.change["actions"] = ["delete", "create"]
        with self.assertRaisesRegex(ValueError, "or replaces it"):
            self.check()
        self.change["actions"] = ["create"]
        self.attrs["body"]["properties"]["backendId"] = "other"
        with self.assertRaisesRegex(ValueError, "route body differs"):
            self.check()

    def test_refuses_unresolved_request_body_and_handoff_drift(self):
        self.change["after_unknown"] = {"body": {"properties": {"protocols": [True]}}}
        with self.assertRaisesRegex(ValueError, "route body differs"):
            self.check()
        self.handoff["promotion_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "differs from the reviewed artifact"):
            self.check()

    def test_can_require_the_approved_team_submission_receipt(self):
        plan = {"resource_changes": [self.row]}
        with self.assertRaisesRegex(ValueError, "approved team submission receipt"):
            review(self.handoff, self.pinned, plan, submission_review_sha="c" * 64)
        self.handoff["team_submission_review"] = {"receipt_sha256": "c" * 64, "run": "eg-123456789abc",
                                                  "rehearsal_plan_sha256": "d" * 64}
        updated = document_hash(self.handoff)
        verdict = review(self.handoff, updated, plan, submission_review_sha="c" * 64)
        self.assertEqual(verdict["team_submission_review"], self.handoff["team_submission_review"])
        with self.assertRaisesRegex(ValueError, "approved team submission receipt"):
            review(self.handoff, updated, plan, submission_review_sha="e" * 64)
