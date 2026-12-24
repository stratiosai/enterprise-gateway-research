from copy import deepcopy
from pathlib import Path
import unittest
from xml.etree import ElementTree

from catalog_release import document_hash
from http_release import API, HOLD, OPERATION, POLICY, render, review
from mcp_plan_review import PROVIDER
from publish import load, proposal, validate_declaration

ROOT = Path(__file__).resolve().parents[1]


class StagedHTTPReleaseTest(unittest.TestCase):
    def setUp(self):
        self.manifest = load(ROOT / "examples/team-onboarding/http-manifest.yaml")
        self.registry = load(ROOT / "examples/team-onboarding/http-registry.yaml")
        self.policy = (ROOT / "examples/team-api-policy.xml").read_bytes()
        self.promotion = proposal(self.manifest, self.registry)
        self.digest = document_hash(self.promotion)
        self.handoff = render(self.manifest, self.registry, self.promotion, self.digest, "status", self.policy)
        self.pinned = document_hash(self.handoff)

    def plan(self):
        inputs = self.handoff["terraform_inputs"]
        route = inputs["route"]
        parent = self.handoff["apim_api_id"]
        api = {"type": "http", "path": route["path"], "displayName": route["display_name"], "protocols": ["https"],
               "serviceUrl": route["service_url"], "subscriptionRequired": False}
        resources = [
            ("route", API, inputs["gateway_id"], route["name"], api),
            ("staged_policy", POLICY, parent, "policy", {"format": "rawxml", "value": HOLD.read_text()}),
            ("operation", OPERATION, parent, "read-status", {"displayName": "read-status", "method": "GET",
                                                             "urlTemplate": "/status"}),
        ]
        return {"resource_changes": [
            {"address": f"azapi_resource.{address}", "mode": "managed", "type": "azapi_resource",
             "provider_name": PROVIDER, "change": {"actions": ["create"], "after": {
                 "parent_id": scope, "type": resource_type, "name": name, "body": {"properties": properties}}}}
            for address, resource_type, scope, name, properties in resources]}

    def test_renders_exact_approved_operations_and_staging_receipt(self):
        self.assertEqual(self.handoff["terraform_inputs"]["operations"],
                         {"read-status": {"method": "GET", "path": "/status"}})
        item, = self.handoff["catalog"].values()
        self.assertEqual(item["kind"], "rest")
        self.assertTrue(item["publish_after_runtime_verification"])
        self.assertEqual(self.handoff["validation_cases"][0]["staged_backend_calls"], 0)
        inbound = ElementTree.fromstring(HOLD.read_text()).find("inbound")
        self.assertEqual(inbound[0].tag, "return-response")
        report = review(self.handoff, self.pinned, self.plan())
        self.assertEqual(report["operations_verified"], 1)
        self.assertFalse(report["deployment_performed"])
        self.assertFalse(report["runtime_verified"])

    def test_rejects_drift_and_unreviewed_http_operations(self):
        changed = deepcopy(self.manifest)
        changed["routes"][0]["operations"][0]["method"] = "POST"
        with self.assertRaisesRegex(ValueError, "differ from the approved backend"):
            proposal(changed, self.registry)
        changed["routes"][0]["operations"].append({"name": "other", "method": "POST", "path": "/status"})
        with self.assertRaisesRegex(ValueError, "unique names and method/path"):
            validate_declaration(changed)
        with self.assertRaisesRegex(ValueError, "policy differs"):
            render(self.manifest, self.registry, self.promotion, self.digest, "status", self.policy + b"\n")

    def test_rejects_missing_hold_unapproved_methods_and_extra_grants(self):
        plan = self.plan()
        plan["resource_changes"].pop(1)
        with self.assertRaisesRegex(ValueError, "missing the API, deny policy"):
            review(self.handoff, self.pinned, plan)
        for index, change in ((1, {"value": "<policies />"}), (2, {"method": "POST"})):
            plan = self.plan()
            plan["resource_changes"][index]["change"]["after"]["body"]["properties"].update(change)
            with self.assertRaisesRegex(ValueError, "changes the approved request body"):
                review(self.handoff, self.pinned, plan)
        plan = self.plan()
        plan["resource_changes"].append({"address": "azurerm_role_assignment.extra", "type": "azurerm_role_assignment",
                                         "mode": "managed", "change": {"actions": ["create"], "after": {}}})
        with self.assertRaisesRegex(ValueError, "only create the exact staged API"):
            review(self.handoff, self.pinned, plan)
