from copy import deepcopy
from pathlib import Path
import unittest

from catalog_release import document_hash
from mcp_plan_review import PROVIDER
from publish import load, proposal
from web_release import ROUTE, render, review

ROOT = Path(__file__).resolve().parents[1]


class StagedWebReleaseTest(unittest.TestCase):
    def setUp(self):
        self.manifest = load(ROOT / "examples/team-onboarding/web-manifest.yaml")
        self.registry = load(ROOT / "examples/team-onboarding/web-registry.yaml")

    def handoff(self):
        plan = proposal(self.manifest, self.registry)
        return render(self.manifest, self.registry, plan, document_hash(plan), "portal")

    def terraform(self, handoff):
        variables = handoff["terraform_inputs"]
        return {"resource_changes": [
            {"mode": "managed", "type": "azapi_resource", "provider_name": PROVIDER,
             "address": "azapi_resource.staged_route",
             "change": {"actions": ["create"], "after": {
                 "type": ROUTE, "parent_id": variables["endpoint_id"], "name": variables["route"]["name"],
                 "body": {"properties": deepcopy(handoff["planned_properties"])}}}}
        ]}

    def test_stages_session_prefix_and_exact_callback_without_cache_or_default_domain(self):
        handoff = self.handoff()
        self.assertEqual(handoff["planned_properties"]["patternsToMatch"],
                         ["/portal", "/portal/*", "/.auth/login/aad", "/.auth/login/aad/callback", "/.auth/logout"])
        self.assertEqual(handoff["application_session"]["redirect_uri"],
                         "https://service-desk-web.internal.example.com/.auth/login/aad/callback")
        self.assertFalse(handoff["catalog_publication_required"])
        result = review(handoff, document_hash(handoff), self.terraform(handoff))
        self.assertFalse(result["staged_route_enabled"])
        self.assertFalse(result["cache_configured"])
        self.assertFalse(result["application_session_changed"])
        self.assertFalse(result["default_hostname_linked"])
        self.manifest["routes"][0]["path"] = "/"
        self.assertEqual(self.handoff()["planned_properties"]["patternsToMatch"], ["/*"])

    def test_refuses_peer_host_origin_scope_and_callback_drift(self):
        baseline = deepcopy(self.registry)
        self.registry["routes"].append({"service": "other", "name": "proxy", "path": "/other",
                                        "host": self.manifest["routes"][0]["host"]})
        with self.assertRaisesRegex(ValueError, "domain to belong"):
            self.handoff()
        self.registry = deepcopy(baseline)
        backend = self.registry["backends"]["service-desk-web"]["front_door_by_environment"]["sandbox"]
        backend["origin_group"] = backend["origin_group"].replace("enterprise-edge-sandbox", "other-profile")
        with self.assertRaisesRegex(ValueError, "Front Door profile"):
            self.handoff()
        self.registry = baseline
        session = self.registry["backends"]["service-desk-web"]["front_door_by_environment"]["sandbox"]["session"]
        session["redirect_uri"] = "https://service-desk-web.azurewebsites.net/.auth/login/aad/callback"
        with self.assertRaisesRegex(ValueError, "Entra browser callback"):
            self.handoff()

    def test_plan_review_rejects_publication_caching_and_extra_resources(self):
        handoff = self.handoff()
        checksum = document_hash(handoff)
        for change in ({"enabledState": "Enabled"}, {"linkToDefaultDomain": "Enabled"},
                       {"patternsToMatch": ["/*"]}, {"cacheConfiguration": {"queryStringCachingBehavior": "IgnoreQueryString"}}):
            with self.subTest(change=change):
                plan = self.terraform(handoff)
                plan["resource_changes"][0]["change"]["after"]["body"]["properties"].update(change)
                with self.assertRaisesRegex(ValueError, "changes the disabled route"):
                    review(handoff, checksum, plan)
        plan = self.terraform(handoff)
        plan["resource_changes"].append({"address": "azurerm_role_assignment.extra", "type": "azurerm_role_assignment",
                                         "mode": "managed", "change": {"actions": ["create"], "after": {}}})
        with self.assertRaisesRegex(ValueError, "only create the exact Front Door route"):
            review(handoff, checksum, plan)
