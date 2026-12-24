from copy import deepcopy
import unittest
from uuid import uuid4

from publish import ROOT, digest, load, proposal, release_diff
from release_review import classify


class ReleaseReviewTest(unittest.TestCase):
    def setUp(self):
        self.manifest = load(ROOT / "examples/team-onboarding/manifest.yaml")
        self.manifest["data_classification"] = "internal"
        self.registry = load(ROOT / "examples/team-onboarding/registry.yaml")
        self.backend = self.manifest["routes"][0]["backend"]
        self.registry["backends"][self.backend]["data_classification"] = "internal"
        self.proposed = deepcopy(self.manifest)
        self.next_registry = deepcopy(self.registry)

    def review(self):
        before = proposal(self.manifest, self.registry)
        after = proposal(self.proposed, self.next_registry)
        diff = release_diff(self.manifest, before, digest(before), self.proposed, after, digest(after))
        return classify(self.manifest, self.registry, self.proposed, self.next_registry, diff)

    def test_in_limit_decrease_and_unrelated_registry_edits_do_not_add_approval(self):
        self.proposed["budget"]["requests_per_minute"] -= 1
        self.next_registry["backends"]["another-team"] = {"owner": "another-team"}
        result = self.review()
        self.assertFalse(result["additional_review_required"])
        self.assertTrue(result["runtime_controls_required"])

    def test_a_client_expansion_and_origin_change_under_same_alias_require_review(self):
        client_id = str(uuid4())
        self.proposed["routes"][0]["authorization"]["clients"].append(client_id)
        backend = self.next_registry["backends"][self.backend]
        backend["authorization"]["clients"].append(client_id)
        backend["apim_backends"] = {"approved-gateway": "another-origin"}
        result = self.review()
        self.assertTrue(result["additional_review_required"])
        self.assertEqual({row["category"] for row in result["reasons"]}, {"authority", "destination-or-risk"})

    def test_platform_policy_bytes_change_requires_review_even_if_manifest_does_not(self):
        self.next_registry["native_mcp"] = {"sandbox": {"service-desk": {"tools": {"policy_sha256": "a" * 64}}}}
        result = self.review()
        self.assertEqual(result["reasons"], [{"category": "destination-or-risk", "change": "tools:platform-binding-changed"}])

    def test_classification_changes_require_matching_registry_and_review(self):
        self.proposed["data_classification"] = "confidential"
        with self.assertRaisesRegex(ValueError, "classification differs"):
            self.review()
        self.next_registry["backends"][self.backend]["data_classification"] = "confidential"
        receipt = self.review()
        self.assertEqual(receipt["reasons"], [{"category": "data-classification", "change": "classification-changed"}])

    def test_legacy_unclassified_active_route_and_clean_retirement(self):
        del self.manifest["data_classification"]
        del self.proposed["data_classification"]
        self.assertTrue(self.review()["additional_review_required"])
        self.proposed |= {"routes": [], "lifecycle": "retired"}
        receipt = self.review()
        self.assertFalse(receipt["additional_review_required"])
        self.assertEqual(receipt["removed_routes"], ["tools"])
        self.assertTrue(receipt["runtime_controls_required"])
