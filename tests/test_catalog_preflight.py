from copy import deepcopy
import unittest
from urllib.parse import urlsplit
from uuid import uuid4

from catalog_preflight import collect, review, SOURCE_API


class CatalogPreflightTest(unittest.TestCase):
    def setUp(self):
        self.tenant, self.sub, self.team = (str(uuid4()) for _ in range(3))
        self.provider = f"/subscriptions/{self.sub}/providers/Microsoft.ApiCenter"
        self.team_provider = f"/subscriptions/{self.team}/providers/Microsoft.ApiCenter"
        self.center = f"/subscriptions/{self.sub}/resourceGroups/lab/providers/Microsoft.ApiCenter/services/catalog"
        self.sources = self.center + "/workspaces/default/apiSources"
        service = f"/subscriptions/{self.team}/resourceGroups/team/providers/Microsoft.ApiManagement/service/"
        self.gateway, self.next_gateway = service + "approved", service + "next"
        self.azure = {
            self.provider: self.provider_response(self.provider),
            self.team_provider: self.provider_response(self.team_provider),
            self.provider + "/services": {"value": [{
                "id": self.center, "location": "eastus", "sku": {"name": "Free"},
            }]},
            self.team_provider + "/services": {"value": []},
            self.sources: {"value": []},
            self.gateway: {"id": self.gateway, "sku": {"name": "StandardV2"}},
            self.next_gateway: {"id": self.next_gateway, "sku": {"name": "Developer"}},
        }
        self.approval = {
            "tenant_id": self.tenant, "center_id": self.center, "location": "East US",
            "publication_mode": "curated", "portal_owner": "platform", "visibility_evidence": "ticket-123",
            "audience": ["sandbox-readers"], "environment": "sandbox", "audience_environment": "sandbox",
            "full_inventory_approved": True, "restricted_audience": True, "proposed_apim_sources": [],
        }
        self.requests = []

    @staticmethod
    def provider_response(resource):
        return {"id": resource, "registrationState": "Registered",
                "resourceTypes": [{"resourceType": "services", "locations": ["East US"]}]}

    def fetch(self, scope, *args):
        if args == ("account", "show"):
            return {"id": scope["subscription_id"], "tenantId": self.tenant,
                    "environmentName": "AzureCloud", "state": "Enabled"}
        self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
        target = urlsplit(args[-1])
        self.assertEqual(target.path.split("/")[2], scope["subscription_id"])
        self.requests.append(target)
        return self.azure[target.path]

    def capture(self):
        return collect(self.tenant, [self.sub, self.team], [self.gateway, self.next_gateway], self.fetch)

    def add_source(self, gateway):
        self.azure[self.sources]["value"].append({
            "id": self.sources + "/source", "name": "source", "properties": {
                "azureApiManagementSource": {"resourceId": gateway},
                "linkState": {"state": "syncing"}, "importSpecification": "never",
            },
        })

    def test_curated_free_center_needs_no_apim_integration(self):
        result = review(self.capture(), self.approval)
        self.assertTrue(result["eligible_for_owner_review"])
        self.assertEqual(result["billing_status"], "free_tier_observed")
        self.assertEqual(result["source_mode"], "fixture")
        self.assertFalse(result["posted_cost_verified"])
        query = next(target.query for target in self.requests if target.path == self.sources)
        self.assertEqual(query, f"api-version={SOURCE_API}")

    def test_raw_source_count_also_counts_other_integration_kinds(self):
        self.azure[self.sources]["value"] = [{"id": self.sources + "/git", "name": "git", "properties": {}}]
        approval = self.approval | {
            "publication_mode": "restricted_sync", "restricted_audience": False,
            "proposed_apim_sources": [self.gateway], "audience_environment": "production",
        }
        receipt = review(self.capture(), approval)
        self.assertEqual(receipt["projected_sources"], 2)
        self.assertCountEqual(receipt["findings"], [
            "audience_or_environment_unverified", "raw_sync_requires_restricted_audience",
            "raw_sync_source_visibility_unverified", "source_quota_exceeded",
        ])

    def test_standard_benefit_requires_existing_eligible_source_and_separate_billing_evidence(self):
        self.azure[self.provider + "/services"]["value"][0]["sku"]["name"] = "Standard"
        self.add_source(self.gateway)
        review_input = self.approval | {"publication_mode": "restricted_sync", "source_visibility_evidence": "review-1"}
        proof = self.capture()
        self.assertFalse(review(proof, review_input)["eligible_for_owner_review"])
        review_input["billing_evidence"] = {
            "evidence_reference": "billing-1", "owner": "billing-operator",
            "apim_id": self.gateway, "status": "owner_verified_active_benefit",
        }
        self.assertTrue(review(proof, review_input)["eligible_for_owner_review"])
        wrong_sku = deepcopy(proof)
        wrong_sku["apim"][self.gateway.lower()]["sku"] = "Developer"
        self.assertFalse(review(wrong_sku, review_input)["eligible_for_owner_review"])

    def test_refuses_out_of_scope_pagination_and_apim_before_reading_it(self):
        self.azure[self.sources]["nextLink"] = "https://management.azure.com/incorrect?api-version=" + SOURCE_API
        with self.assertRaisesRegex(ValueError, "pagination left"):
            self.capture()
        self.requests.clear()
        with self.assertRaisesRegex(ValueError, "outside"):
            collect(self.tenant, [self.sub], [self.gateway], self.fetch)
        self.assertEqual(self.requests, [])
