from copy import deepcopy
from datetime import timedelta
import unittest

from catalog_source import body, prepare, readback
from scenario import utc
import test_catalog_preflight


class CatalogSourceTest(unittest.TestCase):
    def setUp(self):
        self.fixture = test_catalog_preflight.CatalogPreflightTest()
        self.fixture.setUp()
        self.inventory = self.fixture.capture()
        self.approval = self.fixture.approval | {
            "publication_mode": "restricted_sync", "source_visibility_evidence": "source-review-1",
            "proposed_apim_sources": [self.fixture.gateway],
        }
        self.access = {
            "catalog_id": self.fixture.center, "apim_id": self.fixture.gateway, "tenant_id": self.fixture.tenant,
            "assignment_matches": True, "visible_read_without_policy_writes": True,
            "observed_at": utc().isoformat(), "source_mode": "fixture",
        }
        self.request = {"apim_id": self.fixture.gateway, "name": "team-source", "environment": "team-design"}
        self.environment_id = self.fixture.center + "/workspaces/default/environments/team-design"
        self.fixture.azure[self.environment_id] = {"id": self.environment_id, "properties": {"kind": "development"}}

    def prepare(self, inventory=None, access=None):
        return prepare(inventory or self.inventory, self.approval, access or self.access,
                       self.request, self.fixture.fetch)

    def test_reconstructs_source_configuration_and_keep_sync_unverified(self):
        handoff = self.prepare()
        self.assertFalse(handoff["integration_performed"])
        source = handoff["source_id"]
        properties = body(handoff["terraform_inputs"]["link"])["properties"]
        self.fixture.azure[source] = {"id": source, "properties": properties | {
            "linkState": {"state": "syncing", "lastUpdatedOn": utc().isoformat()},
        }}
        receipt = readback(handoff, self.fixture.fetch)
        self.assertTrue(receipt["configuration_verified"])
        self.assertEqual(receipt["link_state"], "syncing")
        self.assertFalse(receipt["sync_convergence_verified"])
        self.fixture.azure[source]["properties"]["importSpecification"] = "always"
        with self.assertRaisesRegex(ValueError, "differs from the reviewed link"):
            readback(handoff, self.fixture.fetch)

    def test_refuses_stale_or_write_capable_identity(self):
        for changed in (
            {"visible_read_without_policy_writes": False},
            {"observed_at": (utc() - timedelta(hours=2)).isoformat()},
        ):
            with self.subTest(changed=changed), self.assertRaisesRegex(ValueError, "reader review"):
                self.prepare(access=self.access | changed)

    def test_refuses_a_source_added_since_the_catalog_inventory(self):
        self.fixture.add_source(self.fixture.gateway)
        with self.assertRaisesRegex(ValueError, "source inventory changed"):
            self.prepare()

    def test_refuses_an_environment_already_used_by_another_source(self):
        inventory = deepcopy(self.inventory)
        center = inventory["centers"][self.fixture.center.lower()]
        center["tier"] = "Standard"
        self.approval["billing_evidence"] = {
            "owner": "billing-owner", "evidence_reference": "billing-1",
            "apim_id": self.fixture.next_gateway, "status": "owner_verified_active_benefit",
        }
        inventory["apim"][self.fixture.next_gateway.lower()]["sku"] = "StandardV2"
        center["sources"] = [{
            "id": self.fixture.sources + "/another", "apim_id": self.fixture.next_gateway,
            "target_environment_id": self.environment_id, "link_state": "syncing",
        }]
        with self.assertRaisesRegex(ValueError, "must be unoccupied"):
            self.prepare(inventory=inventory)
