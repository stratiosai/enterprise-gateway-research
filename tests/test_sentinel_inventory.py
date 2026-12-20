from datetime import timedelta
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from scenario import utc
from sentinel_inventory import inventory, read_role_evidence
from tenant_preflight import ReadFailure


class SentinelInventoryTest(unittest.TestCase):
    tenant = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    security = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    workload = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    workspace = f"/subscriptions/{security}/resourcegroups/approved/providers/microsoft.operationalinsights/workspaces/soc-east"
    alternative = f"/subscriptions/{workload}/resourcegroups/approved/providers/microsoft.operationalinsights/workspaces/lab-east"
    source = f"/subscriptions/{workload}/resourcegroups/team/providers/microsoft.insights/components/gateway"

    def setUp(self):
        self.subscriptions = [self.security, self.workload]
        self.roles = {self.workspace: {"role": "primary", "source_reference": "private-owner-evidence"},
                      self.alternative: {"role": "secondary", "source_reference": "private-owner-evidence"}}
        self.destination = self.workspace
        self.destination_readable = True
        self.location = "eastus"

    def azure(self, *args):
        subscription = args[args.index("--subscription") + 1]
        if args[:2] == ("account", "show"):
            return {"id": subscription, "tenantId": self.tenant, "state": "Enabled", "environmentName": "AzureCloud"}
        if args[:2] == ("resource", "list"):
            if subscription == self.workload:
                raise ReadFailure("permission_denied")
            return []
        self.assertEqual(args[2], "get")
        identifier = args[4].removeprefix("https://management.azure.com").split("?")[0]
        if identifier in {self.workspace, self.alternative}:
            return {"id": identifier, "location": "eastus", "properties": {"retentionInDays": 30}}
        if identifier.endswith("/onboardingStates/default"):
            if not self.destination_readable and identifier.startswith(self.workspace):
                raise ReadFailure("permission_denied")
            return {"id": identifier}
        if identifier.endswith("/dataConnectors"):
            return {"value": []}
        if identifier.endswith("/alertRules"):
            return {"value": [{"kind": "Scheduled", "properties": {"enabled": True}}]}
        self.assertEqual(identifier, self.source)
        return {"id": identifier, "location": self.location,
                "properties": {"WorkspaceResourceId": self.destination, "InstrumentationKey": "must not be retained"}}

    def configured(self, roles=None):
        return inventory(self.tenant, self.subscriptions, [self.workspace, self.alternative],
                         roles if roles is not None else self.roles, target=self.workspace,
                         components=[self.source], query=self.azure)

    def test_exact_mapping_and_approved_primary_make_the_configuration_review_match(self):
        result = self.configured()
        self.assertTrue(result["workspace_configuration_review_matched"])
        self.assertFalse(result["live_incident_and_ingestion_verified"])
        self.assertEqual(result["target_sources"][0]["workspace"], self.workspace)
        self.assertNotIn("InstrumentationKey", result["target_sources"][0])

    def test_arm_onboarding_does_not_establish_defender_primary_role(self):
        result = self.configured({})
        self.assertEqual(result["workspaces"][self.workspace]["sentinel_onboarding"], "observed")
        self.assertIsNone(result["observed_defender_primary"])
        self.assertFalse(result["workspace_configuration_review_matched"])

    def test_cross_region_misdirected_or_permission_hidden_workspace_cannot_match(self):
        for destination, region, readable in (
            (self.alternative, "eastus", True), (self.workspace, "westeurope", True),
            (self.workspace, "eastus", False),
        ):
            with self.subTest(destination=destination, region=region, readable=readable):
                self.destination, self.location, self.destination_readable = destination, region, readable
                self.assertFalse(self.configured()["workspace_configuration_review_matched"])

    def test_discovery_distinguishes_empty_subscription_from_denied_read(self):
        result = inventory(self.tenant, self.subscriptions, [], {}, query=self.azure)
        self.assertEqual(result["subscriptions"], {self.security: "no_visible_workspaces",
                                                  self.workload: "permission_denied"})

    def test_stale_role_evidence_and_multiple_primary_assignments_rejected(self):
        now = utc()
        document = {"tenant_id": self.tenant, "observed_at": (now - timedelta(days=2)).isoformat(),
                    "workspaces": [{"id": self.workspace, **self.roles[self.workspace]}]}
        with self.assertRaisesRegex(ValueError, "recent UTC"):
            read_role_evidence(document, self.tenant, self.subscriptions, now)
        document["observed_at"] = now.isoformat()
        document["workspaces"].append({"id": self.alternative, **self.roles[self.workspace]})
        with self.assertRaisesRegex(ValueError, "more than one primary"):
            read_role_evidence(document, self.tenant, self.subscriptions, now)

