from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import federation_access as access


class FederationAccessTest(unittest.TestCase):
    def setUp(self):
        self.tenant = str(uuid4())
        self.subs = {side: str(uuid4()) for side in access.SIDES}
        self.binding = {"tenant_id": self.tenant, "routes": {
            side: {"subscription_id": self.subs[side], "run": f"eg-{index:012x}",
                   "release_principal": str(uuid4()), "investigator_principal": str(uuid4())}
            for index, side in enumerate(access.SIDES, 1)
        }}

    def test_rejects_reused_release_identity_before_any_read(self):
        platform, domain = (self.binding["routes"][side] for side in access.SIDES)
        domain["release_principal"] = platform["release_principal"]
        query = Mock()
        with self.assertRaisesRegex(ValueError, "separate release"):
            access.verify(self.binding, approved_tenant=self.tenant, approved=self.subs, query=query)
        query.assert_not_called()

    def test_cross_subscription_roles_are_evaluated_at_exact_route_scope(self):
        targets = access.scope_targets(self.binding, self.subs)
        owner = targets["platform"]["release_principal"]
        subscription = targets["platform"]["subscription"]
        scope = targets["platform"]["scopes"]["policy"]
        role_id = f"/subscriptions/{subscription}/providers/microsoft.authorization/roledefinitions/{uuid4()}"
        role = {"actions": ["Microsoft.ApiManagement/service/apis/policies/*"],
                "notActions": ["Microsoft.ApiManagement/service/apis/policies/delete"],
                "dataActions": [], "notDataActions": []}

        def query(*args):
            if args[:2] == ("account", "show"):
                return {"id": args[-1], "tenantId": self.tenant, "state": "Enabled", "environmentName": "AzureCloud"}
            self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
            url = urlsplit(args[4])
            self.assertEqual(url.netloc, "management.azure.com")
            self.assertIn(f"/subscriptions/{args[-1]}/", url.path)
            if url.path.endswith("/providers/Microsoft.ApiManagement"):
                return {"namespace": "Microsoft.ApiManagement", "registrationState": "Registered"}
            if url.path == role_id:
                return {"id": role_id, "properties": {"permissions": [role]}}
            filter_value = parse_qs(url.query)["$filter"][0]
            self.assertTrue(filter_value.startswith("atScope() and assignedTo("))
            if url.path.startswith(scope + "/") and owner in filter_value:
                return {"value": [{"properties": {"scope": scope, "roleDefinitionId": role_id, "principalId": owner}}]}
            return {"value": []}

        result = access.verify(self.binding, approved_tenant=self.tenant, approved=self.subs, query=query)
        self.assertEqual(result["access"]["platform.release.on.platform.policy"]["checks"],
                         {"publish": "unconditional_assignment", "delete": "no_visible_grant",
                          "delegate": "no_visible_grant"})
        self.assertEqual(result["access"]["platform.release.on.domain.policy"]["checks"]["publish"], "no_visible_grant")
        self.assertEqual(result["effective_permissions"], "requires_independent_live_probes")

    def test_permission_subtraction_is_local_to_its_role(self):
        action = "microsoft.apimanagement/service/apis/policies/write"
        self.assertFalse(access.grants({"actions": ["*"], "notActions": [action]}, "actions", action))
        self.assertTrue(access.grants({"actions": [action], "notActions": []}, "actions", action))

    def test_gateway_state_snapshots_require_distinct_lineages_and_exact_resources(self):
        targets = access.scope_targets(self.binding, self.subs)
        receipts = {}
        for side, binding in targets.items():
            scopes = binding["scopes"]
            managed = {"azurerm_api_management": scopes["policy"].split("/apis/")[0],
                       "azurerm_log_analytics_workspace": scopes["workspace"]}
            receipts[side] = ({"version": 4, "serial": 1, "lineage": str(uuid4()), "resources": [
                {"mode": "managed", "type": kind, "instances": [{"attributes": {"id": identifier}}]}
                for kind, identifier in managed.items()
            ]}, "digest")
        self.assertEqual(set(access.review_states(self.binding, self.subs, receipts)), set(access.SIDES))
        receipts["platform"][0]["lineage"] = receipts["domain"][0]["lineage"]
        with self.assertRaisesRegex(ValueError, "share a lineage"):
            access.review_states(self.binding, self.subs, receipts)
        receipts["platform"][0]["resources"].pop()
        with self.assertRaisesRegex(ValueError, "state ownership"):
            access.review_states(self.binding, self.subs, receipts)
