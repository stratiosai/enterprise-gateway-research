import unittest
from urllib.parse import urlsplit
from uuid import uuid4

from catalog_role_review import collect, ROLE


class CatalogRoleReviewTest(unittest.TestCase):
    def setUp(self):
        self.tenant, self.center_sub, self.apim_sub, self.principal, self.guid = [str(uuid4()) for _ in range(5)]
        self.catalog = f"/subscriptions/{self.center_sub}/resourceGroups/catalog/providers/Microsoft.ApiCenter/services/free"
        self.apim = f"/subscriptions/{self.apim_sub}/resourceGroups/source/providers/Microsoft.ApiManagement/service/pilot"
        self.assignment = f"{self.apim}/providers/Microsoft.Authorization/roleAssignments/{self.guid}".lower()
        self.role = f"/subscriptions/{self.apim_sub}/providers/Microsoft.Authorization/roleDefinitions/{ROLE}".lower()
        self.writer = f"/providers/Microsoft.Authorization/roleDefinitions/{uuid4()}".lower()
        self.api_policy = (self.apim + "/apis/catalog/policies/policy").lower()
        self.grant = {"scope": self.apim, "principalId": self.principal, "principalType": "ServicePrincipal",
                      "roleDefinitionId": self.role}
        self.include_writer = False

    def fetch(self, scope, *args):
        if args == ("account", "show"):
            return {"id": scope["subscription_id"], "tenantId": self.tenant,
                    "environmentName": "AzureCloud", "state": "Enabled"}
        self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
        path = urlsplit(args[-1]).path.lower()
        if path == self.catalog.lower():
            self.assertEqual(scope["subscription_id"], self.center_sub)
            return {"id": self.catalog, "identity": {"tenantId": self.tenant, "principalId": self.principal,
                                                     "type": "SystemAssigned"}}
        self.assertEqual(scope["subscription_id"], self.apim_sub)
        if path == self.assignment:
            return {"id": self.assignment, "properties": self.grant}
        if path in {self.role, self.writer}:
            action = "Microsoft.ApiManagement/service/*/read" if path == self.role else "*/write"
            return {"id": path, "properties": {
                "permissions": [{"actions": [action], "notActions": [], "dataActions": [], "notDataActions": []}],
            }}
        if path.endswith("/providers/microsoft.authorization/roleassignments"):
            rows = [{"properties": self.grant}]
            if self.include_writer and path.startswith(self.api_policy):
                rows.append({"properties": self.grant | {"scope": self.api_policy, "roleDefinitionId": self.writer}})
            return {"value": rows}
        self.fail(f"unexpected fixture read: {path}")

    def collect(self):
        return collect(self.tenant, [self.center_sub, self.apim_sub], self.catalog, self.apim,
                       self.guid, "catalog", "read-record", self.fetch)

    def test_exact_grant_and_no_visible_policy_write_leaves_effective_test_open(self):
        receipt = self.collect()
        self.assertTrue(receipt["assignment_matches"])
        self.assertTrue(receipt["visible_read_without_policy_writes"])
        self.assertFalse(receipt["effective_denial_verified"])
        self.assertEqual(receipt["source_mode"], "fixture")

    def test_competing_writer_on_exact_api_policy_surfaces(self):
        self.include_writer = True
        receipt = self.collect()
        self.assertFalse(receipt["visible_read_without_policy_writes"])
        self.assertEqual(receipt["visible_permissions"]["api_policy"]["checks"]["write_api_policy"],
                         "unconditional_assignment")

    def test_wrong_assignee_and_broadened_grant_are_refused(self):
        for key, value in (("principalId", str(uuid4())), ("scope", self.apim.split("/providers/")[0])):
            with self.subTest(key=key):
                previous = self.grant[key]
                self.grant[key] = value
                with self.assertRaisesRegex(ValueError, "not the exact"):
                    self.collect()
                self.grant[key] = previous
