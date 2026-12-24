from unittest import TestCase

from protected_stage import absent_subject_bindings


class RetiredSubjectCleanupTest(TestCase):
    def setUp(self):
        self.subject = "11111111-1111-4111-8111-111111111111"
        self.client = "22222222-2222-4222-8222-222222222222"
        self.resource = "33333333-3333-4333-8333-333333333333"
        self.scope = {"principals": {self.client, self.resource}}
        self.grant = "a" * 64
        self.assignment = "b" * 43
        self.state = {
            'azuread_service_principal_delegated_permission_grant.public_to_transport["A"]': {
                "type": "azuread_service_principal_delegated_permission_grant",
                "values": {"service_principal_object_id": self.client, "resource_service_principal_object_id": self.resource,
                           "user_object_id": self.subject, "id": "/oauth2PermissionGrants/" + self.grant},
            },
            'module.transport[0].azuread_app_role_assignment.caller["A"]': {
                "type": "azuread_app_role_assignment",
                "values": {"principal_object_id": self.subject, "resource_object_id": self.resource,
                           "id": f"/servicePrincipals/{self.resource}/appRoleAssignedTo/{self.assignment}"},
            },
        }

    def verify(self, graph):
        return absent_subject_bindings(self.state, self.scope, {self.subject}, graph)

    def test_removes_only_confirmed_absent_bindings(self):
        def graph(_method, path, **_):
            if path.endswith("/oauth2PermissionGrants"):
                return {"value": [{"id": self.grant}]}
            return None
        self.assertEqual(self.verify(graph), ['module.transport[0].azuread_app_role_assignment.caller["A"]'])

    def test_refuses_incomplete_inventory_or_active_subject(self):
        def paged(_method, path, **_):
            if path.endswith("/oauth2PermissionGrants"):
                return {"value": [], "@odata.nextLink": "continued"}
            return None
        with self.assertRaisesRegex(ValueError, "complete grant inventory"):
            self.verify(paged)
        with self.assertRaisesRegex(ValueError, "users to be absent"):
            self.verify(lambda *a, **k: {"id": self.subject})
