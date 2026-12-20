from copy import deepcopy
from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protected_subjects import check_member, verify_grants


class ProtectedSubjectTests(unittest.TestCase):
    def setUp(self):
        self.subjects = {label: str(uuid4()) for label in ("A", "B")}
        self.state = {}
        self.rows = {}
        self.principals = {name: str(uuid4()) for name in ("public", "catalog", "records")}
        for name, principal in self.principals.items():
            self.state[f"{name}_principal_id"] = principal
            field = "client" if name == "public" else "app"
            app_id = self.state[f"{name}_{field}_id"] = str(uuid4())
            if name == "public":
                continue
            scope = "Catalog.Invoke" if name == "catalog" else "Records.Read"
            origin = self.principals["public" if name == "catalog" else "catalog"]
            role = str(uuid4())
            self.rows[f"/servicePrincipals/{principal}?$select=id,appId,appRoleAssignmentRequired,appRoles,oauth2PermissionScopes"] = {
                "id": principal, "appId": app_id, "appRoleAssignmentRequired": True,
                "appRoles": [{"id": role, "value": "Lab.Caller", "isEnabled": True, "allowedMemberTypes": ["User"]}],
                "oauth2PermissionScopes": [{"value": scope, "type": "Admin", "isEnabled": True}],
            }
            self.rows[f"/servicePrincipals/{principal}/appRoleAssignedTo"] = {"value": [
                {"principalId": subject, "principalType": "User", "appRoleId": role, "resourceId": principal}
                for subject in self.subjects.values()
            ]}
            self.rows[f"/servicePrincipals/{origin}/oauth2PermissionGrants"] = {"value": [
                {"principalId": subject, "consentType": "Principal", "scope": scope,
                 "resourceId": principal, "clientId": origin}
                for subject in self.subjects.values()
            ]}

    def test_exact_roles_and_consents(self):
        self.assertEqual(verify_grants(lambda _, path: self.rows[path], self.state, self.subjects),
                         {"verified_user_roles": 4, "verified_per_user_grants": 4})

    def test_rejects_an_extra_tenant_wide_grant_and_wrong_object_for_cleanup(self):
        rows = deepcopy(self.rows)
        path = f"/servicePrincipals/{self.principals['public']}/oauth2PermissionGrants"
        rows[path]["value"].append(rows[path]["value"][0] | {"consentType": "AllPrincipals", "principalId": None})
        with self.assertRaisesRegex(ValueError, "delegated consent"):
            verify_grants(lambda _, key: rows[key], self.state, self.subjects)
        target = {"upn": "synthetic@example.onmicrosoft.com", "nickname": "synthetic", "display_name": "Synthetic"}
        user = {"id": self.subjects["B"], "displayName": "Synthetic", "mailNickname": "synthetic",
                "userPrincipalName": target["upn"], "userType": "Member"}
        with self.assertRaisesRegex(ValueError, "object ID changed"):
            check_member(user, target, requested_id=self.subjects["A"])
