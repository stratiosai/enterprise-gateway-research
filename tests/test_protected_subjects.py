from copy import deepcopy
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from protected_subjects import FIELDS, check_member, readback, verify_grants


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


    def test_readback_writes_only_verified_browser_config(self):
        run = "eg-123456789abc"
        tenant = str(uuid4())
        targets = {}
        for label, subject in self.subjects.items():
            target = {"upn": f"test-{label}@example.onmicrosoft.com", "nickname": f"test-{label}",
                      "display_name": f"Test subject {label}"}
            targets[label] = target
            self.rows[f"/users/{subject}?$select={FIELDS}"] = {
                "id": subject, "userPrincipalName": target["upn"], "mailNickname": target["nickname"],
                "displayName": target["display_name"], "userType": "Member",
                "accountEnabled": True, "assignedLicenses": [],
            }

        with TemporaryDirectory() as private:
            root = Path(private)
            directory = root / "subjects"
            directory.mkdir(mode=0o700)
            (root / "binding.json").write_text(json.dumps({"tenant_id": tenant}))
            (directory / "intent.json").write_text(json.dumps({"run": run, "targets": targets}))
            (directory / "identity-inputs.json").write_text(json.dumps({"subjects": self.subjects}))

            with patch("protected_subjects.outputs", return_value={"protected_route": self.state | {"tenant_id": tenant}}):
                graph = lambda _, key, **__: self.rows[key]
                first = readback(graph, root, directory, run)
                login = directory / "login-config.json"
                config = json.loads(login.read_text())
                self.assertEqual(config, {field: self.state[field] for field in (
                    "catalog_app_id", "records_app_id", "public_client_id",
                )} | {"tenant_id": tenant, "subjects": self.subjects})
                self.assertEqual(login.stat().st_mode & 0o777, 0o600)
                self.assertEqual(first["login_config_sha256"], readback(graph, root, directory, run)["login_config_sha256"])
                login.write_text(json.dumps(config | {"tenant_id": str(uuid4())}))
                with self.assertRaisesRegex(ValueError, "existing login config differs"):
                    readback(graph, root, directory, run)
