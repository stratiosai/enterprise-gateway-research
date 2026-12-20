import unittest
from urllib.parse import urlsplit

from test_federation import ident
from verify_federation_identity import CLIENTS, DEFAULT_ROLE, verify


class FederationIdentityTest(unittest.TestCase):
    def setUp(self):
        self.actors = {"reader": ident(1), "analyst": ident(2)}
        self.identity = {
            "catalog_app_id": ident(3), "catalog_principal_id": ident(4), "catalog_gateway_role_id": ident(7),
            "scope": f"api://{ident(3)}/Mcp.Invoke", "role_ids": {"Mcp.Reader": ident(5), "Mcp.Analyst": ident(6)},
            "clients": {},
        }
        self.gateway = ident(8)
        resource = ident(4)
        self.paths = {
            f"/v1.0/servicePrincipals/{resource}": {
                "id": resource, "appId": ident(3), "appRoleAssignmentRequired": True,
                "appRoles": [
                    dict(value=value, id=ident(key), allowedMemberTypes=[kind], isEnabled=True)
                    for value, key, kind in (("Mcp.Reader", 5, "User"), ("Mcp.Analyst", 6, "User"),
                                             ("Gateway.Forward", 7, "Application"))
                ],
                "oauth2PermissionScopes": [{"value": "Mcp.Invoke", "isEnabled": True, "type": "Admin"}],
            },
            f"/v1.0/servicePrincipals/{resource}/appRoleAssignedTo": {"value": [
                self.assignment(resource, ident(1), ident(5), "User"),
                self.assignment(resource, ident(2), ident(6), "User"),
                self.assignment(resource, self.gateway, ident(7), "ServicePrincipal"),
            ]},
        }
        for i, surface in enumerate(CLIENTS, 10):
            client, app, principal = ident(i), ident(i + 10), ident(i + 20)
            callback = f"https://{surface}.example/callback"
            self.identity["clients"][surface] = {
                "client_id": client, "object_id": app, "principal_id": principal,
                "registration": "web", "redirect_uri": callback,
            }
            self.paths[f"/v1.0/applications/{app}"] = {
                "id": app, "appId": client, "signInAudience": "AzureADMyOrg", "web": {"redirectUris": [callback]},
            }
            prefix = f"/v1.0/servicePrincipals/{principal}"
            self.paths[prefix] = {"id": principal, "appId": client, "appRoleAssignmentRequired": True}
            self.paths[prefix + "/appRoleAssignedTo"] = {"value": [
                self.assignment(principal, actor, DEFAULT_ROLE, "User") for actor in self.actors.values()
            ]}
            self.paths[prefix + "/oauth2PermissionGrants"] = {"value": [
                dict(principalId=actor, consentType="Principal", scope="Mcp.Invoke", clientId=principal,
                     resourceId=resource) for actor in self.actors.values()
            ]}

    @staticmethod
    def assignment(resource, principal, role, kind):
        return dict(resourceId=resource, principalId=principal, appRoleId=role, principalType=kind)

    def fetch(self, url):
        return self.paths[urlsplit(url).path]

    def test_exact_grants_with_and_without_gateway(self):
        receipt = verify(self.identity, self.actors, self.gateway, self.fetch)
        self.assertEqual(receipt, {"state": "verified_with_gateway", "user_roles": 2,
                                   "client_registrations": 3, "principal_grants": 6})
        self.paths[f"/v1.0/servicePrincipals/{ident(4)}/appRoleAssignedTo"]["value"].pop()
        self.assertEqual(verify(self.identity, self.actors, None, self.fetch)["state"], "verified_before_gateway")

    def test_refuses_tenant_wide_consent_or_unexpected_callback(self):
        consent = self.paths[f"/v1.0/servicePrincipals/{ident(30)}/oauth2PermissionGrants"]["value"][0]
        consent["consentType"] = "AllPrincipals"
        with self.assertRaisesRegex(ValueError, "delegated consent differs"):
            verify(self.identity, self.actors, self.gateway, self.fetch)
        consent["consentType"] = "Principal"
        self.paths[f"/v1.0/applications/{ident(20)}"]["spa"] = {"redirectUris": ["https://extra.example"]}
        with self.assertRaisesRegex(ValueError, "callback readback differs"):
            verify(self.identity, self.actors, self.gateway, self.fetch)
