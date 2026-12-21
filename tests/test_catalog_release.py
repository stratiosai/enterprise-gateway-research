from hashlib import sha256
from pathlib import Path
import sys
import unittest
from urllib.parse import urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from catalog_release import document_hash, verify


class CatalogReleaseTest(unittest.TestCase):
    def setUp(self):
        self.catalog_sub, self.team_sub, self.tenant = (str(uuid4()) for _ in range(3))
        run = "eg-123456789abc"
        self.manifest = {"run": run, "subscription_id": self.catalog_sub, "tenant_id": self.tenant}
        self.center = (f"/subscriptions/{self.catalog_sub}/resourceGroups/rg-{run}"
                       f"/providers/Microsoft.ApiCenter/services/{run}-inventory")
        workspace = self.center + "/workspaces/default"
        self.assets = workspace + "/apis"
        self.asset = self.assets + "/catalog-tools"
        self.deployments = self.asset + "/deployments"
        self.deployment = self.deployments + "/pilot-team-a"
        self.version = self.asset + "/versions/pilot-v1"
        self.definition = self.version + "/definitions/streamable"
        self.environment = workspace + "/environments/pilot"
        self.apim = (f"/subscriptions/{self.team_sub}/resourceGroups/rg-team-a"
                     "/providers/Microsoft.ApiManagement/service/team-a-apim/apis/catalog")
        self.policy = self.apim + "/policies/policy"
        self.plan = {"service": "catalog", "owner": "product-team", "support_queue": "product-support",
                     "lifecycle": "preview", "routes": [
                         {"kind": "mcp", "name": "tools", "endpoint": "https://tools.example.com/catalog/mcp",
                          "tools": [{"name": "read", "schema_sha256": "e" * 64}]}]}
        xml = "<policies><inbound><base /></inbound></policies>"
        self.release = {"run": run, "tenant_id": self.tenant, "workspace_id": workspace,
                        "promotion_sha256": document_hash(self.plan),
                        "unrelated_assets": ["swagger-petstore"], "routes": {
                            "catalog-tools": {"apim_api_id": self.apim, "backend_id": "catalog", "apim_revision": "1",
                                              "policy_sha256": sha256(xml.encode()).hexdigest(),
                                              "deployment": "pilot-team-a", "environment": "pilot", "version": "pilot-v1",
                                              "definition": "streamable", "version_lifecycle": "preview"}}}
        sample = self.assets + "/swagger-petstore"
        self.azure = {
            self.center: {"id": self.center, "sku": {"name": "Free"}},
            self.assets: {"value": [
                {"id": self.asset, "name": "catalog-tools", "properties": {
                    "kind": "mcp", "customProperties": {"owner": "product-team", "supportQueue": "product-support",
                                                       "toolContractSha256": document_hash({"read": "e" * 64})}}},
                {"id": sample, "name": "swagger-petstore", "properties": {"kind": "rest"}},
            ]},
            self.deployments: {"value": [
                {"id": self.deployment, "name": "pilot-team-a",
                 "properties": {"state": "active", "server": {"runtimeUri": ["https://tools.example.com/catalog/mcp"]},
                                "definitionId": self.definition.removeprefix(self.center),
                                "environmentId": self.environment.removeprefix(self.center)}}
            ]},
            sample + "/deployments": {"value": []},
            self.apim: {"id": self.apim, "properties": {
                "apiType": "mcp", "path": "catalog", "isCurrent": True, "isOnline": True, "protocols": ["https"],
                "apiRevision": "1", "backendId": "catalog", "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}},
            }},
            self.policy: {"id": self.policy, "properties": {"format": "rawxml", "value": xml}},
            self.version: {"id": self.version, "properties": {"lifecycleStage": "preview"}},
            self.definition: {"id": self.definition, "properties": {}},
            self.environment: {"id": self.environment, "properties": {}},
        }
        self.read = []
        self.wrong_tenant = False

    def fetch(self, scope, *args):
        subscription = scope["subscription_id"]
        if args == ("account", "show"):
            tenant = str(uuid4()) if self.wrong_tenant and subscription == self.team_sub else self.tenant
            return {"id": subscription, "tenantId": tenant, "state": "Enabled", "environmentName": "AzureCloud"}
        self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
        url = urlsplit(args[-1])
        self.assertEqual(url.netloc, "management.azure.com")
        self.assertEqual(url.path.split("/")[2], subscription)
        self.read.append(url.path)
        return self.azure[url.path]

    def test_release_reads_two_subscriptions_and_checks_exact_deployment(self):
        result = verify(self.manifest, self.plan, self.release, self.fetch)
        self.assertEqual(result["verified"][0]["deployment"], self.deployment)
        self.assertEqual(result["unreviewed_assets"], ["swagger-petstore"])
        self.assertEqual(set(self.read), set(self.azure))
        self.assertNotIn("policies><inbound", str(result))

    def test_streamable_passthrough_requires_the_reviewed_backend_origin(self):
        api = self.azure[self.apim]["properties"]
        api.pop("backendId")
        origin = "https://catalog.private.example.com"
        api.update(serviceUrl=origin, mcpProperties={
            "transportType": "streamable", "endpoints": [{"name": "message", "uriTemplate": "/mcp"}],
        })
        backend = self.apim.rsplit("/apis/", 1)[0] + "/backends/catalog"
        self.azure[backend] = {"id": backend, "properties": {"url": origin}}
        self.assertEqual(len(verify(self.manifest, self.plan, self.release, self.fetch)["verified"]), 1)
        self.assertIn(backend, self.read)
        self.azure[backend]["properties"]["url"] = "https://wrong.private.example.com"
        with self.assertRaisesRegex(ValueError, "origin differs"):
            verify(self.manifest, self.plan, self.release, self.fetch)

    def test_accepts_live_projection_without_state_but_counts_nondefault_deployments(self):
        deployment, = self.azure[self.deployments]["value"]
        props = deployment["properties"]
        props.pop("state")
        props["isDefault"] = True
        self.assertEqual(len(verify(self.manifest, self.plan, self.release, self.fetch)["verified"]), 1)
        stale = {"id": self.deployments + "/stale", "name": "stale", "properties": props | {"isDefault": False}}
        self.azure[self.deployments]["value"].append(stale)
        with self.assertRaisesRegex(ValueError, "asset kind, ownership, URL or reviewed tool digest differs"):
            verify(self.manifest, self.plan, self.release, self.fetch)

    def test_detects_policy_drift_even_with_unchanged_catalog_url(self):
        self.azure[self.policy]["properties"]["value"] += "\n<!-- changed -->"
        with self.assertRaisesRegex(ValueError, "policy differs"):
            verify(self.manifest, self.plan, self.release, self.fetch)

    def test_detects_rollback_to_different_definition(self):
        self.azure[self.deployments]["value"][0]["properties"]["definitionId"] = self.definition.replace("pilot-v1", "old")
        with self.assertRaisesRegex(ValueError, "wrong environment or definition"):
            verify(self.manifest, self.plan, self.release, self.fetch)

    def test_rejects_noncurrent_revision_and_cross_tenant_source(self):
        self.azure[self.apim]["properties"]["apiRevision"] = "2"
        with self.assertRaisesRegex(ValueError, "source revision"):
            verify(self.manifest, self.plan, self.release, self.fetch)
        self.read.clear()
        self.wrong_tenant = True
        with self.assertRaisesRegex(ValueError, "does not match the bound lab tenant"):
            verify(self.manifest, self.plan, self.release, self.fetch)
        self.assertEqual(self.read, [])

    def test_detects_changed_promotion_before_any_reads(self):
        self.plan["owner"] = "changed"
        with self.assertRaisesRegex(ValueError, "promotion plan"):
            verify(self.manifest, self.plan, self.release, self.fetch)
        self.assertEqual(self.read, [])

    def test_does_not_treat_unreviewed_inventory_as_conformant(self):
        self.release["unrelated_assets"] = []
        with self.assertRaisesRegex(ValueError, "unexpected unrelated"):
            verify(self.manifest, self.plan, self.release, self.fetch)
