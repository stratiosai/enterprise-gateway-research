from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import sys
import unittest
from urllib.parse import urlsplit
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from catalog_deployment import prepare as prepare_deployment
from catalog_release import document_hash, draft_team_release, observe, promotion_metadata, verify, verify_observation
import guard_policy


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

    def test_initial_deployment_checks_active_source_existing_metadata_and_no_prior_deployment(self):
        release = self.release | {"release_evidence": {
            "handoff_sha256": "a" * 64, "policy_publication_sha256": "b" * 64,
        }}
        release_digest = document_hash(release)
        existing = self.azure[self.deployments]["value"]
        self.azure[self.deployments]["value"] = []
        handoff = prepare_deployment(self.manifest, self.plan, release, release_digest, self.fetch)
        self.assertEqual(handoff["terraform_inputs"]["publication"]["asset_id"], self.asset)
        self.assertEqual(handoff["terraform_inputs"]["publication"]["endpoint"], "https://tools.example.com/catalog/mcp")
        self.assertEqual(handoff["source_mode"], "fixture")
        self.assertFalse(handoff["publication_performed"])

        self.azure[self.deployments]["value"] = existing
        with self.assertRaisesRegex(ValueError, "without any existing deployment"):
            prepare_deployment(self.manifest, self.plan, release, release_digest, self.fetch)

        self.azure[self.deployments]["value"] = []
        self.azure[self.apim]["properties"]["isOnline"] = False
        with self.assertRaisesRegex(ValueError, "source revision"):
            prepare_deployment(self.manifest, self.plan, release, release_digest, self.fetch)

    def test_release_reads_two_subscriptions_and_checks_exact_deployment(self):
        result = verify(self.manifest, self.plan, self.release, self.fetch)
        self.assertEqual(result["verified"][0]["deployment"], self.deployment)
        self.assertEqual(result["unreviewed_assets"], ["swagger-petstore"])
        self.assertEqual(set(self.read), set(self.azure))
        self.assertNotIn("policies><inbound", str(result))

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

    def test_collects_only_the_runtime_marker_read_back_in_the_apim_policy(self):
        xml = ('<policies><inbound><trace source="catalog"><message>decision</message>'
               '<metadata name="policy_revision" value="0123456789abcdef"/></trace></inbound>'
               '<backend/><outbound/><on-error/></policies>')
        route = self.release["routes"]["catalog-tools"]
        self.azure[self.policy]["properties"]["value"] = xml
        route.update(policy_sha256=sha256(xml.encode()).hexdigest(), runtime_policy_revision="0123456789abcdef")
        result = verify(self.manifest, self.plan, self.release, self.fetch)
        self.assertEqual(result["verified"][0]["runtime_policy_revision"], "0123456789abcdef")
        route["runtime_policy_revision"] = "0123456789abcdee"
        with self.assertRaisesRegex(ValueError, "runtime policy marker"):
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

    def test_catalog_binding_preserves_the_reviewed_team_publication_chain(self):
        xml = "<policies><inbound><base /></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>"
        team = {"receipt_sha256": "a" * 64}
        handoff = {"deployment_performed": False, "promotion_sha256": document_hash(self.plan),
                   "catalog": promotion_metadata(self.plan)["assets"], "scope": {"tenant": self.tenant},
                   "team_submission_review": team, "apim_api_id": self.apim, "policy_sha256": guard_policy.sha256(xml),
                   "terraform_inputs": {"route": {"backend": "catalog"}}}
        handoff_sha = document_hash(handoff)
        evidence = {"handoff_sha256": handoff_sha, "team_submission_review": team,
                    "terraform_review_sha256": "b" * 64, "terraform_plan_json_sha256": "c" * 64}
        plan = guard_policy.draft(self.policy, xml, {"xml": xml, "etag": '"old"'}, xml) | {"release_evidence": evidence}
        policy_plan_sha = "d" * 64
        readback = {"resource": self.policy, "xml": xml, "etag": '"new"'}
        publication = guard_policy.publication_receipt(MockPolicy(self.policy), plan, policy_plan_sha, readback, "applied")
        target = {key: self.release["routes"]["catalog-tools"][key]
                  for key in ("apim_revision", "deployment", "environment", "version", "definition")}
        target["unrelated_assets"] = self.release["unrelated_assets"]

        def prepare(receipt=publication, snapshot=readback):
            return draft_team_release(self.manifest, self.plan, handoff, handoff_sha, plan, policy_plan_sha,
                                      receipt, "e" * 64, snapshot, target)

        release = prepare()
        self.assertEqual(release["release_evidence"]["terraform_review_sha256"], "b" * 64)
        self.assertEqual(release["routes"]["catalog-tools"]["policy_sha256"], guard_policy.sha256(xml))
        self.assertEqual(self.read, [])
        self.azure[self.policy]["properties"]["value"] = xml
        self.assertEqual(verify(self.manifest, self.plan, release, self.fetch)["release_evidence"], release["release_evidence"])
        with self.assertRaisesRegex(ValueError, "does not match this team release"):
            prepare(publication | {"plan_sha256": "f" * 64})
        with self.assertRaisesRegex(ValueError, "published policy readback differs"):
            prepare(snapshot=readback | {"etag": '"different"'})
        with self.assertRaisesRegex(ValueError, "active security hold"):
            prepare(publication | {"preserved_server_blocks": 1})

    def test_saved_observation_replays_the_same_scoped_control_plane_reads(self):
        def fetch(scope, *args):
            response = self.fetch(scope, *args)
            return response | {"user": "synthetic-operator"} if args == ("account", "show") else response

        before, observation = observe(self.manifest, self.plan, self.release, fetch)
        self.assertTrue(all("user" not in row["response"] for row in observation["requests"]
                            if row["request"] == ["account", "show"]))
        self.azure.clear()
        receipt = verify_observation(self.manifest, self.plan, self.release, observation)
        self.assertEqual(before["verified"], receipt["verified"])
        self.assertFalse(receipt["azure_collection_performed"])
        self.assertEqual(receipt["observation_source_mode"], "fixture")

        changed = deepcopy(observation)
        changed["requests"][0]["scope"]["subscription_id"] = str(uuid4())
        with self.assertRaisesRegex(ValueError, "differs from the required scoped request"):
            verify_observation(self.manifest, self.plan, self.release, changed)
        with self.assertRaisesRegex(ValueError, "unmatched control-plane read"):
            verify_observation(self.manifest, self.plan, self.release, observation | {"requests": observation["requests"] + [None]})

        stale = deepcopy(observation)
        policy = next(row for row in stale["requests"] if row["response"].get("id") == self.policy)
        policy["response"]["properties"]["value"] += "<!-- new revision -->"
        with self.assertRaisesRegex(ValueError, "policy differs"):
            verify_observation(self.manifest, self.plan, self.release, stale)


class MockPolicy:
    def __init__(self, resource):
        self.resource = resource
