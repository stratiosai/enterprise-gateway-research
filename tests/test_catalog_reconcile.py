from copy import deepcopy
from hashlib import sha256
import json
import unittest
from urllib.parse import urlsplit
from uuid import uuid4

from catalog_reconcile import observe, reconcile, replay
from catalog_release import document_hash
import test_catalog_release


class CatalogReconcileTest(unittest.TestCase):
    def setUp(self):
        self.fixture = test_catalog_release.CatalogReleaseTest()
        self.fixture.setUp()
        f = self.fixture
        policy = "<policies><inbound><base /></inbound><backend><base /></backend><outbound><base /></outbound><on-error><base /></on-error></policies>"
        f.azure[f.policy]["properties"]["value"] = policy
        f.release["routes"]["catalog-tools"]["policy_sha256"] = sha256(policy.encode()).hexdigest()

        self.other_sub = str(uuid4())
        self.other_source = f.apim.replace(f.team_sub, self.other_sub).replace("/team-a-apim/", "/team-b-apim/")
        replace = {
            f.asset: f.assets + "/other-tools", f.apim: self.other_source,
            "catalog-tools": "other-tools", "tools.example.com": "other.example.com",
            "pilot-team-a": "pilot-team-b",
        }

        def transform(value):
            encoded = json.dumps(value)
            for before, after in replace.items():
                encoded = encoded.replace(before, after)
            return json.loads(encoded)

        second_plan = transform(f.plan) | {"service": "other"}
        second_release = transform(f.release) | {"promotion_sha256": document_hash(second_plan)}
        for resource in (f.deployments, f.apim, f.policy, f.version, f.definition):
            f.azure[transform(resource)] = transform(f.azure[resource])
        listed, sample = f.azure[f.assets]["value"]
        self.second_asset = transform(listed)
        f.azure[f.assets]["value"] = [listed]
        f.azure[f.assets]["nextLink"] = f"https://management.azure.com{f.assets}?api-version=2024-03-01&skip=1"
        self.page_two = {"value": [self.second_asset, sample]}
        self.batch = {
            "run": f.manifest["run"], "tenant_id": f.tenant, "catalog_subscription_id": f.catalog_sub,
            "workspace_id": f.release["workspace_id"], "environment": "pilot",
            "source_subscriptions": [f.team_sub, self.other_sub], "unmanaged_assets": ["swagger-petstore"],
            "releases": [
                {"promotion": plan, "release": release, "release_sha256": document_hash(release)}
                for plan, release in ((f.plan, f.release), (second_plan, second_release))
            ],
        }

    def fetch(self, scope, *args):
        if args != ("account", "show") and urlsplit(args[-1]).query.endswith("skip=1"):
            self.fixture.read.append("page-two")
            return self.page_two
        return self.fixture.fetch(scope, *args)

    def test_multiple_approved_releases_share_one_paged_inventory_and_replay(self):
        observed, observation = observe(self.fixture.manifest, self.batch, self.fetch)
        self.assertEqual([row["asset"] for row in observed["verified"]], ["catalog-tools", "other-tools"])
        self.assertEqual(observed["findings"], [])
        self.assertEqual(self.fixture.read.count("page-two"), 1)
        self.assertEqual(self.fixture.read.count(self.fixture.assets), 1)
        self.assertFalse(replay(self.fixture.manifest, self.batch, observation)["collection_performed"])

        altered = deepcopy(observation)
        policy_read = next(row for row in altered["requests"] if row["response"].get("id") == self.fixture.policy)
        policy_read["request"][-1] = policy_read["request"][-1].replace("/policy?", "/wrong?")
        with self.assertRaisesRegex(ValueError, "required scoped request"):
            replay(self.fixture.manifest, self.batch, altered)

    def test_reports_disabled_source_missing_and_stale_deployments(self):
        f = self.fixture
        f.azure[self.other_source]["properties"]["isOnline"] = False
        deployment, = f.azure[f.deployments]["value"]
        f.azure[f.deployments]["value"] = [
            deployment | {"id": f.deployments + "/stale", "name": "stale"},
        ]
        result = reconcile(f.manifest, self.batch, self.fetch)
        self.assertEqual(result["verified"], [])
        self.assertCountEqual(result["findings"], [
            {"asset": "other-tools", "issue": "source_unverified_or_drifted"},
            {"asset": "catalog-tools", "issue": "missing_deployment"},
            {"asset": "catalog-tools", "issue": "unexpected_deployment"},
        ])

    def test_refuses_a_held_source_even_if_the_reviewed_policy_digest_matches(self):
        f = self.fixture
        marker = '<return-response><set-status code="403" reason="Forbidden"/><set-body>AccessBlockedByGateway</set-body></return-response>'
        policy = f.azure[f.policy]["properties"]["value"].replace("<inbound>", f"<inbound>{marker}")
        f.azure[f.policy]["properties"]["value"] = policy
        f.release["routes"]["catalog-tools"]["policy_sha256"] = sha256(policy.encode()).hexdigest()
        self.batch["releases"][0]["release_sha256"] = document_hash(f.release)
        result = reconcile(f.manifest, self.batch, self.fetch)
        self.assertEqual(result["findings"], [{"asset": "catalog-tools", "issue": "source_unverified_or_drifted"}])
        self.assertEqual([row["asset"] for row in result["verified"]], ["other-tools"])

    def test_refuses_duplicate_writer_before_any_arm_query(self):
        self.batch["releases"].append(deepcopy(self.batch["releases"][0]))
        with self.assertRaisesRegex(ValueError, "one writer"):
            reconcile(self.fixture.manifest, self.batch, self.fetch)
        self.assertEqual(self.fixture.read, [])

    def test_reports_duplicate_deployment_and_asset(self):
        f = self.fixture
        self.page_two["value"].append(deepcopy(self.second_asset))
        f.azure[f.deployments]["value"].append(deepcopy(f.azure[f.deployments]["value"][0]))
        result = reconcile(f.manifest, self.batch, self.fetch)
        self.assertEqual(result["findings"], [
            {"asset": "catalog-tools", "issue": "duplicate_deployment"},
            {"asset": "other-tools", "issue": "duplicate_asset"},
        ])
