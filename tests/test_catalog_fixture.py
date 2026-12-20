from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalog_fixture


class CatalogFixtureTest(unittest.TestCase):
    def setUp(self):
        self.manifest = {"subscription_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "run": "eg-123456789abc"}
        _, self.parent = catalog_fixture.asset_path(self.manifest)
        self.asset = f"{self.parent}/catalog-lifecycle-fixture"
        self.rows = {}

    def write(self, manifest, method, resource, body=None):
        if method == "put":
            self.assertNotIn(resource, self.rows)
            self.rows[resource] = {"id": resource, "name": resource.rsplit("/", 1)[1], **body}
        else:
            del self.rows[resource]

    def list(self, manifest, parent):
        return [row for resource, row in self.rows.items() if resource.rsplit("/", 1)[0] == parent]

    def test_lifecycle_preserves_control_until_cleanup(self):
        sample = self.parent + "/swagger-petstore"
        self.write(self.manifest, "put", sample, {"properties": {"kind": "rest"}})
        baseline = self.rows.copy()
        checkpoints = {}
        catalog_fixture.rehearse(self.manifest, self.parent, checkpoints.__setitem__,
                                  writer=self.write, lister=self.list)
        self.assertEqual(list(checkpoints), ["create", "v1", "v2", "retire", "cleanup"])
        self.assertEqual(checkpoints["v2"]["versions"], ["v1", "v2"])
        self.assertTrue(checkpoints["retire"]["unrelated_control_present"])
        self.assertEqual(self.rows, baseline)
        self.assertTrue(checkpoints["cleanup"]["baseline_preserved"])

    def test_refuses_fixture_with_deployment(self):
        body = catalog_fixture.fixture_body("catalog-lifecycle-fixture", self.manifest["run"])
        self.write(self.manifest, "put", self.asset, body)
        self.write(self.manifest, "put", self.asset + "/deployments/live", {})
        with self.assertRaisesRegex(ValueError, "with deployments"):
            catalog_fixture.retire(self.manifest, self.parent, "catalog-lifecycle-fixture",
                                   writer=self.write, lister=self.list)
        self.assertIn(self.asset, self.rows)

    def test_checks_all_version_markers_before_deleting(self):
        body = catalog_fixture.fixture_body("catalog-lifecycle-fixture", self.manifest["run"])
        self.write(self.manifest, "put", self.asset, body)
        for version, title in (("v1", "v1"), ("v2", "another operator's version")):
            self.write(self.manifest, "put", f"{self.asset}/versions/{version}",
                       {"properties": {"title": title, "lifecycleStage": "design"}})
        baseline = self.rows.copy()
        with self.assertRaisesRegex(ValueError, "changed fixture version"):
            catalog_fixture.retire(self.manifest, self.parent, "catalog-lifecycle-fixture",
                                   writer=self.write, lister=self.list)
        self.assertEqual(self.rows, baseline)
