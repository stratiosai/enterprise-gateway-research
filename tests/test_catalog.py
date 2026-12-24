from pathlib import Path
import sys
import unittest
from unittest.mock import Mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import catalog


class CatalogTest(unittest.TestCase):
    def setUp(self):
        self.manifest = {"subscription_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", "run": "eg-123456789abc"}
        self.root = catalog.rg_scope(self.manifest) + "/providers/Microsoft.ApiCenter/services/eg-123456789abc-inventory"
        self.expected = {
            "catalog-tools": {"endpoint": "https://tools.example.com/catalog/mcp", "owner": "catalog",
                              "support": "catalog-support"}
        }

    def test_inventory_matches_published_endpoint_and_owner(self):
        asset = self.root + "/workspaces/default/apis/catalog-tools"
        fetch = Mock(side_effect=[
            {"id": self.root, "sku": {"name": "Free"}},
            {"value": [{"id": asset, "name": "catalog-tools", "properties": {
                "kind": "mcp", "customProperties": {"owner": "catalog", "supportQueue": "catalog-support"}}}]},
            {"value": [{"properties": {"state": "active", "server": {
                "runtimeUri": ["https://tools.example.com/catalog/mcp"]}}},
                {"properties": {"state": "inactive", "server": {"runtimeUri": ["https://old.example.com/mcp"]}}}]},
        ])
        self.assertEqual(catalog.compare(self.expected, catalog.inventory(self.manifest, fetch)), {
            "matching": ["catalog-tools"], "differences": []})
        self.assertEqual(fetch.call_count, 3)

    def test_drift_duplicate_and_missing_are_distinct_failures(self):
        asset = {"key": "catalog-tools", "kind": "mcp", "owner": "catalog", "support": "catalog-support",
                 "endpoints": ["https://other.example.com/mcp"]}
        self.assertEqual(catalog.compare(self.expected, [asset])["differences"][0]["issue"],
                         "kind_owner_support_or_endpoint_drift")
        self.assertEqual(catalog.compare(self.expected, [asset, asset])["differences"][0]["issue"], "duplicate")
        self.assertEqual(catalog.compare(self.expected, [])["differences"][0]["issue"], "missing")

    def test_withdrawal_proves_only_the_selected_asset_disappears(self):
        from catalog_release import document_hash

        workspace = self.root + "/workspaces/default"
        key, = self.expected
        route = {"key": key, "kind": "mcp", "owner": "catalog", "support": "catalog-support",
                 "endpoints": [self.expected[key]["endpoint"]]}
        other = route | {"key": "other-api", "owner": "other", "endpoints": ["https://other.example.com/mcp"]}
        intent = {"scope": {"service": "catalog"}, "retiring_route": {"kind": "mcp", "name": "tools"},
                  "catalog_assets_to_withdraw": self.expected, "catalog_assets_to_preserve": {},
                  "deployment_performed": False}
        reviewed = document_hash(intent)
        before = {"workspace_id": workspace, "observed_at": "2026-12-22T09:00:00Z", "assets": [route, other]}
        after = {"workspace_id": workspace, "observed_at": "2026-12-22T09:01:00Z", "assets": [other]}

        def verify(changes=None, sha=reviewed):
            return catalog.verify_withdrawal(intent, sha, before, after | (changes or {}), workspace)

        receipt = verify()
        self.assertEqual(receipt["withdrawn_asset"], key)
        self.assertEqual(receipt["visible_controls"], ["other-api"])
        self.assertFalse(receipt["apim_runtime_verified"])
        self.assertTrue(verify({"assets": [other, route | {"endpoints": []}]})["asset_record_retained"])
        with self.assertRaisesRegex(ValueError, "still advertised"):
            verify({"assets": [other, route]})
        with self.assertRaisesRegex(ValueError, "changed an unrelated asset"):
            verify({"assets": [other | {"endpoints": []}]})
        with self.assertRaisesRegex(ValueError, "duplicate asset"):
            verify({"assets": [other, other]})
        with self.assertRaisesRegex(ValueError, "different workspace"):
            verify({"workspace_id": workspace + "-other"})
        with self.assertRaisesRegex(ValueError, "out of order"):
            verify({"observed_at": before["observed_at"]})
        with self.assertRaisesRegex(ValueError, "reviewed retirement intent"):
            verify(sha="0" * 64)

    def test_rejects_out_of_scope_pagination(self):
        path = self.root + "/workspaces/default/apis"
        fetch = Mock(return_value={"value": [], "nextLink": "https://management.azure.com/some-other-scope"})
        with self.assertRaisesRegex(ValueError, "left its bound scope"):
            list(catalog.pages(self.manifest, path, fetch))
        self.assertEqual(fetch.call_count, 1)
