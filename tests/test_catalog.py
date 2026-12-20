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

    def test_rejects_out_of_scope_pagination(self):
        path = self.root + "/workspaces/default/apis"
        fetch = Mock(return_value={"value": [], "nextLink": "https://management.azure.com/some-other-scope"})
        with self.assertRaisesRegex(ValueError, "left its bound scope"):
            list(catalog.pages(self.manifest, path, fetch))
        self.assertEqual(fetch.call_count, 1)
