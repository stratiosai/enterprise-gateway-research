from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import defender_cloud_inventory as defender


class DefenderCloudInventoryTest(unittest.TestCase):
    def setUp(self):
        self.sub = str(uuid4())
        self.tenant = str(uuid4())
        prefix = f"/subscriptions/{self.sub}/resourcegroups/pilot/providers"
        self.gateway = prefix + "/microsoft.apimanagement/service/lab"
        self.api = self.gateway + "/apis/mcp-qa"
        self.account = prefix + "/microsoft.cognitiveservices/accounts/model-lab"
        self.binding = {"tenant_id": self.tenant, "subscriptions": [self.sub],
                        "ai_accounts": [self.account], "apim_apis": [self.api]}

    def test_exact_reads_preserve_unavailable_collection_and_excluded_account(self):
        def query(*args):
            if args[:2] == ("account", "show"):
                return {"id": self.sub, "tenantId": self.tenant, "state": "Enabled", "environmentName": "AzureCloud"}
            self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
            self.assertEqual(args[5:], ("--subscription", self.sub))
            path = args[4].split("?", 1)[0].removeprefix(defender.ARM)
            if "/pricings/" in path:
                return {"id": path, "properties": {"pricingTier": "Standard",
                        "extensions": [{"name": "AIPromptEvidence", "isEnabled": "False"}]}}
            if path == self.account + "/defenderForAISettings":
                return {"value": [{"id": path + "/Default", "name": "Default", "properties": {"state": "Disabled"}}]}
            if path == self.api:
                return {"id": path, "properties": {"apiType": "mcp"}}
            if path == self.gateway:
                return {"id": path, "sku": {"name": "StandardV2"}, "location": "eastus"}
            if path == self.gateway + "/providers/Microsoft.Security/apiCollections/mcp-qa":
                raise defender.ReadFailure("target_unavailable")
            self.fail("read escaped the supplied inventory scope")

        result = defender.inventory(self.binding, query)
        self.assertEqual(result["subscriptions"][self.sub]["AI"]["prompt_evidence"], "False")
        self.assertEqual(result["ai_accounts"][self.account]["settings"], {"default": "Disabled"})
        api = result["apim_apis"][self.api]
        self.assertEqual(api["api_type"], "mcp")
        self.assertEqual(api["defender_collection"], {"state": "target_unavailable"})
        self.assertEqual(api["runtime_detection"], "requires_workload_evidence")

    def test_rejects_cross_scope_inputs_before_access(self):
        query = Mock()
        for invalid in (self.api.replace(self.sub, str(uuid4())), self.api + "?api-version=bad",
                        self.gateway + "/workspaces/team/apis/private"):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                defender.inventory(self.binding | {"apim_apis": [invalid]}, query)
        query.assert_not_called()

    def test_wrong_resource_response_is_not_an_onboarded_receipt(self):
        with self.assertRaisesRegex(ValueError, "differs from the requested resource"):
            defender.exact(lambda _: {"id": self.gateway}, self.api, "2024-05-01")
