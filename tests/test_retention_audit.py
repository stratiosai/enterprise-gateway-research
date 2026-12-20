from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from retention_audit import exact_expiry_rule, inspect, storage_receipt, table_retention


class RetentionAuditTest(unittest.TestCase):
    def test_effective_analytics_defaults_do_not_become_zero_retention(self):
        metadata = {"plan": "Analytics", "retentionInDays": -1, "totalRetentionInDaysAsDefault": True}
        expected = {"plan": "Analytics", "analytics_days": 30, "total_days": 30}
        self.assertTrue(table_retention(metadata, 30, expected)["matched"])
        self.assertFalse(table_retention(metadata, 90, expected)["matched"])

    def test_basic_retention_compares_total_only_and_still_checks_plan(self):
        metadata = {"plan": "Basic", "retentionInDays": 30, "totalRetentionInDays": 90}
        self.assertTrue(table_retention(metadata, 60, {"plan": "Basic", "total_days": 90})["matched"])
        self.assertFalse(table_retention(metadata, 60, {"plan": "Auxiliary", "total_days": 90})["matched"])

    def test_expiry_covers_current_and_previous_versions_and_refuses_broad_overlap(self):
        prefix = "evidence/regional/"
        filters = {"prefixMatch": [prefix], "blobTypes": ["blockBlob"]}
        actions = {"baseBlob": {"delete": {"daysAfterModificationGreaterThan": 90}},
                   "version": {"delete": {"daysAfterCreationGreaterThan": 90}},
                   "snapshot": {"delete": {"daysAfterCreationGreaterThan": 90}}}
        rule = {"enabled": True, "definition": {"filters": filters, "actions": actions}}
        self.assertTrue(exact_expiry_rule([rule], prefix, 90))
        broader = {"enabled": True, "definition": {"filters": filters | {"prefixMatch": ["evidence/"]},
                                                  "actions": actions}}
        self.assertFalse(exact_expiry_rule([rule, broader], prefix, 90))
        self.assertFalse(exact_expiry_rule([{"enabled": True, "definition": {
            "filters": filters, "actions": {"baseBlob": actions["baseBlob"]},
        }}], prefix, 90))

    def test_workspace_scope_and_effective_table_mismatch(self):
        tenant, subscription = str(uuid4()), str(uuid4())
        workspace = (f"/subscriptions/{subscription}/resourcegroups/approved"
                     "/providers/microsoft.operationalinsights/workspaces/regional")
        binding = {"tenant_id": tenant, "workspaces": [
            {"id": workspace, "region": "eastus", "tables": {"AppRequests": {
                "plan": "Analytics", "analytics_days": 30, "total_days": 90,
            }}},
        ]}
        account = {"id": subscription, "tenantId": tenant, "state": "Enabled", "environmentName": "AzureCloud"}
        region = {"id": workspace, "location": "eastus", "properties": {"retentionInDays": 30}}
        table = {"id": workspace + "/tables/AppRequests", "properties": {
            "plan": "Analytics", "retentionInDays": 30, "totalRetentionInDays": 120,
        }}
        read = Mock(side_effect=[account, region, table])
        report = inspect(binding, read)
        self.assertFalse(report["all_configured_checks_match"])
        self.assertEqual(report["workspaces"][0]["tables"]["AppRequests"]["observed"]["total_days"], 120)
        for arguments in read.call_args_list[1:]:
            self.assertEqual(arguments.args[:3], ("rest", "--method", "get"))
        read = Mock(side_effect=[account, region | {"location": "westus"}])
        with self.assertRaisesRegex(ValueError, "differs from its approved region"):
            inspect(binding, read)
        self.assertEqual(read.call_count, 2)

    def test_storage_readback_checks_scope_access_logging_and_key_following(self):
        tenant, subscription = str(uuid4()), str(uuid4())
        root = f"/subscriptions/{subscription}/resourcegroups/lab/providers"
        account_id = root + "/microsoft.storage/storageaccounts/evidencelab"
        workspace = root + "/microsoft.operationalinsights/workspaces/regional"
        approved = {"account_id": account_id, "audit_workspace": workspace, "diagnostic_mode": "Dedicated",
                    "prefix": "evidence/mcp/", "region": "eastus", "key_source": "Microsoft.Keyvault",
                    "delete_days": 90, "soft_delete_max_days": 7}
        key = {"keySource": "Microsoft.Keyvault",
               "keyvaultproperties": {"keyname": "evidence", "keyvaulturi": "https://example.vault.azure.net"}}
        logs = [{"enabled": True, "category": name} for name in ("StorageRead", "StorageWrite", "StorageDelete")]
        rules = [{"enabled": True, "definition": {"filters": {
            "prefixMatch": ["evidence/mcp/"], "blobTypes": ["blockBlob"],
        }, "actions": {
            "baseBlob": {"delete": {"daysAfterModificationGreaterThan": 90}},
            "version": {"delete": {"daysAfterCreationGreaterThan": 90}},
            "snapshot": {"delete": {"daysAfterCreationGreaterThan": 90}},
        }}}]

        def read(*args):
            if args[0] == "account":
                return {"id": subscription, "tenantId": tenant, "state": "Enabled", "environmentName": "AzureCloud"}
            path = args[4].split("?", 1)[0].removeprefix("https://management.azure.com")
            if path.endswith("/diagnosticSettingsCategories"):
                return {"value": [{"name": row["category"], "properties": {"categoryType": "Logs"}} for row in logs]}
            if path.endswith("/diagnosticSettings"):
                return {"value": [{"name": "blob-audit", "properties": {
                    "workspaceId": workspace, "logAnalyticsDestinationType": "Dedicated", "logs": logs,
                }}]}
            if path == account_id:
                return {"id": path, "location": "eastus", "sku": {"name": "Standard_LRS"}, "properties": {
                    "publicNetworkAccess": "Disabled", "allowBlobPublicAccess": False, "allowSharedKeyAccess": False,
                    "encryption": key,
                }}
            properties = {"deleteRetentionPolicy": {"enabled": True, "days": 7}} if path.endswith("/blobServices/default") else {}
            if path.endswith("/managementPolicies/default"):
                properties = {"policy": {"rules": rules}}
            return {"id": path, "properties": properties}

        checks = storage_receipt(tenant, approved, read)["checks"]
        self.assertTrue(all(check["matched"] for check in checks.values()), checks)
        key["keyvaultproperties"]["keyversion"] = "pinned"
        logs.pop()
        checks = storage_receipt(tenant, approved, read)["checks"]
        self.assertFalse(checks["automatic_cmk_version"]["matched"])
        self.assertFalse(checks["read_write_delete_logging"]["matched"])
