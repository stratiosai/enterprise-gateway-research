from unittest import TestCase
from uuid import uuid4

from private_stream_entra_canary import RULE, canary_rule, inspect
from scenario import rg_scope, run_tags


class PrivateStreamEntraCanaryTest(TestCase):
    def test_checks_exact_private_egress_scope_and_rejects_conflicting_rules(self):
        run = "eg-123456789abc"
        manifest = {"run": run, "subscription_id": str(uuid4()), "expires_at": "2099-01-01T00:00:00+00:00"}
        scope = rg_scope(manifest)
        gateway = f"{scope}/providers/Microsoft.ApiManagement/service/{run}-network-apim"
        subnet = f"{scope}/providers/Microsoft.Network/virtualNetworks/{run}-network/subnets/apim-integration"
        nsg = f"{scope}/providers/Microsoft.Network/networkSecurityGroups/{run}-apim-outbound"
        tags = run_tags(manifest)
        deny = {"direction": "Outbound", "access": "Deny", "priority": 400, "destinationAddressPrefix": "Internet",
                "protocol": "*", "sourceAddressPrefix": "*", "sourcePortRange": "*", "destinationPortRange": "*"}
        rules = [{"name": "deny-internet", "properties": deny},
                 {"name": "allow-key-vault", "properties": {"direction": "Outbound", "priority": 100}},
                 {"name": "allow-private-endpoints", "properties": {"direction": "Outbound", "priority": 110}}]
        responses = {
            gateway: {"tags": tags, "sku": {"name": "StandardV2", "capacity": 1},
                      "properties": {"publicNetworkAccess": "Disabled", "provisioningState": "Succeeded",
                                     "virtualNetworkConfiguration": {"subnetResourceId": subnet}}},
            subnet: {"properties": {"addressPrefix": "10.84.25.0/27", "networkSecurityGroup": {"id": nsg}}},
            nsg: {"tags": tags, "properties": {"securityRules": rules}},
        }

        def fetch(_manifest, *args):
            return responses[args[3]] | {"id": args[3]}

        original = inspect(manifest, fetch=fetch)
        self.assertFalse(original["enabled"])
        self.assertEqual(original["source"], "10.84.25.0/27")
        proposed = canary_rule(original["source"])
        self.assertEqual(proposed["destinationAddressPrefix"], "AzureActiveDirectory")
        self.assertEqual(proposed["destinationPortRange"], "443")
        rules.append({"name": RULE, "id": original["rule_id"], "properties": proposed})
        self.assertTrue(inspect(manifest, fetch=fetch)["enabled"])
        proposed["destinationAddressPrefix"] = "Internet"
        with self.assertRaisesRegex(ValueError, "differs from the exact approved rule"):
            inspect(manifest, fetch=fetch)
        rules.pop()
        deny["access"] = "Allow"
        with self.assertRaisesRegex(ValueError, "Internet deny rule"):
            inspect(manifest, fetch=fetch)
