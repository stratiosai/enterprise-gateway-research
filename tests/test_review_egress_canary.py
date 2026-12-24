from pathlib import Path
import sys
import unittest
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from review_egress_canary import APP, NETWORK, inspect


class CanaryPlanTest(unittest.TestCase):
    def setUp(self):
        self.subscription = str(uuid4())
        self.firewall_id = f"/subscriptions/{self.subscription}/resourceGroups/rg-example/providers/Microsoft.Network/azureFirewalls/scr"
        self.canary = "10.84.25.0/27"
        self.address = "module.egress.azurerm_firewall_application_rule_collection.canary"
        self.firewall = {"mode": "managed", "type": "azurerm_firewall", "address": "azurerm_firewall.fw", "values": {
            "id": self.firewall_id, "name": "scr", "resource_group_name": "rg-example", "firewall_policy_id": None,
        }}
        self.approved = self.collection(APP, self.address, {
            "name": "inference", "source_addresses": [self.canary], "target_fqdns": ["inference.example.com"],
            "protocol": [{"type": "Https", "port": 443}],
        })
        self.broad = {"name": "broad-web", "protocols": ["TCP"], "destination_ports": ["20-500"],
                      "destination_addresses": ["*"], "source_addresses": ["10.84.0.0/16"]}

    def collection(self, kind, address, rule, **extra):
        return {"mode": "managed", "type": kind, "address": address, "values": {
            "name": address.rsplit(".", 1)[-1], "resource_group_name": "rg-example",
            "azure_firewall_name": "scr", "action": "Allow", "rule": [rule],
        } | extra}

    def run_review(self, existing, changes=()):
        plan = {"planned_values": {"root_module": {"resources": [self.firewall, *existing],
                                                   "child_modules": [{"resources": [self.approved]}]}},
                "resource_changes": changes}
        return inspect(plan, self.firewall_id, self.canary, self.address)

    def test_shared_network_allow_must_exclude_canary(self):
        existing = self.collection(NETWORK, "azurerm_firewall_network_rule_collection.egress", self.broad)
        report = self.run_review([existing])
        self.assertEqual(report["state"], "overlapping_allow_rules")
        self.assertEqual(report["findings"][0]["reason"], "network_web_allow")
        existing["values"]["rule"][0]["source_addresses"] = ["10.84.25.32/27"]
        self.assertEqual(self.run_review([existing])["state"], "plan_has_no_overlapping_web_allow")

    def test_application_overlap_and_non_web_network_control(self):
        app = self.collection(APP, "azurerm_firewall_application_rule_collection.other", self.approved["values"]["rule"][0]
                              | {"target_fqdns": ["*.example.com"]})
        dns = self.collection(NETWORK, "azurerm_firewall_network_rule_collection.dns",
                              self.broad | {"protocols": ["UDP"], "destination_ports": ["53"]})
        sql = self.collection(APP, "azurerm_firewall_application_rule_collection.database",
                              self.approved["values"]["rule"][0] | {"protocol": [{"type": "Mssql", "port": 1433}]})
        report = self.run_review([app, dns, sql])
        self.assertEqual([finding["reason"] for finding in report["findings"]], ["other_app_allow"])

    def test_resolves_ip_group_and_rejects_unknown_rule_values(self):
        group_id = f"/subscriptions/{self.subscription}/resourceGroups/rg-example/providers/Microsoft.Network/ipGroups/group"
        group = {"mode": "managed", "type": "azurerm_ip_group", "address": "azurerm_ip_group.group",
                 "values": {"id": group_id, "cidrs": ["10.84.25.20-10.84.25.40"]}}
        existing = self.collection(NETWORK, "azurerm_firewall_network_rule_collection.egress", self.broad
                                   | {"source_addresses": [], "source_ip_groups": [group_id]})
        self.assertEqual(self.run_review([group, existing])["findings"][0]["reason"], "network_web_allow")
        with self.assertRaisesRegex(ValueError, "resolve each referenced IP group"):
            self.run_review([existing])
        with self.assertRaisesRegex(ValueError, "remain unknown"):
            self.run_review([group, existing], [{"address": existing["address"], "change": {
                "after_unknown": {"rule": True},
            }}])

    def test_provider_empty_leafs_are_definite_but_unknown_targets_are_rejected(self):
        change = {"address": self.address, "change": {"after_unknown": {
            "id": True, "rule": [{"protocol": [{}], "source_addresses": [False], "target_fqdns": [False]}],
        }}}
        self.assertEqual(self.run_review([], [change])["state"], "plan_has_no_overlapping_web_allow")
        change["change"]["after_unknown"]["rule"][0]["target_fqdns"][0] = True
        with self.assertRaisesRegex(ValueError, "remain unknown"):
            self.run_review([], [change])
