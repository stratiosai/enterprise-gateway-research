from copy import deepcopy
from datetime import timedelta
import unittest
from uuid import uuid4

from scenario import utc
from verify_egress_replay import PHASES, verify


class EgressReplayTest(unittest.TestCase):
    def setUp(self):
        self.start = utc() - timedelta(minutes=10)
        sub = str(uuid4())
        firewall = f"/subscriptions/{sub}/resourceGroups/lab/providers/Microsoft.Network/azureFirewalls/firewall"
        workspace = (f"/subscriptions/{sub}/resourceGroups/lab/providers/"
                     "Microsoft.OperationalInsights/workspaces/workspace")
        endpoint = f"/subscriptions/{sub}/resourceGroups/lab/providers/Microsoft.Network/privateEndpoints/vault"
        cases = {}
        web_rules = []
        for dependency in ("dns", "identity", "certificate", "telemetry", "model", "excluded-test", "control"):
            service = "identity" if dependency == "control" else dependency
            locator = service + ".example.com"
            app = {"kind": "application", "target": locator, "protocol": "https", "port": 443,
                   "collection": "baseline-app", "rule": service}
            baseline = app
            canary = app
            if dependency == "dns":
                baseline = canary = {
                    "kind": "network", "target": "10.20.0.53", "protocol": "udp", "port": 53,
                    "collection": "dns-allow", "rule": "dns",
                }
            elif dependency == "certificate":
                baseline = canary = {
                    "kind": "private-link", "target": "10.20.0.21", "protocol": "tcp", "port": 443,
                    "endpoint_id": endpoint,
                }
            elif dependency == "excluded-test":
                canary = {"kind": "network", "target": "192.0.2.8", "protocol": "tcp", "port": 443,
                          "collection": "", "rule": ""}
            elif dependency != "control":
                canary = app | {"collection": "canary-app"}
                web_rules.append({key: canary[key] for key in ("target", "protocol", "port", "rule")})
            row = {"source": "control" if dependency == "control" else "canary", "owner": "team",
                   "locator": locator, "dependency": service, "paths": {"baseline": baseline, "canary": canary}}
            if dependency == "excluded-test":
                row["test_locator"] = locator
            cases[dependency] = row
        self.binding_digest, self.review_digest = "b" * 64, "c" * 64
        self.binding = {
            "run": "eg-123456789abc", "tenant_id": str(uuid4()), "firewall_id": firewall, "workspace_id": workspace,
            "sources": {"canary": "10.20.1.0/24", "control": "10.20.2.0/24"},
            "revisions": {"baseline": "1" * 64, "canary": "2" * 64},
            "plan_review_sha256": self.review_digest, "cases": cases,
        }
        self.review = {
            "state": "plan_has_no_overlapping_web_allow", "findings": [], "canary_cidr": "10.20.1.0/24",
            "firewall_id": firewall, "reviewed_collection_name": "canary-app", "reviewed_web_rules": web_rules,
        }
        self.packet = {
            "run": self.binding["run"], "tenant_id": self.binding["tenant_id"],
            "binding_sha256": self.binding_digest, "source_mode": "fixture", "phases": [],
        }
        for phase_index, name in enumerate(PHASES):
            offset = phase_index * 30
            reviewed = "canary" if name == "canary" else "baseline"
            observations = []
            for case_index, (alias, case) in enumerate(cases.items()):
                path = case["paths"][reviewed]
                denied = reviewed == "canary" and alias == "excluded-test"
                peer = "10.20.2.6" if case["source"] == "control" else "10.20.1.6"
                service = {
                    "source_ref": f"{name}/{alias}/service", "source_ip": peer, "source_port": 48000 + case_index,
                    "destination_port": path["port"], "destination_ip": path["target"] if path["kind"] != "application" else None,
                    "locator": case["locator"], "sent_utc": self.at(offset + 4), "received_utc": self.at(offset + 9),
                    "result": "network_denied" if denied else "dependency_succeeded",
                }
                witness = path | {"source_ref": f"{name}/{alias}/witness", "utc": self.at(offset + 6), "source_ip": peer}
                if path["kind"] == "private-link":
                    witness.update(connection_state="Approved", resolved_ip=path["target"],
                                   reached_peer=path["target"], resolved_name=case["locator"])
                else:
                    witness.update(firewall_id=firewall, workspace_id=workspace, source_port=service["source_port"],
                                   matching_rows=1, action="deny" if denied else "allow", action_reason="Default Action")
                observations.append({"case": alias, "service": service, "witness": witness})
            self.packet["phases"].append({
                "name": name, "effective_utc": self.at(offset), "starts_utc": self.at(offset + 1),
                "ends_utc": self.at(offset + 20), "effective_ref": f"{name}/revision",
                "effective_sha256": self.binding["revisions"][reviewed], "observations": observations,
            })

    def at(self, seconds):
        return (self.start + timedelta(seconds=seconds)).isoformat()

    def verify(self, packet=None, binding=None):
        return verify(binding or self.binding, self.binding_digest, packet or self.packet,
                      self.review, self.review_digest, utc())

    def test_verifies_three_phases_and_keeps_peers_out_of_the_receipt(self):
        result = self.verify()
        self.assertEqual(result["verified_cases"], dict.fromkeys(PHASES, 7))
        self.assertTrue(result["prior_revision_restored_in_packet"])
        self.assertFalse(result["azure_operations_performed"])
        self.assertNotIn("10.20.", str(result))

    def test_requires_exact_rollback_digest_and_fresh_observations(self):
        packet = deepcopy(self.packet)
        packet["phases"][2]["effective_sha256"] = self.binding["revisions"]["canary"]
        with self.assertRaisesRegex(ValueError, "restoration"):
            self.verify(packet)
        packet = deepcopy(self.packet)
        packet["phases"][2]["observations"][0]["witness"] = packet["phases"][0]["observations"][0]["witness"]
        with self.assertRaisesRegex(ValueError, "references"):
            self.verify(packet)

    def test_rejects_ambiguous_or_unrelated_firewall_results(self):
        for key, value in (("matching_rows", 2), ("source_port", 48055), ("action", "allow")):
            packet = deepcopy(self.packet)
            packet["phases"][1]["observations"][5]["witness"][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "exact source socket"):
                self.verify(packet)

    def test_rejects_private_endpoint_peer_drift_and_unreviewed_allow(self):
        packet = deepcopy(self.packet)
        packet["phases"][1]["observations"][2]["witness"]["reached_peer"] = "10.20.0.111"
        with self.assertRaisesRegex(ValueError, "Private Link"):
            self.verify(packet)
        binding = deepcopy(self.binding)
        binding["cases"]["model"]["paths"]["canary"]["rule"] = "unreviewed"
        with self.assertRaisesRegex(ValueError, "exact rules"):
            self.verify(binding=binding)
