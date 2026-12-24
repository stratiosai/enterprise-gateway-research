from copy import deepcopy
from datetime import timedelta
import unittest
from uuid import uuid4

from catalog_release import document_hash
from edge_client_matrix import verify
from scenario import utc


class EdgeClientMatrixTest(unittest.TestCase):
    def setUp(self):
        self.start = utc() - timedelta(minutes=1)
        run = "eg-123456789abc"
        tenant, sub = str(uuid4()), str(uuid4())
        base = f"/subscriptions/{sub}/resourceGroups/team/providers/Microsoft.ApiManagement/service/gateway"
        routes = {}
        for visibility, host, api in (("private", "employee.example.com", "employee"),
                                      ("public", "agents.example.com", "agents")):
            routes[visibility] = {
                "endpoint": f"https://{host}/catalog/mcp", "source_api_id": f"{base}/apis/{api}",
                "listener_id": f"owner-listener-{visibility}", "visibility": visibility, "environment": "sandbox",
                "owners": {key: key + "-team" for key in ("dns", "edge", "network", "gateway", "certificate")},
                "peer_networks": ["10.4.0.0/24"] if visibility == "private" else ["192.0.2.0/24"],
                "certificate_sha256": ["a" * 64],
            }
        paths = {name: {"route": route, "runtime_instance": name + "-fixture", "expected": expected} for name, route, expected in (
            ("managed_inside", "private", "reachable"), ("public_outside", "private", "private_denied"),
            ("foundry_hosted", "public", "reachable"), ("studio_hosted", "public", "reachable"),
        )}
        self.binding = {"tenant_id": tenant, "run": run, "approved_subscriptions": [sub], "routes": routes, "paths": paths}
        self.packet = {
            "tenant_id": tenant, "run": run, "binding_sha256": document_hash(self.binding), "source_mode": "fixture",
            "starts_utc": self.at(0), "ends_utc": self.at(25), "client_observations": [], "gateway_observations": [],
        }
        for runtime, path in paths.items():
            route = routes[path["route"]]
            common = {
                "runtime": runtime, "runtime_instance": path["runtime_instance"], "environment": route["environment"],
                "endpoint": route["endpoint"], "source_ref": "client/" + runtime,
                "sent_utc": self.at(2), "received_utc": self.at(4), "dns_addresses": [], "tls": None,
            }
            if path["expected"] == "private_denied":
                self.packet["client_observations"].append(common | {
                    "outcome": "private_denied", "dns_state": "authoritative_name_absent",
                    "gateway_request_id": None, "http_status": None,
                })
                continue
            request, case = str(uuid4()), str(uuid4())
            inside = runtime == "managed_inside"
            if inside:
                common.update(
                    dns_addresses=["10.4.0.5"],
                    tls={"peer_ip": "10.4.0.5", "sni": "employee.example.com", "chain_validated": True,
                         "certificate_sha256": "a" * 64, "protocol": "TLSv1.2"},
                )
            self.packet["client_observations"].append(common | {
                "outcome": "reachable", "dns_state": "resolved" if inside else "not_exposed",
                "gateway_request_id": request, "case_ref": case, "http_status": 401 if inside else 200,
            })
            self.packet["gateway_observations"].append({
                "request_id": request, "source_ref": "gateway/" + runtime, "case_ref": case,
                "source_api_id": route["source_api_id"], "listener_id": route["listener_id"],
                "consumer_host": "employee.example.com" if inside else "agents.example.com", "utc": self.at(3),
                "http_status": 401 if inside else 200, "outcome": "authentication_required" if inside else "allow",
                "backend_calls": 0 if inside else 1,
            })

    def at(self, elapsed):
        return (self.start + timedelta(seconds=elapsed)).isoformat()

    def test_verifies_dns_and_tls_inside_and_native_hosted_receipts(self):
        receipt = verify(self.binding, self.packet, utc())
        self.assertEqual(len(receipt["verified"]), 4)
        self.assertFalse(receipt["findings"])
        self.assertEqual(sum(row.get("dns_observed", False) for row in receipt["verified"]), 1)

    def test_refuses_hosted_dns_borrowing_and_wrong_listener(self):
        packet = deepcopy(self.packet)
        packet["client_observations"][-1]["dns_addresses"] = ["10.4.0.5"]
        with self.assertRaisesRegex(ValueError, "cannot inherit"):
            verify(self.binding, packet, utc())
        packet = deepcopy(self.packet)
        packet["gateway_observations"][-1]["listener_id"] = "different-listener"
        with self.assertRaisesRegex(ValueError, "exact listener"):
            verify(self.binding, packet, utc())

    def test_timeout_is_not_proof_of_private_absence(self):
        packet = deepcopy(self.packet)
        packet["client_observations"][1]["dns_state"] = "timeout"
        with self.assertRaisesRegex(ValueError, "authoritative absence"):
            verify(self.binding, packet, utc())

    def test_records_a_blocker_without_claiming_runtime_reachability(self):
        packet = deepcopy(self.packet)
        packet["client_observations"][-1].update(outcome="blocked", reason="connector route unavailable",
                                                owner="studio-team", gateway_request_id=None)
        packet["gateway_observations"].pop()
        receipt = verify(self.binding, packet, utc())
        self.assertEqual(len(receipt["verified"]), 3)
        self.assertEqual(receipt["findings"], [
            {"runtime": "studio_hosted", "issue": "runtime_unverified", "owner": "studio-team"},
        ])
