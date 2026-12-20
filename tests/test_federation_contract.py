from copy import deepcopy
from datetime import timedelta
import json
import unittest
from unittest.mock import Mock

from test_federation import fixture, ident
import federation_contract as conformance
from services.catalog_mcp.federation import TOOLS


class FederationContractTest(unittest.TestCase):
    def setUp(self):
        self.binding = fixture()[0] | {"environment": "lab"}
        self.contract = json.loads(conformance.CONTRACT.read_text())
        now = conformance.utc()
        self.pair = {"verified_at": (now - timedelta(minutes=1)).isoformat(),
                     "expires_at": (now + timedelta(minutes=2)).isoformat(), "routes": {}}
        for index, side in enumerate(conformance.GATEWAYS, 1):
            run = f"eg-{index:012x}"
            target = self.binding["gateways"][side]
            target["resource_id"] = (f"/subscriptions/{target['subscription_id']}/resourcegroups/rg-{run}/providers/"
                                     f"microsoft.apimanagement/service/{run}-apim")
            target["audience"] = ident(50 + index)
            self.pair["routes"][side] = {"run": run, "subscription_id": target["subscription_id"],
                                         "endpoint": f"https://{run}-apim.azure-api.net/hf-lab/mcp",
                                         "origin": f"https://{run}-federation.fixture.azurecontainerapps.io",
                                         "policy_revision": target["policy_revision"], "policy_raw_sha256": "b" * 64}

    def capture(self, side):
        connection = self.binding["gateways"][side]["connections"]["codex-desktop"]
        verifier = Mock()
        verifier.return_value.validated_claims.return_value = (self.binding["actors"]["reader"],
            {"azp": connection["client_id"], "roles": ["Mcp.Reader"], "scp": "Mcp.Invoke"}, "private-token")
        first, second = ({"name": name, **value} for name, value in TOOLS.items())
        version = self.contract["protocol_version"]
        send = Mock(side_effect=[
            (200, {"jsonrpc": "2.0", "id": 1, "result": {"protocolVersion": version}}, "private-session", None, None),
            (202, {}, "private-session", None, None),
            (200, {"jsonrpc": "2.0", "id": 2, "result": {"tools": [first], "nextCursor": "private-cursor"}},
             "private-session", None, None),
            (200, {"jsonrpc": "2.0", "id": 3, "result": {"tools": [second]}}, "private-session", None, None),
        ])
        def denied_origin(endpoint, token, method, data, *, captured_headers, timeout):
            self.assertEqual(endpoint, self.pair["routes"][side]["origin"] + "/mcp")
            self.assertEqual(token, "private-token")
            self.assertEqual(method, "initialize")
            captured_headers["empty_body"] = True
            return 403, None, {}, False, None, None

        capture = conformance.capture(self.binding, self.pair, side, "codex-desktop", "private-token", self.contract,
                                      send=send, token_verifier=verifier,
                                      check_destination=lambda *_: self.pair["routes"][side]["origin"],
                                      send_origin=denied_origin)
        self.assertEqual(send.call_args.args[-3:], ({"cursor": "private-cursor"}, 3, "private-session"))
        self.assertNotIn("private-", json.dumps(capture))
        return capture

    def test_same_reviewed_contract_and_distinct_catalog_deployments(self):
        captures = {side: self.capture(side) for side in conformance.GATEWAYS}
        reviewed = conformance.verify(self.binding, self.pair, self.contract, captures)
        self.assertEqual(reviewed["contract_version"], "1.0.0")
        self.assertFalse(reviewed["independent_rollback_verified"])
        workspace = "/approved/catalog/workspaces/default"
        catalog = {"utc": conformance.utc().isoformat(), "workspace": workspace, "verified": [
            {"source_api": self.binding["gateways"][side]["resource_id"] + "/apis/hf-lab",
             "tool_contract_sha256": reviewed["tool_contract_sha256"], "policy_sha256": "b" * 64,
             "deployment": f"{workspace}/apis/{side}/deployments/production"} for side in conformance.GATEWAYS
        ]}
        report = conformance.verify(self.binding, self.pair, self.contract, captures, catalog)
        self.assertEqual(set(report["verified_catalog_deployments"]), set(conformance.GATEWAYS))
        catalog["verified"][1]["policy_sha256"] = "c" * 64
        with self.assertRaisesRegex(ValueError, "registration differs"):
            conformance.verify(self.binding, self.pair, self.contract, captures, catalog)

    def test_schema_drift_and_cross_route_receipts_fail(self):
        captures = {side: self.capture(side) for side in conformance.GATEWAYS}
        drifted = deepcopy(captures)
        drifted["domain"]["pages"][0]["response"]["result"]["tools"][0]["inputSchema"] = {"type": "object"}
        with self.assertRaisesRegex(ValueError, "differs from the reviewed contract"):
            conformance.verify(self.binding, self.pair, self.contract, drifted)
        with self.assertRaisesRegex(ValueError, "different route"):
            conformance.verify(self.binding, self.pair, self.contract, captures | {"domain": captures["platform"]})
        captures["domain"]["direct_origin_status"] = 200
        with self.assertRaisesRegex(ValueError, "different route"):
            conformance.verify(self.binding, self.pair, self.contract, captures)
