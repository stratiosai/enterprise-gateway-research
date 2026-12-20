from datetime import timedelta
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from apim_mcp_inventory import ARM, API, SERVICE, owner_bindings, read_gateway, registry_rows, report
from scenario import utc
from tenant_preflight import ReadFailure


class ApimInventoryTest(unittest.TestCase):
    tenant = "33333333-3333-3333-3333-333333333333"
    subscription = "11111111-1111-1111-1111-111111111111"
    other = "22222222-2222-2222-2222-222222222222"
    gateway = f"/subscriptions/{subscription}/resourcegroups/rg-team/providers/{SERVICE}/test-apim"
    api = gateway + "/apis/approved"

    def service(self, sku="BasicV2"):
        return {"id": self.gateway, "sku": {"name": sku}, "location": "eastus",
                "properties": {"publicNetworkAccess": "Disabled"}}

    def api_record(self, path):
        return {"id": path, "type": SERVICE + "/apis", "properties": {"type": "mcp", "serviceUrl": "private-origin"}}

    def test_only_exact_server_ids_match_owners_and_registry(self):
        owners = owner_bindings([{"id": self.gateway, "owner": "platform-team"},
                                 {"id": self.api, "owner": "product-team"}], {self.subscription})
        now = utc()
        registry = registry_rows({"tenant_id": self.tenant, "observed_at": now.isoformat(), "servers": [
            {"id": self.api.upper(), "state": "blocked", "registry_reference": "reviewed-test-entry"}]},
            self.tenant, {self.subscription}, now)
        fetch = Mock(side_effect=[self.service(), {"value": [self.api_record(self.api), self.api_record(self.api + "-2")]}])
        result = read_gateway(self.gateway, fetch, {self.subscription}, owners, registry)
        self.assertTrue(result["agent365_v2_server_controls_supported"])
        self.assertEqual(result["owner"], "platform-team")
        original, second = result["servers"]
        self.assertEqual(original, {"id": self.api, "owner": "product-team",
                                    "agent365": {"state": "blocked", "registry_reference": "reviewed-test-entry"}})
        self.assertIsNone(second["owner"])
        self.assertEqual(second["agent365"], {"state": "not_observed"})
        params = parse_qs(urlsplit(fetch.call_args.args[0]).query)
        self.assertEqual(params, {"api-version": [API], "$filter": ["type eq 'mcp'"]})

    def test_classic_developer_is_visible_with_no_v2_control_claim(self):
        fetch = Mock(side_effect=[self.service("Developer"), {"value": [self.api_record(self.api)]}])
        row = read_gateway(self.gateway, fetch, {self.subscription}, {}, None)
        self.assertFalse(row["agent365_v2_server_controls_supported"])
        self.assertEqual(row["servers"][0]["agent365"], {"state": "owner_observation_required"})

    def test_truncated_inventory_withholds_partial_server_readback(self):
        first = {"value": [self.api_record(self.api)],
                 "nextLink": f"{ARM}{self.gateway}/apis?api-version={API}&%24skip=1"}
        fetch = Mock(side_effect=[self.service(), first, ReadFailure("permission_denied")])
        row = read_gateway(self.gateway, fetch, {self.subscription}, {}, None)
        self.assertEqual(row["server_inventory"], "permission_denied")
        self.assertEqual(row["servers"], [])

    def test_other_gateway_response_and_duplicate_api_are_rejected(self):
        for results in ([self.api.replace("test-apim", "another-apim")], [self.api, self.api]):
            with self.subTest(results=results):
                fetch = Mock(side_effect=[self.service(), {"value": [self.api_record(path) for path in results]}])
                with self.assertRaisesRegex(ValueError, "parent or duplicate"):
                    read_gateway(self.gateway, fetch, {self.subscription}, {}, None)

    def test_stale_or_cross_subscription_registry_rows_rejected(self):
        now = utc()
        document = {"tenant_id": self.tenant, "observed_at": (now - timedelta(days=2)).isoformat(), "servers": []}
        with self.assertRaisesRegex(ValueError, "older"):
            registry_rows(document, self.tenant, {self.subscription}, now)
        document |= {"observed_at": now.isoformat(), "servers": [{"id": self.api.replace(self.subscription, self.other),
                                                                "state": "available", "registry_reference": "a"}]}
        with self.assertRaisesRegex(ValueError, "outside"):
            registry_rows(document, self.tenant, {self.subscription}, now)

    def test_two_subscriptions_distinguish_empty_read_and_denial(self):
        def query(*args):
            sub = args[args.index("--subscription") + 1]
            if args[:2] == ("account", "show"):
                return {"id": sub, "tenantId": self.tenant, "state": "Enabled", "environmentName": "AzureCloud"}
            if sub == self.other:
                raise ReadFailure("permission_denied")
            return []

        result = report(self.tenant, [self.subscription, self.other], {}, None, query=query)
        self.assertEqual(result["subscriptions"][self.subscription]["state"], "no_visible_gateways")
        self.assertEqual(result["subscriptions"][self.other]["state"], "permission_denied")
        self.assertEqual(result["runtime_enforcement"], "not_measured")

