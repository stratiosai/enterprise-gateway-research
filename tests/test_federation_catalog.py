from copy import deepcopy
from datetime import timedelta
import unittest
from unittest.mock import Mock, patch

import test_federation_contract
import federation_catalog as catalog


class FederationCatalogTest(unittest.TestCase):
    def setUp(self):
        fixture = test_federation_contract.FederationContractTest()
        fixture.setUp()
        self.binding, self.pair, self.contract = fixture.binding, fixture.pair, fixture.contract
        for row in self.pair["routes"].values():
            row["origin"] = f"https://{row['run']}-federation.pilot.azurecontainerapps.io"
        self.manifest = {"run": "eg-432143214321", "tenant_id": self.binding["tenant_id"],
                         "subscription_id": self.binding["gateways"]["platform"]["subscription_id"],
                         "expires_at": (catalog.utc() + timedelta(minutes=1)).isoformat()}
        self.owners = {side: {"owner": f"{side}-team", "support": f"{side}-support", "apim_revision": "1"}
                       for side in catalog.GATEWAYS}
        self.plan = catalog.registration(self.manifest, self.binding, self.pair, self.owners, self.contract)

    def test_source_verification_requires_exact_passthrough_and_policy(self):
        by_id = {row["source_api"]: row for row in self.plan["entries"].values()}
        raw_xml = "<policies />"
        for row in by_id.values():
            row["policy_sha256"] = catalog.sha256(raw_xml.encode()).hexdigest()

        def get(scope, resource, version, fetch, **options):
            if resource.endswith("/policies/policy"):
                self.assertIn(resource.removesuffix("/policies/policy"), by_id)
                self.assertEqual(options, {"format": "rawxml"})
                return {"value": raw_xml}
            if resource.endswith("/backends/hf-lab"):
                api = resource.removesuffix("/backends/hf-lab") + "/apis/hf-lab"
                self.assertEqual(scope["subscription_id"], by_id[api]["subscription_id"])
                return {"url": by_id[api]["origin"]}
            self.assertEqual(scope["subscription_id"], by_id[resource]["subscription_id"])
            return {"type": "mcp", "path": "hf-lab", "protocols": ["https"], "isCurrent": True,
                    "apiRevision": "1", "backendId": "hf-lab", "mcpProperties": {
                        "endpoints": {"mcp": {"uriTemplate": "/mcp"}}}}

        fetch = Mock(side_effect=lambda scope, *_: {"tenantId": scope["tenant_id"], "id": scope["subscription_id"],
                                                   "environmentName": "AzureCloud", "state": "Enabled"})
        with patch.object(catalog, "arm_get", side_effect=get):
            catalog.verify_sources(self.plan, fetch)
            raw_xml = "<policies><inbound/></policies>"
            with self.assertRaisesRegex(ValueError, "policy differs"):
                catalog.verify_sources(self.plan, fetch)

    def test_registration_payload_keeps_each_owners_exact_advertised_gateway(self):
        before = [{"key": "unrelated"}]
        after = before + [{"key": key} for key in self.plan["entries"]]
        writer, checkpoint = Mock(), Mock()
        with patch.object(catalog, "verify_sources"), patch.object(catalog, "pages", return_value=[]), \
                patch.object(catalog, "inventory", side_effect=[before, after]), \
                patch.object(catalog, "catalog_verify", return_value={"registration_readback": True}):
            catalog.publish(self.manifest, self.plan, checkpoint, writer=writer)
        checkpoint.assert_called_once()
        deployments = [call.args for call in writer.call_args_list if "/deployments/" in call.args[2]]
        self.assertEqual(len(deployments), 2)
        for _, method, resource, payload in deployments:
            self.assertEqual(method, "put")
            owner = resource.split("/apis/")[1].split("/")[0]
            self.assertEqual(payload["properties"]["server"]["runtimeUri"], [self.plan["entries"][owner]["endpoint"]])
            self.assertNotIn("azurecontainerapps.io", str(payload))

    def test_other_origin_and_existing_asset_refused_before_writes(self):
        spoofed = deepcopy(self.pair)
        spoofed["routes"]["domain"]["origin"] = self.pair["routes"]["platform"]["origin"]
        with self.assertRaisesRegex(ValueError, "disposable backend"):
            catalog.registration(self.manifest, self.binding, spoofed, self.owners, self.contract)
        writer = Mock()
        with patch.object(catalog, "verify_sources"), patch.object(catalog, "inventory", return_value=[{"key": "federation-domain"}]), \
                self.assertRaisesRegex(ValueError, "already exist"):
            catalog.publish(self.manifest, self.plan, Mock(), writer=writer)
        writer.assert_not_called()
