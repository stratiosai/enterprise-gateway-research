from datetime import datetime, timedelta
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

import test_federation
import federation_handoff as handoff


class FederationHandoffTest(unittest.TestCase):
    def setUp(self):
        self.now = datetime.fromisoformat("2026-12-19T18:00:00Z")
        self.tenant = test_federation.ident(1)
        self.actors = {"reader": test_federation.ident(2), "analyst": test_federation.ident(3)}
        self.runs = {"platform": "eg-111111111111", "domain": "eg-222222222222"}
        self.subscriptions = {"platform": test_federation.ident(4), "domain": test_federation.ident(5)}
        self.connections, self.resources = {}, {}
        for offset, (label, run) in enumerate(self.runs.items()):
            sub = self.subscriptions[label]
            group = f"/subscriptions/{sub}/resourcegroups/rg-{run}/providers/"
            identity = {"tenant_id": self.tenant, "catalog_app_id": test_federation.ident(6 + offset),
                        "clients": {client: {"client_id": test_federation.ident(i + 30 + offset * 10)}
                                    for i, client in enumerate(handoff.CLIENTS)}}
            route = {
                "gateway_id": group + f"microsoft.apimanagement/service/{run}-apim",
                "endpoint": f"https://{run}-apim.azure-api.net/hf-lab/mcp",
                "workspace_id": group + f"microsoft.operationalinsights/workspaces/{run}-logs",
                "insights_id": group + f"microsoft.insights/components/{run}-insights",
                "audience": identity["catalog_app_id"], "policy_revision": "a" * 64,
            }
            backend = {"table_id": group + f"microsoft.storage/storageaccounts/eg{run[3:]}audit"
                                   "/tableservices/default/tables/federationcalls",
                       "origin": f"https://{run}-federation.test.eastus.azurecontainerapps.io"}
            self.connections[label] = {client: row | {"connection_ref": f"{label}/{client}"}
                                       for client, row in identity["clients"].items()}
            self.resources[label] = identity, route, backend

    def stage_outputs(self, directory, stage):
        name = next(name for name, run in self.runs.items() if run == directory.name)
        identity, route, backend = self.resources[name]
        return {
            "federation-identity": {"federation_identity": identity},
            "federation-publish-gateway": {"federation_route": route},
            "federation-publish-runtime": {"federation_backend": backend},
        }[stage]

    def test_prepares_exact_pair_and_bounds_collector_windows(self):
        env = {"LAB_TENANT": self.tenant, "LAB_PLATFORM_SUBSCRIPTION": self.subscriptions["platform"],
               "LAB_DOMAIN_SUBSCRIPTION": self.subscriptions["domain"]}
        with TemporaryDirectory() as directory, patch.dict("os.environ", env), patch.object(handoff, "utc", return_value=self.now):
            root = Path(directory)
            for label, alias in self.runs.items():
                run_path = root / alias
                run_path.mkdir(mode=0o700)
                handoff.write_once(run_path / "binding.json", {
                    "run": alias, "subscription_id": self.subscriptions[label], "tenant_id": self.tenant,
                    "expires_at": (self.now + timedelta(hours=1)).isoformat(),
                })
                handoff.write_once(run_path / "federation-identity.inputs.json", {"actors": self.actors})
            with patch.object(handoff, "outputs", side_effect=self.stage_outputs), \
                    patch.object(handoff, "cloud_preflight"), patch.object(handoff, "cost_check"), \
                    patch.object(handoff, "verify_live", side_effect=lambda _, manifest, *_rest, **_options: {
                        "anonymous_status": 401, "gateway_principal_id": manifest["subscription_id"],
                    }) as live:
                binding, pair = handoff.prepare(root, self.runs, self.connections)
                self.assertEqual(live.call_count, 2)
                self.assertEqual(len(handoff.make_plan(binding)["cases"]), 18)
                self.assertEqual(pair["routes"]["domain"]["anonymous_status"], 401)
                self.assertEqual(pair["routes"]["domain"]["run"], self.runs["domain"])
                start = self.now + timedelta(minutes=1)
                end = self.now + timedelta(minutes=12)
                configs = handoff.windows(pair, start.isoformat(), end.isoformat(), end)
                self.assertEqual(configs["backend"]["routes"]["domain"]["table_id"], self.resources["domain"][2]["table_id"])
                self.assertEqual(configs["azure"]["routes"]["platform"]["workspace_id"],
                                 self.resources["platform"][1]["workspace_id"])
                with self.assertRaisesRegex(ValueError, "within the lease"):
                    handoff.windows(pair, start.isoformat(), (end + timedelta(hours=1)).isoformat(), end + timedelta(hours=1))
                self.connections["domain"]["studio"]["client_id"] = test_federation.ident(999)
                with self.assertRaisesRegex(ValueError, "unexpected OAuth client"):
                    handoff.prepare(root, self.runs, self.connections)

    def test_live_policy_drift_prevents_handoff(self):
        identity, route, backend = self.resources["platform"]
        run = self.runs["platform"]
        manifest = {"run": run, "tenant_id": self.tenant, "subscription_id": self.subscriptions["platform"],
                    "region": "eastus", "expires_at": self.now.isoformat()}
        details = handoff.route_details(manifest, identity, route, backend, self.connections["platform"])
        policy = f'<policies><inbound><trace>{route["policy_revision"]}</trace></inbound></policies>'
        stage_state = {handoff.POLICY_ADDRESS: {"values": {"xml_content": policy}}}
        live = {"type": "mcp", "path": "hf-lab", "backendId": "hf-lab", "subscriptionRequired": False,
                "mcpProperties": {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}}}
        live_backend = {"properties": {"url": backend["origin"]}}
        principal, client = test_federation.ident(7), test_federation.ident(8)
        mi = handoff.rg_scope(manifest).lower() + f"/providers/microsoft.managedidentity/userassignedidentities/{run}-gateway"
        service = {"sku": {"name": "Developer", "capacity": 1}, "location": "East US", "tags": handoff.run_tags(manifest),
                   "properties": {"provisioningState": "Succeeded", "gatewayUrl": f"https://{run}-apim.azure-api.net"},
                   "identity": {"type": "UserAssigned", "userAssignedIdentities": {
                       mi: {"principalId": principal, "clientId": client}}}}
        outputs = {"catalog": {"gateway_principal_id": principal, "gateway_client_id": client}}
        with patch.object(handoff, "outputs", return_value=outputs), \
                patch.object(handoff, "verify_identity", return_value={"state": "verified_with_gateway"}), \
                patch.object(handoff, "terraform_state", return_value=stage_state), \
                patch.object(handoff, "arm_get", side_effect=[service, {"properties": live}, live_backend,
                                                             {"properties": {"value": "<policies/>"}}]), \
                patch.object(handoff, "probe_anonymous") as probe:
            with self.assertRaisesRegex(ValueError, "policy differs"):
                handoff.verify_live(Path(run), manifest, details, identity, self.actors)
            probe.assert_not_called()

        runtime = {"tags": handoff.run_tags(manifest), "properties": {
            "configuration": {"ingress": {"fqdn": backend["origin"].removeprefix("https://")}},
        }}
        with patch.object(handoff, "outputs", return_value=outputs), \
                patch.object(handoff, "verify_identity", return_value={"state": "verified_with_gateway"}), \
                patch.object(handoff, "terraform_state", return_value=stage_state), \
                patch.object(handoff, "arm_get", side_effect=[service, {"properties": live}, live_backend,
                                                             {"properties": {"value": "\n" + policy}}, runtime, {}]), \
                patch.object(handoff, "verify_telemetry", return_value={"configuration_verified": True}), \
                patch.object(handoff, "probe_anonymous", return_value=401), \
                patch.object(handoff, "probe_backend", return_value=200) as ready:
            proof = handoff.verify_live(Path(run), manifest, details, identity, self.actors)
            self.assertEqual((proof["anonymous_status"], proof["origin_health_status"]), (401, 200))
            ready.assert_called_once_with(backend["origin"])

    def test_telemetry_requires_the_exact_regional_destination_and_no_payload_capture(self):
        _, route, _ = self.resources["platform"]
        gateway, workspace, insights = (route[key] for key in ("gateway_id", "workspace_id", "insights_id"))
        logger = gateway + "/loggers/protected-read"
        api_diagnostic = gateway + "/apis/hf-lab/diagnostics/applicationinsights"
        diagnostic_scope = gateway + "/providers/microsoft.insights/diagnosticsettings"
        capture = {"request": {"headers": [], "body": {"bytes": 0}}}
        settings = {"loggerId": logger, "sampling": {"percentage": 100, "samplingType": "fixed"}, "logClientIp": False,
                    "httpCorrelationProtocol": "W3C", "frontend": capture}
        sink = {"workspaceId": workspace, "logAnalyticsDestinationType": "Dedicated",
                "logs": [{"category": "GatewayLogs", "enabled": True}]}
        rows = {workspace: {"id": workspace, "location": "East US"},
                insights: {"id": insights, "properties": {"WorkspaceResourceId": workspace}},
                logger: {"id": logger, "properties": {"resourceId": insights, "loggerType": "applicationInsights"}},
                api_diagnostic.rsplit("/", 1)[0]: {"value": [{"id": api_diagnostic, "properties": settings}]},
                gateway + "/diagnostics": {"value": []},
                diagnostic_scope: {"value": [{"id": diagnostic_scope + "/protected-read", "properties": sink}]}}

        def fetch(manifest, *args):
            self.assertEqual(args[:4], ("rest", "--method", "get", "--url"))
            return rows[urlsplit(args[4]).path]

        checked = handoff.verify_telemetry({"region": "eastus"}, route, fetch)
        self.assertTrue(checked["configuration_verified"])
        capture["request"]["body"]["bytes"] = 1
        with self.assertRaisesRegex(ValueError, "payload bytes"):
            handoff.verify_telemetry({"region": "eastus"}, route, fetch)
        capture["request"]["body"]["bytes"] = 0
        sink["eventHubAuthorizationRuleId"] = "/other/sink"
        with self.assertRaisesRegex(ValueError, "log sink"):
            handoff.verify_telemetry({"region": "eastus"}, route, fetch)

    def test_guarded_policy_revision_is_read_from_the_live_matching_xml(self):
        revision = "a" * 64
        value = f"audit[&quot;policyVersion&quot;] = &quot;{revision}&quot;;"
        xml = (f'<policies><inbound><set-variable name="federation-decision" value="{value}"/></inbound>'
               f'<backend/><outbound/><on-error><metadata name="audit" value="{value}"/></on-error></policies>')
        path = self.resources["platform"][1]["gateway_id"] + "/apis/hf-lab/policies/policy"
        plan = {"resource": path, "publish_xml": xml}
        receipt = {"resource": path, "plan_sha256": "reviewed", "outcome": "applied",
                   "observed": {"policy_sha256": handoff.sha256(xml.encode()).hexdigest()}}
        self.assertEqual(handoff.guarded_revision(path, xml, (plan, receipt, "reviewed")), revision)
        with self.assertRaisesRegex(ValueError, "guarded publication"):
            handoff.guarded_revision(path, xml.replace(revision, "b" * 64), (plan, receipt, "reviewed"))

    def test_assembles_only_receipts_for_exact_attempts_and_azure_read(self):
        binding, _, evidence = test_federation.fixture()
        binding["environment"] = evidence["environment"] = "lab"
        with TemporaryDirectory() as directory:
            root = Path(directory)
            binding_file, attempts_file, azure_file, backend_file = [
                root / f"{name}.json" for name in ("bindings", "attempts", "azure", "backend")
            ]
            binding_file.write_text(json.dumps(binding))
            attempts_file.write_text(json.dumps({"environment": "lab", "attempts": evidence["attempts"]}))
            common = {"environment": "lab", "gaps": {}, "bindings_sha256": handoff.digest(binding_file),
                      "bundle_sha256": handoff.digest(attempts_file)}
            azure_file.write_text(json.dumps(common | {"gateway": evidence["gateway"]}))
            backend_file.write_text(json.dumps(common | {"backend": evidence["backend"],
                                                        "azure_receipt_sha256": handoff.digest(azure_file)}))
            bundle = handoff.assemble(binding_file, attempts_file, azure_file, backend_file)
            self.assertEqual(len(bundle["backend"]), 18)
            self.assertEqual(bundle["receipt_digests"]["azure"], handoff.digest(azure_file))
            with azure_file.open("a") as output:
                output.write("\n")
            with self.assertRaisesRegex(ValueError, "different Azure receipt"):
                handoff.assemble(binding_file, attempts_file, azure_file, backend_file)
