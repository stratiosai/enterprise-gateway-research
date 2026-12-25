from copy import deepcopy
import json
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import urlsplit
from uuid import uuid4

import collect_transport_path as collector
from scenario import checkpoint_once, digest, run_tags, utc
from test_verify_sse_path import SAFE_XML
import test_verify_sse_path
from transport import marked_stream_path
import test_verify_transport_path


class CollectorTest(TestCase):
    def test_private_canary_requires_one_exact_signed_caller_log(self):
        now = utc()
        marker, request_id = uuid4().hex, str(uuid4())
        ids = self.ids | {"gateway_url": self.ids["url"]}
        binding = {"edge": {}, "ids": ids, "workspace_customer_id": str(uuid4())}
        probe = {"run": self.manifest["run"], "url": ids["url"], "resource_metadata_verified": True,
                 "private_dns_verified": True, "direct_apim_timeout": True,
                 "preflight": [{"phase": "caller", "status": 204, "marker": marker, "gateway_request_id": request_id,
                                "started_utc": (now - timedelta(seconds=2)).isoformat(), "finished_utc": now.isoformat()}]}
        row = {"resource_id": ids["gateway"], "request_id": request_id, "event_utc": now.isoformat(),
               "api_id": "transport", "operation": "invoke", "revision": "1", "method": "POST", "status": "204",
               "url": ids["gateway_url"] + "?edge_preflight=" + marker}
        with patch.object(collector, "utc", return_value=now):
            result = collector.collect_preflight_canary(self.manifest, binding, probe, attempts=1,
                                                       fetch=lambda *_: [row])
            self.assertEqual(result["gateway_request_id"], request_id)
            for rows, message in (([row, row], "ambiguous"), ([row | {"url": ids["url"]}], "differs"),
                                  ([], "no matching")):
                with self.subTest(message=message), self.assertRaisesRegex(ValueError, message):
                    collector.collect_preflight_canary(self.manifest, binding, probe, attempts=1, fetch=lambda *_: rows)
            del probe["preflight"][0]["status"]
            with self.assertRaisesRegex(ValueError, "no recent successful canary"):
                collector.collect_preflight_canary(self.manifest, binding, probe, attempts=1, fetch=lambda *_: self.fail())

    def setUp(self):
        self.manifest = {"run": "eg-123456789abc", "subscription_id": str(uuid4()),
                         "tenant_id": str(uuid4()), "expires_at": "2099-01-01T00:00:00+00:00"}
        self.ids = ids = collector.targets(self.manifest)
        self.app = self.manifest["run"] + "-transport"
        origin = f"{self.app}.synthetic-env.eastus.azurecontainerapps.io"
        self.deployed = {"gateway_id": ids["gateway"], "api_id": ids["api"] + ";rev=1", "runtime_id": ids["app"],
                         "url": ids["url"], "operation": "invoke", "origin": "https://" + origin}
        customer = str(uuid4())
        resources = {
            "gateway": {"gatewayUrl": ids["url"].removesuffix("/transport/mcp"), "provisioningState": "Succeeded"},
            "api": {"apiRevision": "1", "path": "transport", "isCurrent": True},
            "operation": {"method": "POST", "urlTemplate": "/mcp"},
            "app": {"managedEnvironmentId": ids["environment"], "configuration": {"ingress": {"fqdn": origin}}},
            "environment": {"appLogsConfiguration": {"destination": "log-analytics",
                            "logAnalyticsConfiguration": {"customerId": customer}}},
            "workspace": {"customerId": customer},
            "gateway_diagnostic": {"workspaceId": ids["workspace"], "logAnalyticsDestinationType": "Dedicated",
                                   "logs": [{"category": "GatewayLogs", "enabled": True}]},
        }
        tags = run_tags(self.manifest)
        self.arm = {ids[name]: {"id": ids[name], "properties": props, "tags": tags.copy()}
                    for name, props in resources.items()}
        self.arm[ids["gateway"]]["sku"] = {"name": "Developer"}
        policy_id = ids["operation"] + "/policies/policy"
        policy = SAFE_XML.replace("<inbound>", f'<inbound><set-backend-service base-url="https://{origin}" />', 1)
        self.arm[policy_id] = {"id": policy_id, "properties": {"format": "rawxml", "value": policy}}
        self.arm[ids["gateway"] + "/diagnostics"] = {"value": []}
        diagnostic_id = ids["api"] + "/diagnostics/applicationinsights"
        self.arm[ids["api"] + "/diagnostics"] = {
            "value": [{"id": diagnostic_id, "name": "applicationinsights", "properties": {}}]
        }

    def arm_get(self, manifest, command, operation, verb, url_flag, url, header_flag, header):
        self.assertEqual((header_flag, header), ("--headers", "Accept=application/json"))
        self.assertEqual(manifest, self.manifest)
        self.assertEqual((command, operation, verb, url_flag), ("rest", "--method", "get", "--url"))
        parsed = urlsplit(url)
        self.assertEqual(parsed.netloc, "management.azure.com")
        return deepcopy(self.arm[parsed.path])

    def capture(self):
        return collector.capture(self.manifest, self.deployed, fetch=self.arm_get)

    def test_checks_workspace_and_diagnostic_scope(self):
        self.assertEqual(self.capture()["ids"], self.ids)
        monitor = self.arm[self.ids["gateway_diagnostic"]]["properties"]
        monitor["workspaceId"] = self.ids["workspace"] + "-other"
        with self.assertRaisesRegex(ValueError, "same approved workspace"):
            self.capture()
        monitor["workspaceId"] = self.ids["workspace"]
        self.arm[self.ids["api"] + "/diagnostics"]["nextLink"] = "https://example.com/next"
        with self.assertRaisesRegex(ValueError, "inventory is incomplete"):
            self.capture()

    def test_refuses_a_diagnostic_that_captures_headers(self):
        diagnostic = self.arm[self.ids["api"] + "/diagnostics"]["value"][0]
        diagnostic["properties"]["frontend"] = {"request": {"headers": ["Authorization"]}}
        with self.assertRaisesRegex(ValueError, "logs message headers"):
            self.capture()

    def test_collects_and_replays_verified_join_and_allows_immutable_retry(self):
        sample = test_verify_transport_path.TransportPathTest()
        sample.setUp()
        records = sample.records
        probe = records["probe"] | {
            "run": self.manifest["run"], "url": self.ids["url"],
            "resource_metadata_verified": True, "direct_unauthenticated_status": 403,
        }
        rows = {source: records[source] for source in ("gateway", "runtime")}
        for row in rows["gateway"]:
            row.update(resource_id=self.ids["gateway"], api_id="transport", url=self.ids["url"])
        for row in rows["runtime"]:
            row.update(resource_id=self.ids["environment"], app=self.app)
        observed = utc() - timedelta(minutes=1)
        readback = self.capture()
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with patch.object(collector, "utc", return_value=observed):
                collector.save_configuration(folder, self.manifest, readback, observed - timedelta(seconds=2))
            probe_file = folder / "probe.json"
            timing_file = folder / "timing.json"
            checkpoint_once(probe_file, probe)
            checkpoint_once(timing_file, records["timing"])
            args = (folder, self.manifest, readback, probe_file, timing_file, digest(timing_file), 2)
            with patch.object(collector, "poll_logs", return_value=rows):
                first = collector.finish(*args)
                second = collector.finish(*args)
            self.assertNotEqual(first.parent, second.parent)
            result, _ = collector.load_private(first)
            self.assertTrue(result["azure_readback_performed"])
            self.assertTrue(result["server_cancellation_verified_in_packet"])
            self.assertEqual(len(result["attempts"]), 3)
            readback["row"]["effective_policy_xml"] += " "
            with self.assertRaisesRegex(ValueError, "changed between readbacks"):
                collector.finish(*args)

    def test_polls_exact_ids_and_refuses_duplicate_rows(self):
        sample = test_verify_transport_path.TransportPathTest()
        sample.setUp()
        probe = sample.records["probe"] | {
            "run": self.manifest["run"], "url": self.ids["url"],
            "resource_metadata_verified": True, "direct_unauthenticated_status": 403,
        }
        rows = {source: sample.records[source] for source in ("gateway", "runtime")}
        readback = self.capture()
        for row in rows["gateway"]:
            row["response_status"] = str(row["response_status"])
            row["backend_status"] = str(row["backend_status"])
        for row in rows["runtime"]:
            row.update(environment="synthetic-env", observed_resource_id="")
        delays = []
        queries = []

        def query(manifest, *_args):
            self.assertEqual(manifest, self.manifest)
            statement = _args[_args.index("--analytics-query") + 1]
            queries.append(statement)
            if statement.startswith("ApiManagementGatewayLogs"):
                if not delays:
                    raise ValueError("log table has not been created yet")
                return rows["gateway"]
            return rows["runtime"] if delays else []

        self.assertEqual(collector.poll_logs(self.manifest, readback, probe, attempts=2,
                                             pause=delays.append, fetch=query), rows)
        self.assertEqual(delays, [15])
        self.assertIn(self.ids["gateway"], queries[0])
        self.assertIn(self.ids["environment"], queries[1])
        self.assertIn(r'(\{.*\})\s*$', queries[1])
        self.assertEqual(rows["runtime"][0]["resource_binding"], "workspace_and_environment")
        self.assertEqual(rows["gateway"][0]["response_status"], 200)
        rows["gateway"].append(rows["gateway"][0])
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            collector.poll_logs(self.manifest, readback, probe, attempts=1, fetch=query)

    def test_collects_private_waf_apim_and_container_app_evidence(self):
        source = test_verify_sse_path.VerifySsePathTest()
        source.setUp()
        old_gateway = source.sse_observation["gateway"]
        old_waf = source.sse_observation["waf"]
        gateway_id = self.ids["gateway"].replace("-apim", "-network-apim")
        edge_id = gateway_id.split("/providers/", 1)[0] + "/providers/Microsoft.Network/applicationGateways/employee"
        waf_id = edge_id.replace("/applicationGateways/", "/ApplicationGatewayWebApplicationFirewallPolicies/")
        workspace_id = self.ids["workspace"].replace("rg-eg-123456789abc", "approved-workspaces")
        environment_id = self.ids["environment"].replace("-apps", "-stream-apps")
        integration_id = gateway_id.split("/providers/", 1)[0] + "/providers/Microsoft.Network/virtualNetworks/lab/subnets/integration"
        private = {"run": self.manifest["run"], "listener_host": "employee.example.com",
                   "edge_id": edge_id, "waf_id": waf_id, "workspace_id": workspace_id,
                   "gateway_private_ip": "10.40.2.4", "runtime": {
                       "integration_id": integration_id, "environment_id": environment_id,
                       "environment_domain": "synthetic-env.eastus.azurecontainerapps.io",
                   }}
        ids = collector.targets(self.manifest, private)
        replacement = {self.ids[key]: ids[key] for key in ("gateway_diagnostic", "environment", "workspace", "gateway")}
        replacement["/diagnostics/applicationinsights"] = "/diagnostics/azuremonitor"
        arm = json.dumps(self.arm)
        for old, new in replacement.items():
            arm = arm.replace(old, new)
        self.arm = json.loads(arm)
        gateway = self.arm[gateway_id]
        gateway["sku"] = {"name": "StandardV2", "capacity": 1}
        gateway["properties"].update(gatewayUrl=ids["gateway_url"].removesuffix("/transport/mcp"),
                                     publicNetworkAccess="Disabled", virtualNetworkType="External",
                                     virtualNetworkConfiguration={"subnetResourceId": integration_id})
        self.arm[environment_id]["properties"].update(publicNetworkAccess="Disabled", vnetConfiguration={"internal": True},
                                                      defaultDomain=private["runtime"]["environment_domain"])
        self.arm[workspace_id].pop("tags")
        diagnostic = self.arm[ids["api"] + "/diagnostics"]["value"][0]
        diagnostic["name"] = "azuremonitor"
        diagnostic["properties"].update(loggerId=gateway_id + "/loggers/azuremonitor",
                                        sampling={"samplingType": "fixed", "percentage": 100})
        listener = source.sse_route["edge"]["listener_id"]
        readback = json.dumps({edge_id: old_gateway, waf_id: old_waf})
        for old, new in ((listener, edge_id + "/httpListeners/" + collector.LISTENER),
                         (old_gateway["id"], edge_id), (old_waf["id"], waf_id),
                         ("platform-apim.azure-api.net", urlsplit(ids["gateway_url"]).hostname)):
            readback = readback.replace(old, new)
        self.arm.update(json.loads(readback))
        deployed = self.deployed | {"gateway_id": gateway_id, "api_id": ids["api"], "url": ids["url"]}

        def read_versioned_arm(manifest, *args):
            item = self.arm_get(manifest, *args)
            url = args[args.index("--url") + 1]
            if url.endswith(environment_id + "?api-version=2025-01-01"):
                return item | {"properties": {key: value for key, value in item["properties"].items()
                                              if key != "publicNetworkAccess"}}
            return item

        def capture():
            return collector.capture(self.manifest, deployed, private=private, fetch=read_versioned_arm)

        captured = capture()
        sample = test_verify_transport_path.TransportPathTest()
        sample.setUp()
        sample.enable_edge_projection()
        records = sample.records
        probe = records["probe"] | {"run": self.manifest["run"], "url": ids["url"], "resource_metadata_verified": True}
        collector.probe_ids(probe, self.manifest, ids, utc())
        for case, gateway_row, runtime_row, edge_row in zip(
            collector.ATTEMPTS, records["gateway"], records["runtime"], records["edge_access"],
        ):
            uri = marked_stream_path("/transport/mcp", probe[case]["request_id"])
            gateway_row.update(resource_id=gateway_id, api_id="transport", url=ids["gateway_url"].removesuffix("/transport/mcp") + uri)
            runtime_row.update(resource_id=environment_id, app=self.app)
            edge_row.update(uri=uri, resource_id=edge_id, listener=collector.LISTENER, waf_policy_id=waf_id)
        with TemporaryDirectory() as tmp:
            folder = Path(tmp)
            observed = utc() - timedelta(minutes=1)
            with patch.object(collector, "utc", return_value=observed):
                collector.save_configuration(folder, self.manifest, captured, observed - timedelta(seconds=2))
            probe_file, timing_file = folder / "probe.json", folder / "timing.json"
            checkpoint_once(probe_file, probe)
            checkpoint_once(timing_file, records["timing"])
            logging = {name: records[name] for name in ("gateway", "runtime")}
            with (patch.object(collector, "poll_logs", return_value=logging),
                  patch.object(collector, "collect_edge_access", return_value=records["edge_access"]) as waf):
                receipt = collector.finish(folder, self.manifest, captured, probe_file, timing_file, digest(timing_file), 2)
            self.assertEqual(waf.call_args.args[1]["workspace_id"], workspace_id)
            result, _ = collector.load_private(receipt)
            self.assertTrue(result["private_edge_verified_in_packet"])
            self.assertIn("edge_access", result["source_sha256"])
        environment = self.arm[environment_id]["properties"]
        environment.pop("publicNetworkAccess")
        with self.assertRaisesRegex(ValueError, "closed Standard v2"):
            capture()
        environment["publicNetworkAccess"] = "Disabled"
        gateway["properties"]["publicNetworkAccess"] = "Enabled"
        with self.assertRaisesRegex(ValueError, "closed Standard v2"):
            capture()
