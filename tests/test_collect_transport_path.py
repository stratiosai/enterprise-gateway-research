from copy import deepcopy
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
import test_verify_transport_path


class CollectorTest(TestCase):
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
