import io
import json
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from threading import Barrier
from unittest import TestCase
from unittest.mock import Mock, patch
from uuid import uuid4
from wsgiref.util import setup_testing_defaults
from wsgiref.validate import validator

from azure.core.exceptions import AzureError

from services.catalog_mcp import federation as fixture
from services.shared.entra import Unauthorized
from test_federation import federation, fixture as matrix
from federation_backend import collect, summarize


class FixtureTest(TestCase):
    def setUp(self):
        self.table = Mock()
        self.gateway = Mock()
        self.user = Mock(return_value=("reader", {"azp": "approved", "scp": "Mcp.Invoke",
                                                  "roles": ["Mcp.Reader"]}, "unused"))
        self.app = validator(fixture.create_app(self.gateway, self.user, {"approved"}, fixture.Ledger(self.table)))
        self.rid = str(uuid4())

    def call(self, method, params, rpc_id=1, *, request_id=None):
        request = {"jsonrpc": "2.0", "method": method, "params": params}
        if rpc_id is not None:
            request["id"] = rpc_id
        body = json.dumps(request).encode()
        rid = request_id or self.rid
        environ = {"SCRIPT_NAME": "", "QUERY_STRING": "", "REQUEST_METHOD": "POST", "PATH_INFO": "/mcp", "CONTENT_TYPE": "application/json",
                   "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
                   "HTTP_X_MCP_REQUEST_ID": rid, "HTTP_X_MCP_CASE_REF": rid}
        setup_testing_defaults(environ)
        outer = {}

        def start(status, headers, exc_info=None):
            outer["status"] = status

        response = self.app(environ, start)
        try:
            payload = b"".join(response)
        finally:
            response.close()
        return outer["status"], json.loads(payload) if payload else None

    def rows(self):
        return [args.args[0] for args in self.table.create_entity.call_args_list]

    def counts(self, tool):
        now = datetime.now(timezone.utc)
        return summarize(self.rows(), self.rid, tool, now - timedelta(seconds=30), now + timedelta(seconds=30))

    def test_lookup_and_search_contracts_match_replay_arguments(self):
        self.assertEqual(fixture.LOOKUP, federation.LOOKUP)
        self.assertEqual(fixture.SEARCH, federation.SEARCH)
        response, payload = self.call("tools/call", {"name": "hf_repo_info", "arguments": fixture.LOOKUP})
        self.assertEqual(response, "200 OK")
        body = json.loads(payload["result"]["content"][0]["text"])
        self.assertEqual(body["source"], "synthetic")
        self.assertEqual(body["evidence"], payload["result"]["_meta"])
        self.assertEqual(body["evidence"]["gatewayRequestId"], self.rid)
        self.assertEqual(self.counts("hf_repo_info"), (1, 1))
        self.call("tools/call", {"name": "hf_repo_info", "arguments": fixture.LOOKUP})
        self.assertEqual(self.counts("hf_repo_info"), (2, 2))

    def test_parallel_identical_queries_keep_distinct_execution_ids(self):
        ready = Barrier(2, timeout=3)
        requests = [str(uuid4()), str(uuid4())]
        params = {"name": "hf_repo_info", "arguments": fixture.LOOKUP}

        def lookup(request_id):
            ready.wait()
            return self.call("tools/call", params, request_id=request_id)

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lookup, requests))
        evidence = [body["result"]["_meta"] for status, body in results if status == "200 OK"]
        self.assertEqual([row["gatewayRequestId"] for row in evidence], requests)
        self.assertEqual(len({row["labExecutionId"] for row in evidence}), 2)
        now = datetime.now(timezone.utc)
        for request_id in requests:
            partition = [row for row in self.rows() if row["PartitionKey"] == request_id]
            self.assertEqual(summarize(partition, request_id, "hf_repo_info",
                                       now - timedelta(seconds=30), now + timedelta(seconds=30)), (1, 1))

    def test_http_200_tool_error_does_not_increment_completion(self):
        status, body = self.call("tools/call", {"name": "hf_repo_info", "arguments": {}})
        self.assertEqual(status, "200 OK")
        self.assertEqual(body["error"]["code"], -32602)
        self.assertNotIn("result", body)
        self.assertEqual(self.counts("hf_repo_info"), (1, 0))

    def test_misrouted_reader_search_is_counted_as_an_arrival(self):
        response, _ = self.call("tools/call", {"name": "hf_models_search", "arguments": fixture.SEARCH})
        self.assertEqual(response, "403 Forbidden")
        self.assertEqual(self.counts("hf_models_search"), (1, 0))

    def test_suspension_uses_validated_client_and_rechecks_existing_session(self):
        suspended = Mock(side_effect=[False, True, ValueError("missing security state")])
        self.app = validator(fixture.create_app(self.gateway, self.user, {"approved"}, fixture.Ledger(self.table),
                                                suspended=suspended))
        params = {"name": "hf_repo_info", "arguments": fixture.LOOKUP}
        self.assertEqual(self.call("tools/call", params)[0], "200 OK")
        self.assertEqual(self.call("tools/call", params)[0], "403 Forbidden")
        self.assertEqual(self.call("tools/call", params)[0], "503 Service Unavailable")
        self.assertEqual(self.counts("hf_repo_info"), (3, 1))
        self.assertEqual(suspended.call_args.kwargs, {"oauth_client": "approved"})

    def test_conflicting_subject_type_never_completes_a_tool(self):
        self.user.return_value[1]["idtyp"] = "device"
        response, _ = self.call("tools/call", {"name": "hf_repo_info", "arguments": fixture.LOOKUP})
        self.assertEqual(response, "403 Forbidden")
        self.assertEqual(self.counts("hf_repo_info"), (1, 0))

    def test_setup_and_untrusted_origin_are_outside_the_count(self):
        self.assertEqual(self.call("initialize", {"protocolVersion": fixture.VERSION})[0], "200 OK")
        self.assertEqual(self.call("notifications/initialized", {}, rpc_id=None)[0], "202 Accepted")
        self.assertEqual(len(self.call("tools/list", {})[1]["result"]["tools"]), 2)
        self.gateway.side_effect = Unauthorized()
        self.assertEqual(self.call("tools/call", {"name": "hf_repo_info", "arguments": fixture.LOOKUP})[0],
                         "403 Forbidden")
        self.assertEqual(self.counts("hf_repo_info"), (0, 0))

    def test_analyst_search_and_ledger_failure(self):
        self.user.return_value[1]["roles"] = ["Mcp.Analyst"]
        params = {"name": "hf_models_search", "arguments": fixture.SEARCH}
        self.assertEqual(self.call("tools/call", params)[0], "200 OK")
        self.assertEqual(self.counts("hf_models_search"), (1, 1))
        self.table.create_entity.side_effect = [None, AzureError("test ledger unavailable")]
        self.assertEqual(self.call("tools/call", params)[0], "503 Service Unavailable")

    def test_rejects_completion_without_arrival(self):
        self.call("tools/call", {"name": "hf_repo_info", "arguments": fixture.LOOKUP})
        now = datetime.now(timezone.utc)
        with self.assertRaisesRegex(ValueError, "completion lacks its arrival"):
            summarize(self.rows()[1:], self.rid, "hf_repo_info", now - timedelta(seconds=30), now)


class ExportTest(TestCase):
    def test_exact_storage_partitions_and_positive_controls(self):
        _, plan, evidence = matrix()
        plan["environment"] = "lab"
        config = {"start": "2026-12-19T17:59:00Z", "end": "2026-12-19T18:03:00Z", "routes": {}}
        samples = [row for index, row in enumerate(evidence["attempts"]) if index in (0, 1, 9, 10)]
        request_ids = {item["request_id"] for item in samples}
        gateway = [row for row in evidence["gateway"] if row["request_id"] in request_ids]
        active = {samples[0]["request_id"], samples[2]["request_id"]}
        observed = []
        stamp = datetime(2026, 12, 19, 18, 0, tzinfo=timezone.utc)
        for index, route in enumerate(("platform", "domain")):
            example = plan["cases"][f"foundry/{route}/reader-lookup"]
            sub = example["subscription_id"]
            suffix = f"{index + 1:012x}"
            for entry in plan["cases"].values():
                if entry["route"] == route:
                    entry["gateway_id"] = entry["gateway_id"].replace("/rg-test/", f"/rg-eg-{suffix}/")
            for entry in gateway:
                if entry["subscription_id"] == sub:
                    entry["gateway_id"] = entry["gateway_id"].replace("/rg-test/", f"/rg-eg-{suffix}/")
            config["routes"][route] = {
                "table_id": f"/subscriptions/{sub}/resourceGroups/rg-eg-{suffix}/providers/"
                            f"Microsoft.Storage/storageAccounts/eg{suffix}audit/tableServices/default/tables/federationcalls",
                "counter_source": example["counter_source"],
            }

        def azure(*args):
            if args[:2] == ("account", "show"):
                return {"id": args[-1], "tenantId": plan["cases"][samples[0]["slot"]]["tenant_id"],
                        "state": "Enabled", "environmentName": "AzureCloud"}
            return {"id": args[3]}

        def read_partition(query, *, parameters, **kwargs):
            self.assertEqual(query, "PartitionKey eq @request")
            rid = parameters["request"]
            observed.append(rid)
            if rid not in active:
                return []
            event = str(uuid4())
            return [{"PartitionKey": rid, "RowKey": event + "-" + state, "State": state,
                     "RecordedUtc": stamp, "Tool": "hf_repo_info"} for state in ("arrived", "completed")]

        with patch("federation_backend.call", side_effect=azure), patch("federation_backend.AzureCliCredential"), \
                patch("federation_backend.TableClient") as table, \
                patch("federation_backend.utc", return_value=stamp + timedelta(minutes=10)):
            table.return_value.__enter__.return_value.query_entities.side_effect = read_partition
            receipt = collect(plan, config, samples, gateway)
            self.assertEqual(receipt["gaps"], {})
            self.assertEqual(set(observed), request_ids)
            self.assertEqual([(row["calls"], row["completed"]) for row in receipt["backend"]],
                             [(1, 1), (0, 0), (1, 1), (0, 0)])
            active.clear()
            missing_control = collect(plan, config, samples, gateway)
            self.assertEqual(missing_control["backend"], [])
            self.assertEqual(set(missing_control["gaps"]), {"platform", "domain"})
