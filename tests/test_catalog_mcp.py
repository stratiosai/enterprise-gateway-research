import io
import json
import logging
import unittest
from unittest.mock import Mock
from uuid import uuid4
from wsgiref.util import setup_testing_defaults
from wsgiref.validate import validator

from services.catalog_mcp.app import PROTOCOL_META, STATELESS_VERSION, VERSION, RecordsClient, create_app
from services.records.app import create_app as create_records
from services.shared.entra import Unauthorized


class CatalogTest(unittest.TestCase):
    def setUp(self):
        self.verify = Mock(return_value=("test-user", "catalog-audience-token"))
        self.read_record = Mock(return_value=({"id": "R", "value": "synthetic"}, str(uuid4())))
        self.gateway = Mock()
        self.app = validator(create_app(self.verify, self.read_record, verify_gateway=self.gateway,
                                        allowed_origin="https://approved.example"))

    def request(self, payload, **overrides):
        body = json.dumps({"jsonrpc": "2.0", **payload}).encode()
        environ = {"SCRIPT_NAME": "", "PATH_INFO": "/mcp", "QUERY_STRING": "",
                   "REQUEST_METHOD": "POST", "CONTENT_TYPE": "application/json",
                   "CONTENT_LENGTH": str(len(body)), "wsgi.input": io.BytesIO(body),
                   "HTTP_AUTHORIZATION": "Bearer test-token", **overrides}
        setup_testing_defaults(environ)
        captured = {}

        def start(status, headers, exc_info=None):
            captured.update(status=status, headers=dict(headers))

        stream = self.app(environ, start)
        try:
            result = b"".join(stream)
        finally:
            stream.close()
        return captured, json.loads(result) if result else None

    def test_initialize_notification_and_read_tool(self):
        _, init = self.request({"id": 1, "method": "initialize", "params": {"protocolVersion": VERSION}})
        self.assertEqual(init["result"]["protocolVersion"], VERSION)
        ack, body = self.request({"method": "notifications/initialized"})
        self.assertEqual((ack["status"], body), ("202 Accepted", None))
        _, listing = self.request({"id": 2, "method": "tools/list"})
        self.assertEqual([tool["name"] for tool in listing["result"]["tools"]], ["read_record"])
        self.read_record.assert_not_called()
        _, call = self.request({"id": 3, "method": "tools/call",
                                "params": {"name": "read_record", "arguments": {"record_id": "R"}}})
        self.assertEqual(call["id"], 3)
        self.assertEqual(json.loads(call["result"]["content"][0]["text"])["id"], "R")
        self.assertEqual(self.read_record.call_args.args[0], "catalog-audience-token")

    def test_stateless_discovery_and_call_keep_authorization(self):
        modern = {PROTOCOL_META: STATELESS_VERSION, "io.modelcontextprotocol/clientCapabilities": {}}
        headers = {"HTTP_MCP_PROTOCOL_VERSION": STATELESS_VERSION}
        response, discover = self.request({"id": 1, "method": "server/discover"}, **headers)
        self.assertEqual(response["status"], "200 OK")
        self.assertEqual(discover["result"]["supportedVersions"], [STATELESS_VERSION, VERSION])
        self.assertEqual(discover["result"]["cacheScope"], "private")
        _, tools = self.request({"id": 2, "method": "tools/list", "params": {"_meta": modern}}, **headers)
        self.assertEqual(tools["result"]["resultType"], "complete")
        self.read_record.assert_not_called()
        request = {"id": 3, "method": "tools/call", "params": {
            "_meta": modern, "name": "read_record", "arguments": {"record_id": "R"}}}
        _, call = self.request(request, **headers)
        self.assertEqual(call["result"]["resultType"], "complete")
        self.assertEqual(self.read_record.call_count, 1)
        self.verify.side_effect = Unauthorized()
        self.assertEqual(self.request(request, **headers)[0]["status"], "401 Unauthorized")
        self.assertEqual(self.read_record.call_count, 1)

    def test_invalid_tool_origin_and_token_never_reach_records(self):
        payload = {"id": 1, "method": "tools/call", "params": {"name": "unapproved", "arguments": {}}}
        self.assertEqual(self.request(payload)[1]["error"]["code"], -32602)
        self.assertEqual(self.request(payload, HTTP_ORIGIN="https://outside.example")[0]["status"],
                         "403 Forbidden")
        self.verify.side_effect = Unauthorized()
        self.assertEqual(self.request(payload)[0]["status"], "401 Unauthorized")
        self.read_record.assert_not_called()

    def test_direct_catalog_denial_precedes_user_validation(self):
        self.gateway.side_effect = Unauthorized()
        http, _ = self.request({"id": 5, "method": "tools/list"})
        self.assertEqual(http["status"], "403 Forbidden")
        self.verify.assert_not_called()
        self.read_record.assert_not_called()

    def test_suspension_is_rechecked_for_the_same_authenticated_session(self):
        suspended = Mock(side_effect=[False, True, ValueError("state unavailable")])
        client = str(uuid4())
        self.app = validator(create_app(self.verify, self.read_record, verify_gateway=self.gateway, suspended=suspended,
                                        caller_client=client))
        request = {"id": 1, "method": "tools/call", "params": {"name": "read_record", "arguments": {"record_id": "R"}}}
        self.assertEqual(self.request(request)[0]["status"], "200 OK")
        self.assertEqual(self.request(request)[0]["status"], "403 Forbidden")
        self.assertEqual(self.request(request)[0]["status"], "503 Service Unavailable")
        self.read_record.assert_called_once()
        self.assertEqual(suspended.call_args.kwargs, {"oauth_client": client})

    def test_data_refusal_has_no_record(self):
        self.read_record.return_value = (None, str(uuid4()))
        _, call = self.request({"id": 3, "method": "tools/call",
                                "params": {"name": "read_record", "arguments": {"record_id": "R"}}})
        self.assertTrue(call["result"]["isError"])
        self.assertEqual(call["result"]["content"][0]["text"], "Record access denied.")

    @unittest.mock.patch("services.catalog_mcp.app.http.client.HTTPSConnection")
    def test_backend_only_receives_exchanged_credential(self, connection):
        client = Mock()
        client.acquire_token_on_behalf_of.return_value = {"access_token": "records-audience-token"}
        request_id = str(uuid4())
        response = connection.return_value.getresponse.return_value
        response.status = 200
        response.read.return_value = json.dumps({"request_id": request_id,
                                                "record": {"id": "R", "value": "synthetic"}}).encode()
        backend = RecordsClient("https://records.example", client, "api://records/Records.Read")
        self.assertEqual(backend.read("catalog-audience-token")[1], request_id)
        client.acquire_token_on_behalf_of.assert_called_once_with(
            user_assertion="catalog-audience-token", scopes=["api://records/Records.Read"])
        actual = connection.return_value.request.call_args.kwargs["headers"]["Authorization"]
        self.assertEqual(actual, "Bearer records-audience-token")

    @unittest.mock.patch("services.catalog_mcp.app.http.client.HTTPSConnection")
    def test_delegated_calls_keep_one_trace_through_exchange_and_records(self, connection):
        client = Mock()
        client.acquire_token_on_behalf_of.side_effect = [
            {"access_token": "records-only-a"}, {"access_token": "records-only-b"},
        ]
        backend = RecordsClient("https://records.example", client, "api://records/Records.Read")
        self.app = validator(create_app(self.verify, backend.read, verify_gateway=self.gateway))
        records_verify = Mock(side_effect=[("test-a", "a"), ("test-b", "b")])
        decisions = Mock()
        records = create_records(records_verify, "test-a", "test-b", decisions, "x" * 32)

        def request_records(method, path, *, headers):
            response = Mock()

            def start(status, _headers):
                response.status = int(status[:3])

            chunks = records({"PATH_INFO": path, "REQUEST_METHOD": method,
                              "HTTP_AUTHORIZATION": headers["Authorization"],
                              "HTTP_TRACEPARENT": headers["traceparent"]}, start)
            response.read.return_value = b"".join(chunks)
            connection.return_value.getresponse.return_value = response

        connection.return_value.request.side_effect = request_records
        request = {"id": 1, "method": "tools/call", "params": {"name": "read_record",
                                                             "arguments": {"record_id": "R"}}}
        for trace_id, outcome in (("a" * 32, "allow"), ("b" * 32, "deny_record_acl")):
            with self.assertLogs("protected_read_spans", logging.INFO) as captured:
                _, read = self.request(request, HTTP_TRACEPARENT=f"00-{trace_id}-{'f' * 16}-01")
            self.assertEqual(read["result"].get("isError", False), outcome != "allow")
            self.assertEqual(len(captured.records), 4)
            spans = {item["name"]: item for item in (json.loads(row.msg) for row in captured.records)}
            self.assertEqual({item["trace_id"] for item in spans.values()}, {trace_id})
            tool = spans["catalog.read_record"]
            http = spans["catalog.records_http"]
            record = spans["records.read"]
            self.assertEqual(tool["parent_span_id"], "f" * 16)
            self.assertEqual(spans["entra.obo_exchange"]["parent_span_id"], tool["span_id"])
            self.assertEqual(http["parent_span_id"], tool["span_id"])
            self.assertEqual(record["parent_span_id"], http["span_id"])
            self.assertEqual(record["attributes"]["records.request_id"], decisions.append.call_args.args[0])
            self.assertEqual(record["attributes"]["decision.outcome"], outcome)
            self.assertEqual(record["attributes"]["records.request_id"], tool["attributes"]["records.request_id"])
            telemetry = "\n".join(captured.output)
            self.assertNotIn("records-only", telemetry)
            self.assertNotIn("catalog-audience-token", telemetry)
            self.assertNotIn("synthetic restricted record", telemetry)
