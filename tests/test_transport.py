from datetime import datetime, timezone
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import ssl
import sys
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4
from wsgiref.simple_server import make_server

from services.shared.entra import Unauthorized
from services.transport_mcp.app import create_app, timed_response

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import transport
from verify_transport_runtime import verify as verify_runtime
from verify_transport_runtime import verify_timing


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def do_POST(self):
        if self.server.challenge and not self.headers.get("Authorization"):
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Bearer resource_metadata="https://example.invalid/meta"')
            self.end_headers()
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        params = body["params"]
        self.server.requests.append(body)
        if (self.headers["Mcp-Method"] != body["method"]
                or self.headers["MCP-Protocol-Version"] != transport.VERSION
                or params["_meta"]["io.modelcontextprotocol/protocolVersion"] != transport.VERSION):
            self.send_error(400)
            return
        envelope = {"jsonrpc": "2.0", "id": body["id"]}
        if body["method"] == "tools/list":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            tools = [{"name": transport.TOOL, "annotations": {"readOnlyHint": True}}]
            self.wfile.write(json.dumps(envelope | {"result": {"tools": tools}}).encode())
            return
        if self.headers["Mcp-Name"] != transport.TOOL:
            self.send_error(400)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        nonce = params["arguments"]["nonce"]
        hold = params["arguments"]["holdMs"] / 1000

        def data(message):
            return b"data: " + json.dumps(message).encode() + b"\r\n\r\n"

        def progress(number):
            return data({"jsonrpc": "2.0", "method": "notifications/progress",
                         "params": {"progressToken": "wrong" if self.server.bad_token else nonce,
                                    "progress": number}})

        frames = (progress(1), b": heartbeat\r\n\r\n", progress(2),
                  data(envelope | {"result": {"structuredContent": {"nonce": nonce}}}))
        try:
            if self.server.buffered:
                self.wfile.write(b"".join(frames))
            else:
                for delay, frame in zip((0, hold / 2, hold / 2, hold / 2), frames):
                    time.sleep(delay)
                    self.wfile.write(frame)
                    self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError):
            pass


class TransportTests(unittest.TestCase):
    def start(self, *, buffered=False, bad_token=False, challenge=False):
        server = ThreadingHTTPServer(("127.0.0.1", 0), Fixture)
        server.requests = []
        server.buffered = buffered
        server.bad_token = bad_token
        server.challenge = challenge
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join)
        self.addCleanup(server.shutdown)
        return transport.target(f"http://127.0.0.1:{server.server_port}/mcp", True), server

    def test_stream_disconnect_and_fresh_retry(self):
        parts, server = self.start(challenge=True)
        receipt = transport.verify(parts, "test", 4, .2, 1, 1, True)
        self.assertTrue(receipt["challenge_verified"])
        self.assertEqual(receipt["first"]["progress_events"], 2)
        self.assertEqual(receipt["fresh_request"]["heartbeats"], 1)
        self.assertTrue(receipt["client_disconnect"]["disconnect_after_progress"])
        self.assertFalse(receipt["server_cancellation_verified"])
        calls = server.requests[1:]
        self.assertEqual(len(calls), 3)
        self.assertEqual(len({item["id"] for item in calls}), 3)
        self.assertEqual(len({item["params"]["arguments"]["nonce"] for item in calls}), 3)

    def test_service_fixture_runs_through_real_http(self):
        app = create_app(lambda _: None, lambda _: None, "https://example.invalid/meta",
                         require_gateway_request_id=True)

        def simulated_gateway(request, start):
            request_id = str(uuid4())

            def with_gateway_id(status, headers, exc_info=None):
                return start(status, [*headers, ("X-MCP-Request-Id", request_id)], exc_info)

            return app(request | {"HTTP_X_TRANSPORT_GATEWAY_REQUEST_ID": request_id}, with_gateway_id)

        with make_server("127.0.0.1", 0, simulated_gateway) as server:
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
            thread.start()
            try:
                parts = transport.target(f"http://127.0.0.1:{server.server_port}/mcp", True)
                with self.assertLogs("services.transport_mcp.app", "INFO") as logs:
                    receipt = transport.verify(parts, "", 4, .2, 1, 1, False, require_gateway_id=True)
                self.assertEqual(receipt["first"]["progress_events"], 2)
                self.assertEqual(receipt["fresh_request"]["heartbeats"], 2)
                resource = f"/subscriptions/{uuid4()}/resourceGroups/lab/providers/Microsoft.App/containerApps/probe"
                rows = [json.loads(record.getMessage()) | {
                    "app": "probe", "resource_id": resource,
                    "event_utc": datetime.fromtimestamp(record.created, timezone.utc).isoformat(),
                } for record in logs.records]
                gateway_by_request = {row["request_id"]: row["gateway_request_id"] for row in rows}
                for case in ("first", "client_disconnect", "fresh_request"):
                    attempt = receipt[case]
                    self.assertEqual(gateway_by_request[attempt["request_id"]], attempt["gateway_request_id"])
                self.assertEqual(len(set(gateway_by_request.values())), 3)
                joined = verify_runtime(receipt, rows, resource, "probe")
                self.assertTrue(joined["server_cancellation_verified"], joined)
                thresholds = {"hold": 200, "first_max": 1000, "gap_max": 1000, "timeout": 4000}
                timed_probe = receipt | {"threshold_ms": thresholds}
                targets = thresholds | {"completion_max": 1500}
                self.assertTrue(verify_timing(timed_probe, targets)["targets_met"])
                self.assertFalse(verify_timing(timed_probe, targets | {"completion_max": 200})["targets_met"])
                with self.assertRaisesRegex(ValueError, "settings differ"):
                    verify_timing(timed_probe, targets | {"hold": 300})
                changed = timed_probe | {"first": timed_probe["first"] | {"max_gap_ms": 0}}
                with self.assertRaisesRegex(ValueError, "summary does not match"):
                    verify_timing(changed, targets)
                cancellation = receipt["client_disconnect"]["request_id"]
                cancelled = next(row for row in rows if row["request_id"] == cancellation)
                missing = verify_runtime(receipt, [row for row in rows if row != cancelled], resource, "probe")
                self.assertEqual(missing["attempts"]["client_disconnect"]["status"], "missing")
                conflict = verify_runtime(receipt, rows + [cancelled | {"outcome": "result_yielded"}],
                                          resource, "probe")
                self.assertFalse(conflict["server_cancellation_verified"])
                with self.assertRaisesRegex(ValueError, "outside the approved"):
                    verify_runtime(receipt, rows + [cancelled | {"app": "unapproved"}], resource, "probe")
            finally:
                server.shutdown()
                thread.join()

    def test_closing_after_terminal_yield_does_not_report_cancellation(self):
        response = timed_response("a" * 32, "b" * 32, 0)
        with self.assertLogs("services.transport_mcp.app", "INFO") as logs:
            for _ in range(5):
                next(response)
            response.close()
        self.assertEqual([json.loads(record.getMessage())["outcome"] for record in logs.records],
                         ["result_yielded"])

    def test_fixture_requires_gateway_and_caller_independently(self):
        def check(value):
            if value != "allowed":
                raise Unauthorized("missing credential")

        app = create_app(check, check, "https://example.invalid/meta")
        request = {"PATH_INFO": "/mcp", "REQUEST_METHOD": "POST"}

        def status_and_headers(**credentials):
            responses = []
            app(request | credentials, lambda status, headers: responses.append((status, dict(headers))))
            status, headers = responses[0]
            return status, headers.get("WWW-Authenticate")

        self.assertEqual(status_and_headers(HTTP_AUTHORIZATION="allowed"), ("403 Forbidden", None))
        self.assertEqual(status_and_headers(HTTP_X_CATALOG_GATEWAY_AUTHORIZATION="allowed"),
                         ("401 Unauthorized", 'Bearer resource_metadata="https://example.invalid/meta"'))

    def test_buffered_response_fails(self):
        parts, _ = self.start(buffered=True)
        with self.assertRaisesRegex(transport.ProbeError, "incremental forwarding"):
            transport.verify(parts, "", 4, .2, 1, 1, False)

    def test_wrong_progress_token_fails(self):
        parts, _ = self.start(bad_token=True)
        with self.assertRaisesRegex(transport.ProbeError, "progress"):
            transport.verify(parts, "", 4, .2, 1, 1, False)

    def test_requires_challenge_when_configured(self):
        parts, _ = self.start()
        with self.assertRaisesRegex(transport.ProbeError, "resource metadata challenge"):
            transport.verify(parts, "test", 4, .2, 1, 1, True)

    def test_requires_challenge_to_point_to_the_approved_metadata(self):
        parts, _ = self.start(challenge=True)
        with self.assertRaisesRegex(transport.ProbeError, "different resource metadata"):
            transport.verify(parts, "test", 4, .2, 1, 1, True,
                             expected_metadata="https://example.invalid/other-metadata")

    def test_https_uses_bundled_trust_when_python_has_no_system_bundle(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        empty_paths = ssl.DefaultVerifyPaths(None, None, "SSL_CERT_FILE", "/missing/cert.pem",
                                             "SSL_CERT_DIR", "/missing/certs")
        with patch.object(transport.ssl, "create_default_context", return_value=context), patch.object(
                transport.ssl, "get_default_verify_paths", return_value=empty_paths):
            connection = transport.connection_for(transport.target("https://example.invalid/mcp"), 1)
        self.addCleanup(connection.close)
        self.assertGreater(context.cert_store_stats()["x509_ca"], 0)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_never_accepts_http_for_a_remote_target(self):
        for url in ("http://example.com/mcp", "http://127.0.0.1/mcp",
                    "https://example.com/mcp?key=value", "https://name@example.com/mcp"):
            with self.subTest(url=url), self.assertRaises(transport.ProbeError):
                transport.target(url)

    def test_rpc_error_over_http_success_is_never_a_tool_success(self):
        with self.assertRaisesRegex(transport.ProbeError, "successful JSON-RPC"):
            transport.rpc_result({"jsonrpc": "2.0", "id": "test", "error": {"code": -32603}}, "test")
