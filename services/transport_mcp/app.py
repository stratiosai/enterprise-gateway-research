"""Isolated, read-only MCP timing fixture for the lab gateway."""
import json
import logging
import os
import re
import time
from uuid import UUID

from services.catalog_mcp.app import parse, rpc, send
from services.shared.entra import DelegatedTokens, Forbidden, GatewayTokens, SigningKeysUnavailable, Unauthorized

VERSION = "2026-07-28"
NAME = "transport_probe"
TOOL = {
    "name": NAME,
    "description": "Emit timed synthetic progress, heartbeats and an echoed random nonce.",
    "annotations": {"readOnlyHint": True, "openWorldHint": False},
    "inputSchema": {
        "type": "object", "additionalProperties": False, "required": ["nonce", "holdMs"],
        "properties": {"nonce": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                       "holdMs": {"type": "integer", "minimum": 200, "maximum": 120000}},
    },
}
LOG = logging.getLogger(__name__)


def sse(body):
    return b"data: " + json.dumps(body, separators=(",", ":")).encode() + b"\n\n"


def timed_response(request_id, nonce, hold, gateway_request_id=None):
    event = {"event": "transport_probe_terminal", "request_id": request_id}
    if gateway_request_id:
        event["gateway_request_id"] = gateway_request_id
    try:
        for count in (1, 2):
            yield sse({"jsonrpc": "2.0", "method": "notifications/progress",
                       "params": {"progressToken": nonce, "progress": count}})
            time.sleep(hold / 2)
            yield b": heartbeat\n\n"
            time.sleep(hold / 2)
    except GeneratorExit:
        LOG.info(json.dumps(event | {"outcome": "stream_closed_before_result"}))
        raise
    LOG.info(json.dumps(event | {"outcome": "result_yielded"}))
    yield sse({"jsonrpc": "2.0", "id": request_id,
               "result": {"content": [], "structuredContent": {"nonce": nonce}}})


def create_app(verify, verify_gateway, metadata_url, *, require_gateway_request_id=False):
    if not re.fullmatch(r'https://[^\s"\\]+', metadata_url):
        raise ValueError("use the approved HTTPS resource metadata URL")
    challenge = f'Bearer resource_metadata="{metadata_url}"'

    def application(environ, start):
        path, method = environ["PATH_INFO"], environ["REQUEST_METHOD"]
        if path == "/healthz" and method == "GET":
            return send(start, "200 OK", {"ready": True})
        if path != "/mcp":
            return send(start, "404 Not Found")
        if method != "POST":
            return send(start, "405 Method Not Allowed", allow="POST")
        try:
            verify_gateway(environ.get("HTTP_X_CATALOG_GATEWAY_AUTHORIZATION", ""))
        except (Forbidden, Unauthorized):
            return send(start, "403 Forbidden")
        except SigningKeysUnavailable:
            return send(start, "503 Service Unavailable")
        try:
            verify(environ.get("HTTP_AUTHORIZATION", ""))
        except Unauthorized:
            return send(start, "401 Unauthorized", challenge=challenge)
        except Forbidden:
            return send(start, "403 Forbidden")
        except SigningKeysUnavailable:
            return send(start, "503 Service Unavailable")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/json":
            return send(start, "415 Unsupported Media Type")
        try:
            body = parse(environ)
            request_id = body["id"]
            rpc_method = body["method"]
            params = body["params"]
            if (not re.fullmatch(r"[0-9a-f]{32}", request_id)
                    or environ.get("HTTP_MCP_METHOD") != rpc_method
                    or environ.get("HTTP_MCP_PROTOCOL_VERSION") != VERSION
                    or params["_meta"]["io.modelcontextprotocol/protocolVersion"] != VERSION):
                raise ValueError("invalid method, ID or revision")
            if rpc_method == "tools/list":
                return rpc(start, request_id, result={"tools": [TOOL]})
            if rpc_method != "tools/call":
                return rpc(start, request_id, error={"code": -32601, "message": "Method not found"})
            gateway_request_id = environ.get("HTTP_X_TRANSPORT_GATEWAY_REQUEST_ID", "")
            if gateway_request_id or require_gateway_request_id:
                if not re.fullmatch(r"[0-9a-f-]{36}", gateway_request_id, re.I):
                    raise ValueError("missing or malformed gateway request ID")
                gateway_request_id = str(UUID(gateway_request_id))
            args = params["arguments"]
            nonce, hold_ms = args["nonce"], args["holdMs"]
            if (params["name"] != NAME or environ.get("HTTP_MCP_NAME") != NAME
                    or set(args) != {"nonce", "holdMs"} or not re.fullmatch(r"[0-9a-f]{32}", nonce)
                    or params["_meta"]["progressToken"] != nonce
                    or type(hold_ms) is not int or not 200 <= hold_ms <= 120000):
                raise ValueError("invalid synthetic arguments")
        except (ValueError, TypeError, KeyError, RecursionError):
            return send(start, "400 Bad Request")
        start("200 OK", [("Content-Type", "text/event-stream"), ("Cache-Control", "no-store"),
                         ("X-Accel-Buffering", "no")])
        return timed_response(request_id, nonce, hold_ms / 1000, gateway_request_id)

    return application


def from_environment():
    tenant, fixture, client = (os.environ[key] for key in
                               ("LAB_TENANT_ID", "TRANSPORT_APP_ID", "PUBLIC_CLIENT_ID"))
    caller = DelegatedTokens(tenant, fixture, client, "Transport.Probe", role="Lab.Caller")
    gateway = GatewayTokens(tenant, fixture, os.environ["GATEWAY_CLIENT_ID"], os.environ["GATEWAY_PRINCIPAL_ID"])
    logging.basicConfig(level=logging.INFO)
    return create_app(caller.verify, gateway.verify, os.environ["TRANSPORT_RESOURCE_METADATA"],
                      require_gateway_request_id=True)
