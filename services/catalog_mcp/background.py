"""Isolated, app-only MCP fixture for a result with no user or record data."""

from dataclasses import dataclass
from datetime import datetime, timezone

from azure.core.exceptions import AzureError

from services.catalog_mcp.app import VERSION, parse, rpc, send
from services.shared.entra import Forbidden, SigningKeysUnavailable, Unauthorized, app_id

ROLE = "Background.Health.Read"
TOOL = {"name": "read_platform_health", "description": "Read the synthetic platform health indicator.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}


@dataclass(frozen=True)
class Grant:
    sponsor: str
    expires_at: datetime
    max_calls: int

    def __post_init__(self):
        app_id(self.sponsor)
        if self.expires_at.utcoffset() is None or type(self.max_calls) is not int or self.max_calls <= 0:
            raise ValueError("workload grant requires an offset-aware expiry and a positive call budget")


def utc():
    return datetime.now(timezone.utc)


def create_app(verify, grant, reserve, suspended, *, now=utc):
    def application(environ, start):
        if environ["PATH_INFO"] != "/mcp":
            return send(start, "404 Not Found")
        if environ["REQUEST_METHOD"] != "POST":
            return send(start, "405 Method Not Allowed", allow="POST")
        try:
            claims = verify(environ.get("HTTP_AUTHORIZATION", ""))
        except Unauthorized:
            return send(start, "401 Unauthorized", challenge="Bearer")
        except Forbidden:
            return send(start, "403 Forbidden")
        except SigningKeysUnavailable:
            return send(start, "503 Service Unavailable")
        if claims["roles"] != [ROLE] or now() >= grant.expires_at:
            return send(start, "403 Forbidden")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/json":
            return send(start, "415 Unsupported Media Type")
        try:
            message = parse(environ)
        except (ValueError, RecursionError):
            return send(start, "400 Bad Request")
        request_id = message.get("id")
        method = message["method"]
        if request_id is None and method != "notifications/initialized":
            return send(start, "400 Bad Request")
        if method == "tools/call" and message.get("params") != {"name": TOOL["name"], "arguments": {}}:
            return send(start, "403 Forbidden")
        if method not in {"initialize", "notifications/initialized", "tools/list", "tools/call"}:
            return rpc(start, request_id, error={"code": -32601, "message": "Method not found"})
        try:
            if suspended(claims["oid"], TOOL["name"], oauth_client=claims["azp"]):
                return send(start, "403 Forbidden")
            if method == "initialize":
                return rpc(start, request_id, result={"protocolVersion": VERSION, "capabilities": {"tools": {}},
                                                      "serverInfo": {"name": "background-workload-lab", "version": "1"}})
            if method == "notifications/initialized":
                return send(start, "202 Accepted") if request_id is None else send(start, "400 Bad Request")
            if method == "tools/list":
                return rpc(start, request_id, result={"tools": [TOOL]})
            if not reserve(grant.max_calls):
                return send(start, "429 Too Many Requests")
        except (AzureError, OSError, KeyError, AttributeError, TypeError, ValueError):
            return send(start, "503 Service Unavailable")
        return rpc(start, request_id, result={"content": [{"type": "text", "text": "synthetic-health: ready"}]})

    return application
