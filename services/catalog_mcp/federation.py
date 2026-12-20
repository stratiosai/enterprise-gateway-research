"""Synthetic MCP catalog with an independent ledger for federation proof."""
from datetime import datetime, timezone
import json
import logging
import os
from uuid import uuid4

from azure.core.exceptions import AzureError

from services.catalog_mcp.app import VERSION, parse, rpc, send
from services.records.table_audit import managed_table
from services.shared.entra import AccessTokens, Forbidden, GatewayTokens, SigningKeysUnavailable, Unauthorized, app_id

LOG = logging.getLogger("federation_mcp")

LOOKUP = {"repos": ["openai-community/gpt2"], "kind": "model",
          "fields": ["license", "downloads", "pipelineTag"]}
SEARCH = {"query": "gpt2", "limit": 2}
TOOLS = {
    "hf_repo_info": {
        "description": "Read the canned GPT-2 pilot catalog record.",
        "inputSchema": {
            "type": "object", "additionalProperties": False, "required": sorted(LOOKUP),
            "properties": {key: {"const": value} for key, value in LOOKUP.items()},
        },
    },
    "hf_models_search": {
        "description": "Search the canned GPT-2 pilot catalog.",
        "inputSchema": {
            "type": "object", "additionalProperties": False, "required": sorted(SEARCH),
            "properties": {key: {"const": value} for key, value in SEARCH.items()},
        },
    },
}


class Ledger:
    def __init__(self, table):
        self.table = table

    def record(self, request_id, event_id, state, tool):
        self.table.create_entity({
            "PartitionKey": request_id,
            "RowKey": f"{event_id}-{state}",
            "RecordedUtc": datetime.now(timezone.utc),
            "State": state,
            "Tool": tool,
        })


def authorize(claims, permitted_clients):
    scopes = claims.get("scp")
    roles = claims.get("roles")
    if (claims.get("idtyp") not in (None, "user") or claims["azp"] not in permitted_clients
            or not isinstance(scopes, str) or "Mcp.Invoke" not in scopes.split()
            or roles not in (["Mcp.Reader"], ["Mcp.Analyst"])):
        raise Forbidden("approved delegated client and role required")
    return roles[0]


def fixture(tool):
    hit = {"id": "openai-community/gpt2", "pipelineTag": "text-generation", "source": "synthetic"}
    return hit if tool == "hf_repo_info" else {"models": [hit]}


def create_app(verify_gateway, validate_user, permitted_clients, ledger, *, suspended=None):
    def application(environ, start):
        path, method = environ["PATH_INFO"], environ["REQUEST_METHOD"]
        if (path, method) == ("/healthz", "GET"):
            return send(start, "200 OK", {"ready": True})
        if path != "/mcp":
            return send(start, "404 Not Found")
        if method != "POST":
            return send(start, "405 Method Not Allowed", allow="POST")
        try:
            verify_gateway(environ.get("HTTP_X_CATALOG_GATEWAY_AUTHORIZATION", ""))
        except (Unauthorized, Forbidden):
            return send(start, "403 Forbidden")
        except SigningKeysUnavailable:
            return send(start, "503 Service Unavailable")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/json":
            return send(start, "415 Unsupported Media Type")
        if environ.get("HTTP_MCP_PROTOCOL_VERSION", VERSION) != VERSION:
            return send(start, "400 Bad Request")
        try:
            message = parse(environ)
        except (ValueError, RecursionError):
            return send(start, "400 Bad Request")
        rpc_method, request = message["method"], message.get("id")
        params = message.get("params", {})
        tool = params.get("name") if isinstance(params, dict) else None
        known_tool = tool if isinstance(tool, str) and tool in TOOLS else "unknown"

        # Record arrivals before backend user authorization. A misrouted denial
        # remains visible even if this backend subsequently rejects the request.
        if rpc_method == "tools/call":
            try:
                request_id = app_id(environ.get("HTTP_X_MCP_REQUEST_ID", ""))
                case_ref = app_id(environ.get("HTTP_X_MCP_CASE_REF", ""))
            except ValueError:
                return send(start, "400 Bad Request")
            event_id = str(uuid4())
            try:
                ledger.record(request_id, event_id, "arrived", known_tool)
            except AzureError:
                return send(start, "503 Service Unavailable")

        try:
            subject, claims, _ = validate_user(environ.get("HTTP_AUTHORIZATION", ""))
            role = authorize(claims, permitted_clients)
        except Unauthorized:
            return send(start, "401 Unauthorized", challenge="Bearer")
        except Forbidden:
            return send(start, "403 Forbidden")
        except SigningKeysUnavailable:
            return send(start, "503 Service Unavailable")

        if suspended is not None:
            try:
                if suspended(subject, known_tool if rpc_method == "tools/call" else None, oauth_client=claims["azp"]):
                    LOG.info(json.dumps({"gateway_request": request_id if rpc_method == "tools/call" else None,
                                         "outcome": "deny_suspended"}))
                    return send(start, "403 Forbidden", {"error": "suspended"})
            except (AzureError, KeyError, TypeError, ValueError, AttributeError):
                return send(start, "503 Service Unavailable", {"error": "suspension_state_unavailable"})

        if request is None:
            if rpc_method == "notifications/initialized" and isinstance(params, dict):
                return send(start, "202 Accepted")
            return send(start, "400 Bad Request")
        if rpc_method == "initialize" and isinstance(params, dict):
            return rpc(start, request, result={
                "protocolVersion": VERSION, "capabilities": {"tools": {}},
                "serverInfo": {"name": "federation-catalog-fixture", "version": "1"},
            })
        if rpc_method == "tools/list":
            return rpc(start, request, result={
                "tools": [{"name": name, **schema} for name, schema in TOOLS.items()],
            })
        if rpc_method != "tools/call":
            return rpc(start, request, error={"code": -32601, "message": "Method not found"})
        if tool == "hf_models_search" and role != "Mcp.Analyst":
            return send(start, "403 Forbidden")
        expected = LOOKUP if tool == "hf_repo_info" else SEARCH if tool == "hf_models_search" else None
        arguments = params.get("arguments") if isinstance(params, dict) else None
        if expected is None or json.dumps(arguments, sort_keys=True) != json.dumps(expected, sort_keys=True):
            return rpc(start, request, error={"code": -32602, "message": "Invalid tool or arguments"})
        result = fixture(tool)
        try:
            ledger.record(request_id, event_id, "completed", known_tool)
        except AzureError:
            return send(start, "503 Service Unavailable")
        identifiers = {"labExecutionId": event_id, "gatewayRequestId": request_id, "caseRef": case_ref}
        return rpc(start, request, result={
            "content": [{"type": "text", "text": json.dumps(result | {"evidence": identifiers})}],
            "_meta": identifiers,
        })

    return application


def from_environment():
    tenant, audience, gateway_client, gateway_principal, writer = (
        app_id(os.environ[key]) for key in (
            "LAB_TENANT_ID", "FEDERATION_AUDIENCE", "GATEWAY_CLIENT_ID", "GATEWAY_PRINCIPAL_ID", "LEDGER_CLIENT_ID",
        )
    )
    clients = {app_id(value.strip()) for value in os.environ["FEDERATION_CLIENT_IDS"].split(",")}
    if {audience, gateway_client, writer} & clients or len({audience, gateway_client, writer}) != 3:
        raise ValueError("use distinct resource, gateway, ledger and caller identities")
    gateway = GatewayTokens(tenant, audience, gateway_client, gateway_principal)
    user = AccessTokens(tenant, audience)
    table = managed_table(os.environ["FEDERATION_TABLE_ENDPOINT"], "federationcalls", writer)
    suspended = None
    if endpoint := os.getenv("SUSPENSION_TABLE_ENDPOINT"):
        from services.shared.suspension import managed_check
        suspended = managed_check(endpoint, os.environ["LAB_RUN"], writer, server="federation")
    return create_app(gateway.verify, user.validated_claims, clients, Ledger(table), suspended=suspended)
