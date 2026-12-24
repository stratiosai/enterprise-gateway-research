"""Read-only MCP handler for the disposable lab, with a delegated Records API call."""
from http.client import HTTPException, HTTPSConnection
import json
import logging
import os
import re
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import msal
from azure.core.exceptions import AzureError
from opentelemetry.trace import SpanKind, StatusCode

from services.shared.entra import (
    MAX_AUTHORIZATION_LENGTH, DelegatedTokens, Forbidden, GatewayTokens, SigningKeysUnavailable, Unauthorized, app_id,
)
from services.shared.tracing import TRACE_CONTEXT, incoming_context, span

VERSION = "2025-06-18"
STATELESS_VERSION = "2026-07-28"
PROTOCOL_META = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO = {"name": "records-lab", "version": "1"}
TOOL = {
    "name": "read_record",
    "description": "Read the synthetic record R using the caller's delegated rights.",
    "inputSchema": {
        "type": "object", "properties": {"record_id": {"type": "string", "enum": ["R"]}},
        "required": ["record_id"], "additionalProperties": False,
    },
}
MAX_BYTES = 16_384
BEARER_VALUE = re.compile(r"[A-Za-z0-9._~+/-]+=*")
LOG = logging.getLogger("catalog_mcp")


class DownstreamUnavailable(RuntimeError):
    pass


def send(start, status, payload=None, *, challenge=None, allow=None):
    headers = [("Cache-Control", "no-store")]
    if challenge:
        headers.append(("WWW-Authenticate", challenge))
    if allow:
        headers.append(("Allow", allow))
    body = b"" if payload is None else json.dumps(payload, separators=(",", ":")).encode()
    headers.append(("Content-Type", "application/json" if payload is not None else "text/plain"))
    headers.append(("Content-Length", str(len(body))))
    start(status, headers)
    return [body]


def rpc(start, request_id, *, result=None, error=None):
    return send(start, "200 OK", {"jsonrpc": "2.0", "id": request_id,
                                  **({"error": error} if error is not None else {"result": result})})


def parse(environ):
    size = int(environ.get("CONTENT_LENGTH") or "0")
    if not 0 < size <= MAX_BYTES:
        raise ValueError("invalid request size")
    payload = json.loads(environ["wsgi.input"].read(size).decode("utf-8"))
    if not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0":
        raise ValueError("invalid JSON-RPC request")
    if not isinstance(payload.get("method"), str):
        raise ValueError("invalid method")
    if "id" in payload and type(payload["id"]) not in (str, int):
        raise ValueError("invalid request ID")
    return payload


def create_app(verify, read_record, *, verify_gateway, allowed_origin=None, resource_metadata=None, suspended=None,
               caller_client=None):
    challenge = "Bearer"
    if resource_metadata:
        if not re.fullmatch(r"https://[^\s\x22\\]+", resource_metadata):
            raise ValueError("resource metadata must use an HTTPS URL")
        challenge += f' resource_metadata="{resource_metadata}"'

    def application(environ, start):
        path, method = environ["PATH_INFO"], environ["REQUEST_METHOD"]
        if path == "/healthz" and method == "GET":
            return send(start, "200 OK", {"ready": True})
        if path != "/mcp":
            return send(start, "404 Not Found")
        origin = environ.get("HTTP_ORIGIN")
        if origin is not None and origin != allowed_origin:
            return send(start, "403 Forbidden")
        try:
            verify_gateway(environ.get("HTTP_X_CATALOG_GATEWAY_AUTHORIZATION", ""))
        except (Unauthorized, Forbidden):
            return send(start, "403 Forbidden")
        except SigningKeysUnavailable:
            return send(start, "503 Service Unavailable")
        try:
            verified = verify(environ.get("HTTP_AUTHORIZATION", ""))
            subject, token = verified[:2]
            oauth_client = verified[2] if len(verified) == 3 else caller_client
        except Unauthorized:
            return send(start, "401 Unauthorized", challenge=challenge)
        except Forbidden:
            return send(start, "403 Forbidden")
        except SigningKeysUnavailable:
            return send(start, "503 Service Unavailable")
        if method != "POST":
            return send(start, "405 Method Not Allowed", allow="POST")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/json":
            return send(start, "415 Unsupported Media Type")
        try:
            message = parse(environ)
        except (ValueError, RecursionError):
            return send(start, "400 Bad Request")
        name, request_id = message["method"], message.get("id")
        params = message.get("params", {})
        metadata = params.get("_meta", {}) if isinstance(params, dict) else {}
        body_version = metadata.get(PROTOCOL_META) if isinstance(metadata, dict) else None
        header_version = environ.get("HTTP_MCP_PROTOCOL_VERSION")
        version = body_version or header_version or VERSION
        if version not in (VERSION, STATELESS_VERSION) or (header_version and body_version and header_version != body_version):
            return send(start, "400 Bad Request")
        modern = version == STATELESS_VERSION
        try:
            gateway_request = str(UUID(environ.get("HTTP_X_MCP_REQUEST_ID", "")))
        except ValueError:
            gateway_request = None
        try:
            attempt_ref = str(UUID(environ.get("HTTP_X_MCP_CASE_REF", "")))
        except ValueError:
            attempt_ref = None
        if suspended is not None:
            tool = TOOL["name"] if name == "tools/call" and isinstance(params, dict) and params.get("name") == TOOL["name"] else None
            try:
                if suspended(subject, tool, oauth_client=oauth_client):
                    LOG.info(json.dumps({"gateway_request": gateway_request, "outcome": "deny_suspended"}))
                    return send(start, "403 Forbidden", {"error": "suspended"})
            except (AzureError, KeyError, TypeError, ValueError, AttributeError):
                LOG.warning(json.dumps({"gateway_request": gateway_request, "outcome": "suspension_state_unavailable"}))
                return send(start, "503 Service Unavailable", {"error": "suspension_state_unavailable"})
        if request_id is None:
            if name == "notifications/initialized" and isinstance(params, dict):
                return send(start, "202 Accepted")
            return send(start, "400 Bad Request")
        if name == "server/discover":
            return rpc(start, request_id, result={
                "resultType": "complete", "supportedVersions": [STATELESS_VERSION, VERSION],
                "capabilities": {"tools": {}}, "ttlMs": 0, "cacheScope": "private",
                "_meta": {"io.modelcontextprotocol/serverInfo": SERVER_INFO},
            })
        if name == "initialize" and isinstance(params, dict) and isinstance(params.get("protocolVersion"), str):
            return rpc(start, request_id, result={"protocolVersion": VERSION, "capabilities": {"tools": {}},
                                                 "serverInfo": SERVER_INFO})
        if name == "tools/list":
            listing = {"tools": [TOOL]}
            if modern:
                listing.update(resultType="complete", ttlMs=0, cacheScope="private")
            return rpc(start, request_id, result=listing)
        if name != "tools/call":
            return rpc(start, request_id, error={"code": -32601, "message": "Method not found"})
        if (not isinstance(params, dict) or params.get("name") != TOOL["name"]
                or params.get("arguments") != {"record_id": "R"}):
            return rpc(start, request_id, error={"code": -32602, "message": "Invalid tool or arguments"})
        call_id = str(uuid4())
        with span("catalog.read_record", kind=SpanKind.SERVER, context=incoming_context(environ)) as tool_span:
            tool_span.set_attribute("catalog.call_id", call_id)
            if gateway_request:
                tool_span.set_attribute("gateway.request_id", gateway_request)
            try:
                record, backend_id = read_record(token)
                result = {"content": [{"type": "text", "text": json.dumps(record)}]} if record else {
                    "isError": True, "content": [{"type": "text", "text": "Record access denied."}]
                }
                outcome = "allow" if record else "deny_record_acl"
                if backend_id:
                    tool_span.set_attribute("records.request_id", backend_id)
            except DownstreamUnavailable:
                tool_span.set_status(StatusCode.ERROR)
                backend_id, outcome = None, "downstream_unavailable"
                result = {"isError": True, "content": [{"type": "text", "text": "Record service unavailable."}]}
            tool_span.set_attribute("decision.outcome", outcome)
        LOG.info(json.dumps({"gateway_request": gateway_request, "catalog_call": call_id,
                             "record_request": backend_id, "outcome": outcome, "attempt_ref": attempt_ref}))
        result["_meta"] = {"labCallId": call_id}
        if modern:
            result["resultType"] = "complete"
        return rpc(start, request_id, result=result)

    return application


class RecordsClient:
    def __init__(self, base_url, client, scope):
        endpoint = urlsplit(base_url)
        if (endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password
                or endpoint.path not in ("", "/") or endpoint.query or endpoint.fragment):
            raise ValueError("Records API must be configured as an HTTPS origin")
        self.host, self.port = endpoint.hostname, endpoint.port
        self.client, self.scope = client, scope

    def read(self, assertion):
        with span("entra.obo_exchange", kind=SpanKind.CLIENT) as exchange_span:
            try:
                exchange = self.client.acquire_token_on_behalf_of(user_assertion=assertion, scopes=[self.scope])
                access_token = exchange.get("access_token")
            except (OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError) as error:
                exchange_span.set_status(StatusCode.ERROR)
                raise DownstreamUnavailable() from error
            if (not isinstance(access_token, str) or not 0 < len(access_token) <= MAX_AUTHORIZATION_LENGTH - len("Bearer ")
                    or not BEARER_VALUE.fullmatch(access_token) or access_token == assertion):
                exchange_span.set_status(StatusCode.ERROR)
                raise DownstreamUnavailable()

        with span("catalog.records_http", kind=SpanKind.CLIENT) as request_span:
            connection = HTTPSConnection(self.host, self.port, timeout=8)
            try:
                headers = {"Authorization": "Bearer " + access_token, "Accept": "application/json"}
                TRACE_CONTEXT.inject(headers)
                connection.request("GET", "/records/R", headers=headers)
                response = connection.getresponse()
                request_span.set_attribute("http.response.status_code", response.status)
                if response.status not in (200, 403):
                    raise DownstreamUnavailable()
                body = response.read(MAX_BYTES + 1)
                if len(body) > MAX_BYTES:
                    raise DownstreamUnavailable()
                data = json.loads(body)
                request_id = str(UUID(data["request_id"]))
                request_span.set_attribute("records.request_id", request_id)
                if response.status == 403:
                    return None, request_id
                record = data["record"]
                if record["id"] != "R" or not isinstance(record["value"], str):
                    raise DownstreamUnavailable()
                return {"id": "R", "value": record["value"]}, request_id
            except (DownstreamUnavailable, OSError, HTTPException, ValueError,
                    TypeError, KeyError, AttributeError) as error:
                request_span.set_status(StatusCode.ERROR)
                raise DownstreamUnavailable() from error
            finally:
                connection.close()


def from_environment():
    tenant, catalog, public = (app_id(os.environ[key]) for key in
                               ("LAB_TENANT_ID", "CATALOG_APP_ID", "PUBLIC_CLIENT_ID"))
    records = app_id(os.environ["RECORDS_APP_ID"])
    if len({catalog, public, records}) != 3:
        raise ValueError("use distinct Catalog, Records and public client registrations")
    hosted = os.getenv("HOSTED_CLIENT_ID", "-")
    hosted = None if hosted == "-" else app_id(hosted)
    if hosted in {catalog, records, public}:
        raise ValueError("use a distinct confidential hosted client registration")
    tokens = DelegatedTokens(tenant, catalog, public, "Catalog.Invoke", hosted_caller=hosted)
    client = msal.ConfidentialClientApplication(
        catalog, authority=f"https://login.microsoftonline.com/{tenant}",
        client_credential=os.environ["CATALOG_CLIENT_SECRET"], timeout=8,
    )
    logging.basicConfig(level=logging.INFO)
    backend = RecordsClient(os.environ["RECORDS_ORIGIN"], client, f"api://{records}/Records.Read")
    gateway = GatewayTokens(tenant, catalog, os.environ["GATEWAY_CLIENT_ID"],
                            os.environ["GATEWAY_PRINCIPAL_ID"])
    suspended = None
    if endpoint := os.getenv("SUSPENSION_TABLE_ENDPOINT"):
        from services.shared.suspension import managed_check
        suspended = managed_check(endpoint, os.environ["LAB_RUN"], app_id(os.environ["SUSPENSION_CLIENT_ID"]))
    return create_app(tokens.verify_with_client, backend.read, verify_gateway=gateway.verify,
                      allowed_origin=os.getenv("CATALOG_ALLOWED_ORIGIN"),
                      resource_metadata=os.getenv("CATALOG_RESOURCE_METADATA"), suspended=suspended)
