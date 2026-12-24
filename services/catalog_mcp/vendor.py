"""Read-only vendor adapter contract with separate delegated and workload paths."""

import json
from pathlib import Path

from azure.core.exceptions import AzureError

from services.catalog_mcp.app import parse, rpc, send
from services.shared.entra import Forbidden, SigningKeysUnavailable, Unauthorized, distinct_exchange_token
from services.shared.tool_contract import complete_tool_list, schema_digest, verify_tool_list

DELEGATED_SCOPE = "Vendor.Invoke"
WORKLOAD_ROLE = "Vendor.Metadata.Read"
RECORD_TOOL = "vendor_read_record"
HEALTH_TOOL = "vendor_read_health"
RECORD_ID = "restricted-fixture"
CONTRACT = json.loads(Path(__file__).with_name("vendor_contract.json").read_bytes())
CONTRACT_REVISION = CONTRACT["revision"]
APPROVED_SCHEMAS = [
    {
        "name": tool["name"],
        "schema_sha256": schema_digest(tool["inputSchema"]),
        "output_schema_sha256": schema_digest(tool["outputSchema"]),
    }
    for tool in CONTRACT["tools"]
]


def create_app(verify_user, verify_workload, consent_active, exchange, read_sensitive, read_health, *, discover):
    """Require fresh complete discovery and pass the verified revision to each source read.

    The connector must enforce the revision at the source and fail if it changes.
    """
    def verify_source_contract():
        revision, pages = discover()
        if revision != CONTRACT_REVISION:
            raise ValueError("vendor contract revision differs from the reviewed version")
        verify_tool_list(APPROVED_SCHEMAS, complete_tool_list(pages))
        return revision

    def application(environ, start):
        if environ["PATH_INFO"] != "/mcp":
            return send(start, "404 Not Found")
        if environ["REQUEST_METHOD"] != "POST":
            return send(start, "405 Method Not Allowed", allow="POST")
        if environ.get("CONTENT_TYPE", "").split(";", 1)[0].strip().lower() != "application/json":
            return send(start, "415 Unsupported Media Type")
        try:
            message = parse(environ)
        except (ValueError, RecursionError):
            return send(start, "400 Bad Request")
        authorization = environ.get("HTTP_AUTHORIZATION", "")
        request_id = message.get("id")
        params = message.get("params")
        if message["method"] != "tools/call" or request_id is None or not isinstance(params, dict):
            return send(start, "400 Bad Request")
        try:
            if params == {"name": RECORD_TOOL, "arguments": {"record_id": RECORD_ID}}:
                subject, assertion, client = verify_user(authorization)
                record = delegated_read(subject, assertion, client)
            elif params == {"name": HEALTH_TOOL, "arguments": {}}:
                claims = verify_workload(authorization)
                if claims["roles"] != [WORKLOAD_ROLE]:
                    raise Forbidden("only the adapter metadata role is approved")
                status = read_health(verify_source_contract())
                if status not in ("ready", "degraded"):
                    raise ValueError("invalid reviewed health result")
                record = {"status": status}
            else:
                return send(start, "403 Forbidden")
        except Unauthorized:
            return send(start, "401 Unauthorized", challenge="Bearer")
        except Forbidden:
            return send(start, "403 Forbidden")
        except (SigningKeysUnavailable, AzureError, OSError, ValueError, TypeError, KeyError, AttributeError):
            return send(start, "503 Service Unavailable")

        if record is None:
            return send(start, "403 Forbidden")
        return rpc(start, request_id, result={"structuredContent": record, "content": []})

    def delegated_read(subject, assertion, client):
        if consent_active(subject, client) is not True:
            raise Forbidden("active consent is required")
        revision = verify_source_contract()
        credential = exchange(assertion)
        if not distinct_exchange_token(credential, assertion):
            raise ValueError("invalid vendor exchange result")
        record = read_sensitive(credential, RECORD_ID, revision)
        if record is None:
            return None
        if record["id"] != RECORD_ID or not isinstance(record["summary"], str):
            raise ValueError("vendor returned a different record or result shape")
        return {"id": RECORD_ID, "summary": record["summary"]}

    return application
