"""Read-only vendor adapter contract with separate delegated and workload paths."""

from azure.core.exceptions import AzureError

from services.catalog_mcp.app import parse, rpc, send
from services.shared.entra import Forbidden, SigningKeysUnavailable, Unauthorized, distinct_exchange_token

DELEGATED_SCOPE = "Vendor.Invoke"
WORKLOAD_ROLE = "Vendor.Metadata.Read"
RECORD_TOOL = "vendor_read_record"
HEALTH_TOOL = "vendor_read_health"
RECORD_ID = "restricted-fixture"


def create_app(verify_user, verify_workload, consent_active, exchange, read_sensitive, read_health):
    """Bind the adapter to one reviewed resource and a public status operation."""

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
                status = read_health()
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
        credential = exchange(assertion)
        if not distinct_exchange_token(credential, assertion):
            raise ValueError("invalid vendor exchange result")
        record = read_sensitive(credential, RECORD_ID)
        if record is None:
            return None
        if record["id"] != RECORD_ID or not isinstance(record["summary"], str):
            raise ValueError("vendor returned a different record or result shape")
        return {"id": RECORD_ID, "summary": record["summary"]}

    return application
