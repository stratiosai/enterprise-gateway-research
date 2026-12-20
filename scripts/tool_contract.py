"""Compare a bounded MCP discovery result with reviewed tool schema digests."""

from hashlib import sha256
import json
import re

SHA256 = re.compile(r"[a-f0-9]{64}")
SCHEMA_FIELDS = {"inputSchema": "schema_sha256", "outputSchema": "output_schema_sha256"}


def schema_digest(schema):
    if not isinstance(schema, dict) or schema.get("type") != "object":
        raise ValueError("MCP tool schema must declare an object")
    data = json.dumps(schema, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    return sha256(data).hexdigest()


def reviewed_schemas(tools):
    if not isinstance(tools, list) or not tools:
        raise ValueError("reviewed MCP tool allowlist is empty or invalid")
    result = {}
    for tool in tools:
        name = tool["name"]
        fields = {field: tool[field] for field in SCHEMA_FIELDS.values() if field in tool}
        if (not isinstance(name, str) or not name or name in result
                or "schema_sha256" not in fields or any(not SHA256.fullmatch(value) for value in fields.values())):
            raise ValueError("invalid reviewed tool identity or schema digest")
        result[name] = fields
    return result


def verify_tool_list(approved, response):
    expected = reviewed_schemas(approved)
    result = response.get("result")
    if (response.get("jsonrpc") != "2.0" or "error" in response or not isinstance(result, dict)
            or "nextCursor" in result or not isinstance(result.get("tools"), list)):
        raise ValueError("tools/list must be one complete JSON-RPC result")
    actual = {}
    for row in result["tools"]:
        if not isinstance(row, dict) or not isinstance(row.get("name"), str):
            raise ValueError("invalid observed tool entry")
        name = row["name"]
        if name not in expected or name in actual:
            raise ValueError("tools/list contains an unapproved or duplicate tool")
        if "inputSchema" not in row:
            raise ValueError("tools/list omitted an input schema")
        fingerprints = {digest_key: schema_digest(row[field]) for field, digest_key in SCHEMA_FIELDS.items() if field in row}
        if fingerprints != expected[name]:
            raise ValueError(f"{name}: tools/list schema differs from the reviewed contract")
        actual[name] = fingerprints
    if actual.keys() != expected.keys():
        raise ValueError("tools/list is missing a reviewed tool")
    return dict(sorted(actual.items()))


def complete_tool_list(pages):
    if not isinstance(pages, list) or not 1 <= len(pages) <= 30:
        raise ValueError("capture one to 30 tools/list pages in cursor order")
    tools, request_ids, cursors = [], set(), set()
    cursor = None
    for index, page in enumerate(pages):
        if set(page) != {"request_id", "cursor", "response"} or page["cursor"] != cursor:
            raise ValueError("tools/list page does not continue the expected cursor")
        request_id = page["request_id"]
        response = page["response"]
        if (type(request_id) not in (str, int) or request_id == "" or request_id in request_ids
                or not isinstance(response, dict) or type(response.get("id")) is not type(request_id)
                or response["id"] != request_id or response.get("jsonrpc") != "2.0" or "error" in response):
            raise ValueError("tools/list response does not match a unique captured request ID")
        request_ids.add(request_id)
        result = response.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            raise ValueError("tools/list page does not contain a tool array")
        tools.extend(result["tools"])
        cursor = result.get("nextCursor")
        last_page = index == len(pages) - 1
        if last_page:
            if "nextCursor" in result:
                raise ValueError("tools/list capture is incomplete")
        elif not isinstance(cursor, str) or not cursor or cursor in cursors:
            raise ValueError("tools/list cursor is missing, invalid or repeated")
        cursors.add(cursor)
    return {"jsonrpc": "2.0", "result": {"tools": tools}}
