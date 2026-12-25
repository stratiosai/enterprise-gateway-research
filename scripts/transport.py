"""Measure request-scoped SSE for a read-only MCP transport probe."""
import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
import json
import math
import os
import re
import socket
import ssl
from threading import Timer
import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4


VERSION = "2026-07-28"
TOOL = "transport_probe"
LIMIT = 65536
PRIVATE_TOOL_LIST_TIMEOUT = 65


class ProbeError(ValueError):
    pass


def target(url, loopback=False):
    parts = urlsplit(url)
    local = parts.scheme == "http" and parts.hostname == "127.0.0.1" and loopback
    if (not local and (parts.scheme != "https" or parts.port not in (None, 443))
            or not parts.hostname or parts.username is not None or parts.password is not None
            or parts.query or parts.fragment or not re.fullmatch(r"/[A-Za-z0-9._/-]+", parts.path)
            or any(part in ("", ".", "..") for part in parts.path.split("/")[1:])):
        raise ProbeError("expected an exact HTTPS route or explicitly enabled loopback fixture")
    return parts


def connection_for(parts, timeout):
    if parts.scheme == "http":
        return http.client.HTTPConnection(parts.hostname, parts.port, timeout=timeout)
    context = ssl.create_default_context()
    paths = ssl.get_default_verify_paths()
    if not paths.capath and not context.cert_store_stats()["x509_ca"]:
        try:
            import certifi
        except ImportError as error:
            raise ProbeError("configure a trusted CA bundle or install the lab's Python dependencies") from error
        context.load_verify_locations(cafile=certifi.where())
    return http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout, context=context)


def edge_stream_query(request_id):
    require(bool(re.fullmatch(r"[0-9a-f]{32}", request_id)), "invalid stream marker")
    return f"edge_stream={request_id}"


def marked_stream_path(path, request_id):
    return path + "?" + edge_stream_query(request_id)


@contextmanager
def post(parts, method, params, credential, timeout, *, mark_edge=False):
    connection = connection_for(parts, timeout)
    request_id = uuid4().hex
    metadata = {
        "io.modelcontextprotocol/protocolVersion": VERSION,
        "io.modelcontextprotocol/clientInfo": {"name": "gateway-transport-probe", "version": "1.0"},
        "io.modelcontextprotocol/clientCapabilities": {},
    } | params.get("_meta", {})
    body = {"jsonrpc": "2.0", "id": request_id, "method": method, "params": params | {"_meta": metadata}}
    headers = {
        "Content-Type": "application/json", "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": VERSION, "Mcp-Method": method,
    }
    if method == "tools/call":
        headers["Mcp-Name"] = TOOL
    if credential:
        headers["Authorization"] = "Bearer " + credential
    try:
        connection.connect()
        # Keep the live socket even for Connection: close responses. A trickle of
        # lines must not extend the time budget indefinitely.
        wire = connection.sock
        started = time.monotonic()
        deadline = Timer(timeout, stop_reading, args=(wire,))
        deadline.daemon = True
        deadline.start()
        try:
            path = marked_stream_path(parts.path, request_id) if mark_edge else parts.path
            try:
                connection.request("POST", path, json.dumps(body), headers)
                response = connection.getresponse()
            except (OSError, http.client.HTTPException) as error:
                if method == "tools/call":
                    phase = "stream request"
                else:
                    phase = "authorized tool list" if credential else "unauthenticated challenge"
                raise ProbeError(f"{phase} failed before response headers") from error
            with response:
                yield response, wire, request_id, started
        finally:
            deadline.cancel()
    finally:
        connection.close()


def stop_reading(wire):
    try:
        wire.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def require(condition, message):
    if not condition:
        raise ProbeError(message)


def rpc_result(body, request_id):
    require(isinstance(body, dict) and body.get("jsonrpc") == "2.0"
            and body.get("id") == request_id and "error" not in body
            and isinstance(body.get("result"), dict), "missing successful JSON-RPC response for request")
    return body["result"]


def json_response(response, request_id):
    require(response.status == 200 and response.headers.get_content_type() == "application/json",
            "expected HTTP 200 with a JSON response")
    raw = response.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "JSON response exceeded size limit")
    return rpc_result(json.loads(raw), request_id)


def stream_events(response, wire, started, timeout):
    require(response.status == 200 and response.headers.get_content_type() == "text/event-stream",
            "expected HTTP 200 with an SSE response")
    require(not response.headers.get("Content-Encoding"), "expected unencoded SSE response")
    data = []
    size = 0
    while True:
        remaining = started + timeout - time.monotonic()
        require(remaining > 0, "stream exceeded deadline")
        wire.settimeout(remaining)
        line = response.readline(LIMIT + 1)
        arrived = time.monotonic() - started
        size += len(line)
        require(arrived <= timeout and size <= LIMIT, "stream exceeded time or size limit")
        if not line:
            return
        line = line.rstrip(b"\r\n")
        if not line:
            if data:
                yield "message", arrived, json.loads(b"\n".join(data))
                data.clear()
        elif line.startswith(b":"):
            yield "heartbeat", arrived, None
        elif line.startswith(b"data:"):
            data.append(line[5:].removeprefix(b" "))


def gateway_request_id(response, message):
    ids = response.headers.get_all("X-MCP-Request-Id", [])
    require(len(ids) == 1 and re.fullmatch(r"[0-9a-f-]{36}", ids[0], re.I), message)
    return str(UUID(ids[0]))


def stream_call(parts, credential, timeout, hold, first_max, gap_max, *, disconnect=False,
                require_gateway_id=False, mark_edge=False):
    nonce = uuid4().hex
    params = {"name": TOOL, "arguments": {"nonce": nonce, "holdMs": round(hold * 1000)},
              "_meta": {"progressToken": nonce}}
    progress = []
    heartbeats = []
    attempt_start = datetime.now(timezone.utc)
    with post(parts, "tools/call", params, credential, timeout, mark_edge=mark_edge) as (response, wire, request_id, started):
        observation = {"request_id": request_id, "started_utc": attempt_start.isoformat()}
        if require_gateway_id:
            observation["gateway_request_id"] = gateway_request_id(response, "expected one APIM request ID on the SSE response")
        require("Mcp-Session-Id" not in response.headers, "unexpected legacy session header")
        for kind, arrived, body in stream_events(response, wire, started, timeout):
            if kind == "heartbeat":
                heartbeats.append(arrived)
                continue
            require(isinstance(body, dict) and body.get("jsonrpc") == "2.0", "unexpected SSE message")
            if body.get("method") == "notifications/progress":
                event = body.get("params")
                require(isinstance(event, dict) and "id" not in body and event.get("progressToken") == nonce
                        and type(event.get("progress")) in (int, float) and math.isfinite(event["progress"])
                        and event["progress"] > (progress[-1][1] if progress else -1),
                        "unexpected or non-increasing progress event")
                progress.append((arrived, event["progress"]))
                require(progress[0][0] <= first_max, "first progress missed latency target")
                if disconnect:
                    stop_reading(wire)
                    return observation | {"disconnect_after_progress": True, "first_progress_ms": round(arrived * 1000),
                                          "finished_utc": datetime.now(timezone.utc).isoformat()}
                continue
            result = rpc_result(body, request_id)
            require(not result.get("isError") and result.get("structuredContent") == {"nonce": nonce},
                    "unexpected synthetic tool result")
            require(len(progress) >= 2 and heartbeats, "stream needs two progress events and idle heartbeat")
            require(progress[-1][0] - progress[0][0] >= hold * 0.7 and arrived - progress[-1][0] >= hold * 0.3,
                    "events arrived too close together to prove incremental forwarding")
            require(any(progress[0][0] < stamp < progress[-1][0] for stamp in heartbeats),
                    "no heartbeat between progress events")
            arrivals = sorted([stamp for stamp, _ in progress] + heartbeats + [arrived])
            max_gap = max(b - a for a, b in zip(arrivals, arrivals[1:]))
            require(max_gap <= gap_max, "stream exceeded maximum idle gap")
            arrival_ms = [round(stamp * 1000) for stamp in arrivals]
            return observation | {"progress_events": len(progress), "heartbeats": len(heartbeats),
                                 "finished_utc": datetime.now(timezone.utc).isoformat(),
                    "first_progress_ms": round(progress[0][0] * 1000),
                    "max_gap_ms": max(b - a for a, b in zip(arrival_ms, arrival_ms[1:])),
                    "completion_ms": round(arrived * 1000),
                    "progress_ms": [round(stamp * 1000) for stamp, _ in progress],
                    "heartbeat_ms": [round(stamp * 1000) for stamp in heartbeats]}
    raise ProbeError("SSE ended without a correlated tool result")


def verify(parts, credential, timeout, hold, first_max, gap_max, require_challenge, *, require_gateway_id=False,
           expected_metadata=None, mark_edge=False, readiness_only=False):
    require(not mark_edge or require_gateway_id, "edge evidence requires gateway request IDs")
    require(not readiness_only or mark_edge, "readiness evidence requires the private route")
    started = datetime.now(timezone.utc)
    if require_challenge:
        with post(parts, "tools/list", {}, "", timeout) as (response, _, _, _):
            challenge = response.headers.get("WWW-Authenticate", "")
            metadata = re.findall(r'\bresource_metadata="(https://[^"\s]+)"', challenge, re.I)
            require(response.status == 401 and re.search(r'\bBearer\s', challenge, re.I) and len(metadata) == 1,
                    "expected unauthenticated Bearer resource metadata challenge")
            require(expected_metadata is None or metadata[0] == expected_metadata,
                    "Bearer challenge advertises a different resource metadata endpoint")
    # The private lab's gateway has a 45-second backend forward timeout. Give
    # its JSON readiness call time to record a gateway error without relaxing SSE.
    list_timeout = max(timeout, PRIVATE_TOOL_LIST_TIMEOUT) if mark_edge else timeout
    with post(parts, "tools/list", {}, credential, list_timeout) as (response, _, request_id, _):
        result = json_response(response, request_id)
        tools = result.get("tools")
        require(isinstance(tools, list) and len(tools) == 1 and tools[0].get("name") == TOOL
                and tools[0].get("annotations", {}).get("readOnlyHint") is True and not result.get("nextCursor"),
                "expected an isolated route exposing only the synthetic read-only probe")
        if readiness_only:
            return {"protocol": VERSION, "url": parts.geturl(), "challenge_verified": require_challenge,
                    "readiness_verified": True, "request_id": request_id,
                    "gateway_request_id": gateway_request_id(response, "expected one APIM request ID on the tool list"),
                    "started_utc": started.isoformat(), "finished_utc": datetime.now(timezone.utc).isoformat()}
    first = stream_call(parts, credential, timeout, hold, first_max, gap_max,
                        require_gateway_id=require_gateway_id, mark_edge=mark_edge)
    cancelled = stream_call(parts, credential, timeout, hold, first_max, gap_max, disconnect=True,
                            require_gateway_id=require_gateway_id, mark_edge=mark_edge)
    retry = stream_call(parts, credential, timeout, hold, first_max, gap_max,
                        require_gateway_id=require_gateway_id, mark_edge=mark_edge)
    return {"protocol": VERSION, "challenge_verified": require_challenge, "url": parts.geturl(),
            "started_utc": started.isoformat(), "finished_utc": datetime.now(timezone.utc).isoformat(),
            "first": first, "client_disconnect": cancelled, "fresh_request": retry,
            "server_cancellation_verified": False} | ({"edge_marked": True} if mark_edge else {})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True, help="Pre-approved isolated MCP fixture URL")
    parser.add_argument("--loopback", action="store_true", help="Permit HTTP on 127.0.0.1 only, without credentials")
    parser.add_argument("--require-apim-correlation", action="store_true",
                        help="Require one gateway-assigned response request ID per streaming attempt")
    parser.add_argument("--expected-metadata", help="Approved OAuth resource metadata URL for the Bearer challenge")
    parser.add_argument("--mark-edge-attempts", action="store_true",
                        help="Mark the three synthetic tool calls for an approved WAF evidence collection")
    parser.add_argument("--hold", type=float, default=2)
    parser.add_argument("--first-max", type=float, default=1.5)
    parser.add_argument("--gap-max", type=float, default=2)
    parser.add_argument("--timeout", type=float, default=15)
    args = parser.parse_args()
    if args.mark_edge_attempts and not args.loopback and not args.expected_metadata:
        parser.error("edge evidence requires the approved OAuth resource metadata URL")
    if not (0.2 <= args.hold <= 120 and 0 < args.first_max < args.timeout <= 600
            and 0 < args.gap_max < args.timeout and 2 * args.hold < args.timeout):
        parser.error("invalid timing thresholds")
    credential = "" if args.loopback else os.environ.get("MCP_TRANSPORT_TOKEN", "")
    if not args.loopback and not re.fullmatch(r"[A-Za-z0-9._~+/-]+=*", credential):
        parser.error("set MCP_TRANSPORT_TOKEN to the approved fixture credential")
    try:
        parts = target(args.url, args.loopback)
        require(not args.loopback or parts.scheme == "http", "loopback mode requires local HTTP")
        if args.expected_metadata:
            metadata = target(args.expected_metadata)
            require((metadata.hostname, metadata.port) == (parts.hostname, parts.port),
                    "the OAuth resource metadata must use the approved listener")
        evidence = verify(parts, credential, args.timeout, args.hold, args.first_max, args.gap_max, not args.loopback,
                          require_gateway_id=args.require_apim_correlation, expected_metadata=args.expected_metadata,
                          mark_edge=args.mark_edge_attempts)
        print(json.dumps({"utc": datetime.now(timezone.utc).isoformat(), "fixture_scope": "local" if args.loopback else "remote",
                          "threshold_ms": {"hold": round(args.hold * 1000), "first_max": round(args.first_max * 1000),
                                           "gap_max": round(args.gap_max * 1000), "timeout": round(args.timeout * 1000)}}
                         | evidence, indent=2))
    except ProbeError as error:
        parser.exit(2, f"Transport proof failed: {error}\n")
    except (OSError, http.client.HTTPException, ValueError, AttributeError, TypeError) as error:
        parser.exit(2, f"Transport proof failed ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
