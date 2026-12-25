"""Run a single authenticated employee stream from the isolated client VM."""

import http.client
import json
import re
import socket
import ssl
import sys
from datetime import datetime, timezone
from uuid import UUID, uuid4
from xml.etree import ElementTree
from types import ModuleType
from urllib.parse import urlsplit


STREAM_FAILURES = {
    "unauthenticated challenge failed before response headers": "challenge returned no headers",
    "authorized tool list failed before response headers": "authorized tool list returned no headers",
    "stream request failed before response headers": "stream request returned no headers",
    "expected unauthenticated Bearer resource metadata challenge": "Bearer challenge was missing",
    "Bearer challenge advertises a different resource metadata endpoint": "Bearer metadata URL differed",
    "expected HTTP 200 with a JSON response": "authorized JSON response was missing",
    "missing successful JSON-RPC response for request": "JSON RPC result was missing",
    "expected an isolated route exposing only the synthetic read-only probe": "synthetic tool listing differed",
    "expected one APIM request ID on the SSE response": "stream gateway request ID was missing",
    "expected one APIM request ID on the tool list": "tool list gateway request ID was missing",
    "expected HTTP 200 with an SSE response": "successful SSE response was missing",
    "expected unencoded SSE response": "stream response was encoded",
    "first progress missed latency target": "first progress exceeded the latency target",
    "events arrived too close together to prove incremental forwarding": "stream events arrived together",
    "stream exceeded maximum idle gap": "stream exceeded the idle gap",
    "SSE ended without a correlated tool result": "correlated stream result was missing",
}

PREFLIGHT_PHASES = ("caller", "identity", "origin")


def preflight(packet, target, connect):
    rows = []
    for phase in PREFLIGHT_PHASES:
        marker = uuid4().hex
        row = {"phase": phase, "marker": marker, "started_utc": datetime.now(timezone.utc).isoformat()}
        conn = connect(target, 20)
        try:
            conn.request("POST", target.path + "?edge_preflight=" + marker, headers={
                "Authorization": "Bearer " + packet["token"], "X-Lab-Transport-Preflight": phase,
            })
            with conn.getresponse() as response:
                row["status"] = response.status
                ids = response.headers.get_all("X-MCP-Request-Id", [])
                if len(ids) == 1 and re.fullmatch(r"[0-9a-f-]{36}", ids[0], re.I):
                    row["gateway_request_id"] = str(UUID(ids[0]))
        except TimeoutError:
            row["outcome"] = "response_timeout"
        except (OSError, http.client.HTTPException, ValueError):
            row["outcome"] = "response_unverified"
        finally:
            conn.close()
        row["finished_utc"] = datetime.now(timezone.utc).isoformat()
        rows.append(row)
        if row.get("status") != 204 or "gateway_request_id" not in row:
            break
    return {"preflight": rows, "preflight_passed": len(rows) == len(PREFLIGHT_PHASES)
            and rows[-1].get("status") == 204 and "gateway_request_id" in rows[-1]}


def failure_detail(error):
    safe = {"employee DNS", "private APIM bypass", "listener scope", "protected resource metadata",
            "protected resource metadata binding", "large probe response", "forwarding or synthetic read",
            "synthetic private container", "WAF deny did not stop the request", "probe packet exceeds limit"}
    text = str(error)
    if isinstance(error, ValueError):
        if text in safe or re.fullmatch(r"forwarding checks [01]{3}", text):
            return text
        if text in STREAM_FAILURES:
            return STREAM_FAILURES[text]
    return type(error).__name__


def probe(packet):
    target = urlsplit(packet["url"])
    resolved = {row[4][0] for row in socket.getaddrinfo(target.hostname, 443, socket.AF_INET, socket.SOCK_STREAM)}
    if resolved != {packet["listener_ipv4"]}:
        raise ValueError("employee DNS")
    try:
        with socket.create_connection((packet["apim_ipv4"], 443), timeout=5):
            pass
    except TimeoutError:
        pass
    else:
        raise ValueError("private APIM bypass")

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cadata=packet["public_certificate_pem"])
    def connect(parts, timeout):
        if parts.scheme != "https" or parts.hostname != target.hostname:
            raise ValueError("listener scope")
        return http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout, context=context)

    if packet.get("perimeter_only"):
        return perimeter(packet, target, connect)

    metadata_url = urlsplit(packet["metadata_url"])
    conn = connect(metadata_url, 15)
    try:
        conn.request("GET", metadata_url.path, headers={"Accept": "application/json"})
        with conn.getresponse() as response:
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise ValueError("protected resource metadata")
            raw = response.read(65537)
            if len(raw) > 65536 or json.loads(raw) != packet["metadata"]:
                raise ValueError("protected resource metadata binding")
    finally:
        conn.close()

    binding = {"fixture_scope": "remote", "run": packet["run"], "url": target.geturl(),
               "resource_metadata_verified": True, "private_dns_verified": True, "direct_apim_timeout": True}
    if packet.get("preflight_only") is True:
        return binding | preflight(packet, target, connect)

    transport = ModuleType("transport")
    exec(compile(packet["transport_source"], "transport.py", "exec"), transport.__dict__)
    transport.connection_for = connect
    hold, first, gap, timeout = (packet["timing"][key] / 1000 for key in ("hold", "first_max", "gap_max", "timeout"))
    observed = transport.verify(target, packet["token"], timeout, hold, first, gap, True,
                                expected_metadata=packet["metadata_url"], mark_edge=True, require_gateway_id=True,
                                readiness_only=packet.get("readiness_only") is True)
    return observed | binding | {
                       "threshold_ms": {key: packet["timing"][key] for key in ("hold", "first_max", "gap_max", "timeout")}}


def perimeter(packet, target, connect):
    def request(headers):
        marker = uuid4().hex
        conn = connect(target, 20)
        try:
            conn.request("GET", packet["path"] + "?edge_proof=" + marker, headers=headers)
            with conn.getresponse() as response:
                body = response.read(16385)
                if len(body) > 16384:
                    raise ValueError("large probe response")
                return marker, response.status, response.headers, body
        finally:
            conn.close()

    expected = {"x-edge-proof-expected-peer": packet["client_ipv4"], "x-edge-proof-expected-host": target.hostname}

    def check_read(headers):
        marker, status, response, body = request(headers)
        if status != 200 or b"<!DOCTYPE" in body.upper():
            raise ValueError("forwarding or synthetic read")
        if response.get("x-network-proof-forwarding") != "matched":
            checks = response.get("x-network-proof-forwarding-checks", "")
            if re.fullmatch(r"[01]{3}", checks):
                raise ValueError(f"forwarding checks {checks}")
            raise ValueError("forwarding or synthetic read")
        root = ElementTree.fromstring(body)
        blobs = root.find("Blobs")
        if root.tag != "EnumerationResults" or root.get("ContainerName") != "synthetic" or blobs is None or len(blobs):
            raise ValueError("synthetic private container")
        return {"marker": marker, "status": status, "empty_synthetic_container": True,
                "gateway_request": str(UUID(response["x-network-proof-request"]))}

    clean = check_read(expected)
    synthetic = check_read(expected | {"X-Forwarded-For": "192.0.2.99", "X-Forwarded-Host": "synthetic.invalid",
                                         "X-Forwarded-Proto": "http"})
    blocked, status, response, _ = request({"x-enterprise-edge-proof": "deny-synthetic"})
    if status != 403 or any(header in response for header in ("x-network-proof-request",
                             "x-network-proof-forwarding", "x-network-proof-forwarding-checks")):
        raise ValueError("WAF deny did not stop the request")
    return clean | {"run": packet["run"], "block_marker": blocked, "block_status": status,
                    "listener_dns": packet["listener_ipv4"], "direct_apim_timeout": True,
                    "forwarding_peer": packet["client_ipv4"], "forwarding_control": synthetic}


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(524289)
        if len(raw) > 524288:
            raise ValueError("probe packet exceeds limit")
        print(json.dumps(probe(json.loads(raw))))
    except Exception as error:
        # Never print exception arguments, command input or HTTP payloads.
        sys.exit(f"Isolated employee probe failed ({failure_detail(error)})")
