"""Run a single authenticated employee stream from the isolated client VM."""

import http.client
import json
import socket
import ssl
import sys
from types import ModuleType
from urllib.parse import urlsplit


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
    transport = ModuleType("transport")
    exec(compile(packet["transport_source"], "transport.py", "exec"), transport.__dict__)

    def connect(parts, timeout):
        if parts.scheme != "https" or parts.hostname != target.hostname:
            raise ValueError("listener scope")
        return http.client.HTTPSConnection(parts.hostname, parts.port, timeout=timeout, context=context)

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

    transport.connection_for = connect
    hold, first, gap, timeout = (packet["timing"][key] / 1000 for key in ("hold", "first_max", "gap_max", "timeout"))
    observed = transport.verify(target, packet["token"], timeout, hold, first, gap, True,
                                expected_metadata=packet["metadata_url"], mark_edge=True, require_gateway_id=True)
    return observed | {"fixture_scope": "remote", "run": packet["run"], "resource_metadata_verified": True,
                       "private_dns_verified": True, "direct_apim_timeout": True,
                       "threshold_ms": {key: packet["timing"][key] for key in ("hold", "first_max", "gap_max", "timeout")}}


if __name__ == "__main__":
    try:
        raw = sys.stdin.buffer.read(524289)
        if len(raw) > 524288:
            raise ValueError("probe packet exceeds limit")
        print(json.dumps(probe(json.loads(raw))))
    except Exception as error:
        # Never print exception arguments, command input or HTTP payloads.
        sys.exit(f"Isolated employee probe failed ({type(error).__name__})")
