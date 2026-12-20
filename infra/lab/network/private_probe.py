"""Boot once, verify the private synthetic route, and emit metadata to the serial console."""
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import socket
import ssl
import sys
import time
from uuid import UUID
import xml.etree.ElementTree as ET


MARKER = "NETWORK_PROOF_V1 "
MAX_RESPONSE = 16384


def lookup(host):
    return {reply[4][0] for reply in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)}


def request(host, expected, path):
    # Use the address just verified by DNS, while keeping the gateway FQDN for SNI and Host.
    context = ssl.create_default_context()

    class PrivateConnection(http.client.HTTPSConnection):
        def connect(self):
            wire = socket.create_connection((expected, 443), timeout=self.timeout)
            try:
                self.sock = context.wrap_socket(wire, server_hostname=host)
            except (OSError, ValueError):
                wire.close()
                raise

    connection = PrivateConnection(host, timeout=10, context=context)
    try:
        connection.request("GET", path, headers={"Accept": "application/xml", "Connection": "close"})
        with connection.getresponse() as response:
            return response.status, response.headers.get("x-network-proof-request"), response.read(MAX_RESPONSE + 1)
    finally:
        connection.close()


def measure(target):
    for kind in ("gateway", "storage"):
        expected = str(ipaddress.IPv4Address(target[kind + "_private_ip"]))
        if lookup(target[kind + "_host"]) != {expected}:
            raise ValueError("private DNS did not match the planned endpoint")
    status, request_id, data = request(target["gateway_host"], target["gateway_private_ip"], target["probe_path"])
    if status != 200 or len(data) > MAX_RESPONSE or b"<!DOCTYPE" in data.upper():
        raise ValueError("expected a small successful Blob response")
    xml = ET.fromstring(data)
    blobs = xml.find("Blobs")
    if xml.tag != "EnumerationResults" or xml.get("ContainerName") != "synthetic" or blobs is None or len(blobs):
        raise ValueError("expected exactly the empty synthetic container")
    return {"status": status, "gateway_dns": target["gateway_private_ip"], "storage_dns": target["storage_private_ip"],
            "empty_synthetic_container": True, "gateway_request": str(UUID(request_id))}


def main():
    target = json.loads(sys.argv[1])
    receipt = {"run": target["run"], "nonce": target["nonce"]}
    for attempt in range(12):
        try:
            receipt["observed"] = measure(target)
            break
        except (OSError, TypeError, ValueError, AttributeError, ET.ParseError, http.client.HTTPException):
            if attempt == 11:
                receipt["error"] = "private_probe_did_not_succeed"
            else:
                time.sleep(10)
    receipt["utc"] = datetime.now(timezone.utc).isoformat()
    with open("/dev/ttyS0", "w", encoding="utf-8") as console:
        console.write("\n" + MARKER + json.dumps(receipt, separators=(",", ":")) + "\n")
    return 0 if "observed" in receipt else 2


if __name__ == "__main__":
    sys.exit(main())
