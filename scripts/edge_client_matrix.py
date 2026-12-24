"""Reconcile the exact DNS, TLS and gateway evidence for each approved client runtime."""

import argparse
from datetime import timedelta
from ipaddress import ip_address, ip_network
import json
from pathlib import Path
import re
from urllib.parse import urlsplit

from catalog import endpoint
from catalog_release import APIM_ROUTE, document_hash
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc

RUNTIMES = ("managed_inside", "public_outside", "foundry_hosted", "studio_hosted")
HOSTED = {"foundry_hosted", "studio_hosted"}
OWNERS = {"dns", "certificate", "edge", "gateway", "network"}
SHA = re.compile(r"[a-f0-9]{64}")


def reviewed_routes(binding):
    if set(binding["paths"]) != set(RUNTIMES) or not re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"]):
        raise ValueError("bind one managed, outside, Foundry and Copilot Studio client path")
    outside = binding["paths"]["public_outside"]
    if outside["expected"] == "private_denied" and outside["route"] != binding["paths"]["managed_inside"]["route"]:
        raise ValueError("outside denial must test the same private listener the managed client reached")
    if any(not isinstance(path["runtime_instance"], str) or not path["runtime_instance"].strip()
           for path in binding["paths"].values()):
        raise ValueError("bind the exact runtime instance for every client observation")
    routes = binding["routes"]
    if set(routes) != {path["route"] for path in binding["paths"].values()}:
        raise ValueError("route records must match the client paths")
    subscriptions = {guid(value) for value in binding["approved_subscriptions"]}
    for key, route in routes.items():
        parsed = urlsplit(endpoint(route["endpoint"]))
        api = APIM_ROUTE.fullmatch(route["source_api_id"])
        if not api or guid(api[1]) not in subscriptions or not route["listener_id"]:
            raise ValueError(f"{key}: use the approved APIM API and listener binding")
        if not route["environment"] or set(route["owners"]) != OWNERS or any(
            not isinstance(owner, str) or not owner.strip() for owner in route["owners"].values()
        ):
            raise ValueError(f"{key}: route requires accountable DNS, certificate, edge, gateway and network owners")
        if not route["certificate_sha256"] or any(not SHA.fullmatch(digest) for digest in route["certificate_sha256"]):
            raise ValueError(f"{key}: pin approved listener certificate evidence")
        if route["visibility"] not in {"private", "public"} or parsed.hostname.endswith(".azure-api.net"):
            raise ValueError(f"{key}: use the approved consumer listener rather than an APIM origin hostname")
        for cidr in route["peer_networks"]:
            ip_network(cidr)
    return routes


def verify(binding, packet, now):
    routes = reviewed_routes(binding)
    tenant = guid(binding["tenant_id"])
    start, end = timestamp(packet["starts_utc"]), timestamp(packet["ends_utc"])
    if (
        packet["binding_sha256"] != document_hash(binding) or packet["run"] != binding["run"]
        or guid(packet["tenant_id"]) != tenant or packet["source_mode"] not in {"fixture", "owner_projection"}
        or not timedelta() < end - start <= timedelta(hours=2) or end > now
    ):
        raise ValueError("client matrix must match the reviewed tenant, run and evidence window")

    rows = packet["client_observations"]
    by_runtime = {row["runtime"]: row for row in rows}
    if len(rows) != len(by_runtime) or set(by_runtime) != set(RUNTIMES):
        raise ValueError("record each of the four actual client vantage points exactly once")
    decisions = {guid(row["request_id"]): row for row in packet["gateway_observations"]}
    if len(decisions) != len(packet["gateway_observations"]):
        raise ValueError("gateway evidence repeats a request ID")
    consumed = set()
    references = set()
    findings, verified = [], []

    def use_reference(row):
        ref = row["source_ref"]
        if not isinstance(ref, str) or not ref.strip() or ref in references:
            raise ValueError("use independent original evidence references")
        references.add(ref)

    for runtime in RUNTIMES:
        planned = binding["paths"][runtime]
        row = by_runtime[runtime]
        route = routes[planned["route"]]
        hostname = urlsplit(route["endpoint"]).hostname
        sent, received = timestamp(row["sent_utc"]), timestamp(row["received_utc"])
        use_reference(row)
        if (
            row["runtime_instance"] != planned["runtime_instance"]
            or row["environment"] != route["environment"] or row["endpoint"] != route["endpoint"]
            or not start <= sent <= received <= end
            or planned["expected"] not in {"reachable", "private_denied"}
            or (planned["expected"] == "private_denied" and (runtime != "public_outside" or route["visibility"] != "private"))
        ):
            raise ValueError("client evidence does not match its exact runtime, route or expected path")

        if row["outcome"] == "blocked":
            if not row["reason"] or not row["owner"] or row["gateway_request_id"] is not None:
                raise ValueError("blocked runtime needs a cause and owner, with no gateway request claim")
            findings.append({"runtime": runtime, "issue": "runtime_unverified", "owner": row["owner"]})
            continue

        if planned["expected"] == "private_denied":
            if (
                row["outcome"] != "private_denied" or row["dns_state"] != "authoritative_name_absent"
                or row["dns_addresses"] != [] or row["gateway_request_id"] is not None
                or row["tls"] is not None or row["http_status"] is not None
            ):
                raise ValueError("outside negative requires authoritative absence of the private name")
            verified.append({"runtime": runtime, "result": "private_name_absent"})
            continue

        if runtime in HOSTED:
            if row["dns_state"] != "not_exposed" or row["dns_addresses"] != [] or row["tls"] is not None:
                raise ValueError("a hosted tool call cannot inherit managed-client DNS or TLS evidence")
        else:
            tls = row["tls"]
            allowed = [ip_network(cidr) for cidr in route["peer_networks"]]
            addresses = {ip_address(address) for address in row["dns_addresses"]}
            if (
                row["dns_state"] != "resolved" or not addresses or ip_address(tls["peer_ip"]) not in addresses
                or not all(any(address in network for network in allowed) for address in addresses)
                or tls["sni"] != hostname or tls["chain_validated"] is not True
                or tls["certificate_sha256"] not in route["certificate_sha256"]
                or tls["protocol"] not in {"TLSv1.2", "TLSv1.3"}
            ):
                raise ValueError("managed DNS, peer or TLS differs from the approved listener")

        request = guid(row["gateway_request_id"])
        decision = decisions[request]
        use_reference(decision)
        if (
            row["outcome"] != "reachable" or request in consumed
            or decision["source_api_id"].lower() != route["source_api_id"].lower()
            or decision["listener_id"].lower() != route["listener_id"].lower()
            or decision["consumer_host"] != hostname
            or guid(decision["case_ref"]) != guid(row["case_ref"])
            or not sent <= timestamp(decision["utc"]) <= received or row["http_status"] != decision["http_status"]
            or (runtime in HOSTED and (row["http_status"], decision["outcome"], decision["backend_calls"]) != (200, "allow", 1))
            or (runtime not in HOSTED and (row["http_status"], decision["outcome"], decision["backend_calls"]) not in
                {(200, "allow", 1), (401, "authentication_required", 0)})
            or type(decision["backend_calls"]) is not int
        ):
            raise ValueError("client request does not join the exact listener and independent APIM decision")
        consumed.add(request)
        verified.append({"runtime": runtime, "result": "reached_approved_gateway", "request_id": request,
                         "dns_observed": runtime not in HOSTED})
    if consumed != decisions.keys():
        raise ValueError("unmatched gateway decisions in the evidence packet")
    return {
        "binding_sha256": document_hash(binding), "packet_sha256": document_hash(packet),
        "source_mode": packet["source_mode"], "verified": verified, "findings": findings,
        "azure_collection_performed": False, "independent_source_review_required": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("binding", "packet"):
        parser.add_argument(f"--{field}", type=Path, required=True)
        parser.add_argument(f"--reviewed-{field}-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        records = []
        for field in ("binding", "packet"):
            record = unique_json(bounded_file(getattr(args, field), 2 * 1024 * 1024, private=True))
            if document_hash(record) != getattr(args, f"reviewed_{field}_sha256"):
                raise ValueError("edge matrix input differs from the reviewed digest")
            records.append(record)
        result = verify(*records, utc())
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Edge client matrix failed ({type(error).__name__}). Check the private evidence.\n")
    print(json.dumps({"receipt": str(args.out), "verified_paths": len(result["verified"]),
                      "findings": len(result["findings"]), "azure_collection_performed": False}))
    return 2 if result["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
