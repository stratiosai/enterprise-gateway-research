"""Verify private employee ingress from control, inside and outside vantage points."""
import argparse
from datetime import timedelta
from ipaddress import IPv4Address
import os
from pathlib import Path
import re
import socket
import subprocess
from uuid import uuid4
from xml.etree.ElementTree import ParseError

from agent_audit import load_private
from federation import guid, require, timestamp
from protected_stage import federation_boundary
from scenario import RUNS, read, rg_scope, run_tags, utc, write_once
from tenant_preflight import ReadFailure
from verify_network_lab import (
    LAB_ADDRESS_SPACE, arm_resource, binding, control as network_control, public as network_public,
    request, resolve, synthetic_response,
)

LISTENER = "employee-private"
PLANES = ("control", "inside", "outside")
PROBE_RULE = "DenySyntheticEdgeProbe"
PROBE_HEADER = "x-enterprise-edge-proof"
PROBE_VALUE = "deny-synthetic"
FORWARDING_PROOF_HEADER = "x-network-proof-forwarding"
SYNTHETIC_PEER = "192.0.2.99"
SYNTHETIC_HOST = "synthetic.invalid"
SYNTHETIC_FORWARDING_HEADERS = (
    ("X-Forwarded-For", SYNTHETIC_PEER),
    ("X-Forwarded-Host", SYNTHETIC_HOST),
    ("X-Forwarded-Proto", "http"),
)


def edge_binding(manifest, outputs):
    target = binding(manifest, outputs["network"])
    edge = outputs["edge"]
    name = manifest["run"] + "-employee"
    prefix = rg_scope(manifest).lower() + "/providers/microsoft.network/"
    edge_id = prefix + "applicationgateways/" + name
    address = IPv4Address(edge["listener_ip"])
    require(edge["application_gateway_id"].lower() == edge_id and edge["gateway_host"] == target["gateway_host"]
            and address in LAB_ADDRESS_SPACE and str(address) not in (
                target["gateway_private_ip"], target["storage_private_ip"])
            and re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", edge["listener_host"])
            and not edge["listener_host"].endswith(".azure-api.net"), "unexpected employee edge binding")
    return target | {"edge_id": edge_id, "waf_id": prefix + "applicationgatewaywebapplicationfirewallpolicies/" + name,
                     "listener_host": edge["listener_host"], "listener_ip": str(address)}


def verify_employee_route(properties, listener_id, listener_host, gateway_host):
    route, = properties["requestRoutingRules"]
    rewrite, = properties["rewriteRuleSets"]
    backend, = properties["backendHttpSettingsCollection"]
    pool, = properties["backendAddressPools"]
    probe, = properties["probes"]
    backend_properties = backend["properties"]
    route_properties = route["properties"]
    probe_properties = probe["properties"]
    require(
        route_properties["backendAddressPool"]["id"].lower() == pool["id"].lower()
        and route_properties["backendHttpSettings"]["id"].lower() == backend["id"].lower()
        and pool["properties"]["backendAddresses"] == [{"fqdn": gateway_host}]
        and backend_properties["hostName"] == gateway_host
        and backend_properties["sniName"] == gateway_host
        and backend_properties["validateSNI"] is True
        and backend_properties["validateCertChainAndExpiry"] is True
        and backend_properties["protocol"] == "Https"
        and backend_properties["port"] == 443
        and backend_properties["probe"]["id"].lower() == probe["id"].lower()
        and probe_properties["host"] == gateway_host
        and probe_properties["protocol"] == "Https"
        and probe_properties["path"] == "/status-0123456789abcdef"
        and probe_properties["match"]["statusCodes"] == ["200"],
        "Azure has not verified the exact TLS origin and health probe on the employee route",
    )
    rule, = rewrite["properties"]["rewriteRules"]
    actions = rule["actionSet"]
    headers = actions["requestHeaderConfigurations"]
    header_values = {header["headerName"].lower(): header["headerValue"] for header in headers}
    require(
        route_properties["ruleType"] == "Basic"
        and route_properties["httpListener"]["id"].lower() == listener_id.lower()
        and route_properties["rewriteRuleSet"]["id"].lower() == rewrite["id"].lower()
        and not rule.get("conditions")
        and not actions.get("urlConfiguration")
        and not actions.get("responseHeaderConfigurations")
        and not any(header.get("headerValueMatcher") for header in headers)
        and len(headers) == 3
        and header_values == {
            "x-forwarded-for": "{var_client_ip}",
            "x-forwarded-host": listener_host,
            "x-forwarded-proto": "https",
        },
        "Azure has not verified the employee listener's forwarding header rewrite",
    )


def control(manifest, target):
    network = network_control(manifest, target)
    gateway = arm_resource(manifest, target["edge_id"], "2025-07-01")
    properties = gateway["properties"]
    frontend, = properties["frontendIPConfigurations"]
    listener, = properties["httpListeners"]
    port, = properties["frontendPorts"]
    buffers = properties["globalConfiguration"]
    listener_properties = listener["properties"]
    sku = properties["sku"]
    require(gateway["tags"] == run_tags(manifest) and gateway["location"].replace(" ", "").lower() == manifest["region"]
            and properties["provisioningState"] == "Succeeded"
            and (sku["name"], sku["tier"], sku["capacity"]) == ("WAF_v2", "WAF_v2", 1)
            and not frontend["properties"].get("publicIPAddress")
            and frontend["properties"]["privateIPAddress"] == target["listener_ip"]
            and listener["name"] == LISTENER and listener_properties["protocol"] == "Https"
            and listener_properties["hostName"] == target["listener_host"]
            and listener_properties["requireServerNameIndication"] is True
            and listener_properties["frontendIPConfiguration"]["id"].lower() == frontend["id"].lower()
            and listener_properties["frontendPort"]["id"].lower() == port["id"].lower()
            and port["properties"]["port"] == 443
            and listener_properties["firewallPolicy"]["id"].lower() == target["waf_id"]
            and properties["sslPolicy"]["policyName"] == "AppGwSslPolicy20220101S"
            and buffers["enableRequestBuffering"] is True and buffers["enableResponseBuffering"] is False,
            "Azure has not verified the approved private WAF listener and origin")
    verify_employee_route(properties, listener["id"], target["listener_host"], target["gateway_host"])
    firewall = arm_resource(manifest, target["waf_id"], "2024-05-01")["properties"]
    policy = firewall["policySettings"]
    require(policy["state"] == "Enabled" and policy["mode"] == "Prevention" and policy["requestBodyCheck"] is True,
            "Azure has not verified active prevention and request inspection")
    rule, = firewall["customRules"]
    condition, = rule["matchConditions"]
    match, = condition["matchVariables"]
    require(rule["name"] == PROBE_RULE and rule["action"] == "Block" and rule["ruleType"] == "MatchRule"
            and rule.get("state", "Enabled") == "Enabled" and condition["operator"] == "Equal"
            and not condition.get("negationConditon") and condition["matchValues"] == [PROBE_VALUE]
            and match["variableName"] == "RequestHeaders" and match["selector"].lower() == PROBE_HEADER,
            "Azure has not verified the isolated synthetic block rule")
    endpoint_subnet = target["client_subnet_id"].rsplit("/", 1)[0] + "/private-endpoints"
    subnet = arm_resource(manifest, endpoint_subnet, "2024-05-01")["properties"]
    expected_nsg = rg_scope(manifest).lower() + f"/providers/microsoft.network/networksecuritygroups/{manifest['run']}-edge-endpoints"
    require(subnet["privateEndpointNetworkPolicies"] == "NetworkSecurityGroupEnabled"
            and subnet["networkSecurityGroup"]["id"].lower() == expected_nsg, "endpoint subnet lacks its edge NSG")
    return network | {"private_waf": True, "prevention": True, "response_buffering": False, "synthetic_rule": True,
                      "endpoint_nsg_enforced": True, "forwarding_rewrite_configured": True}


def direct_connection_times_out(address):
    try:
        with socket.create_connection((address, 443), timeout=5):
            return False
    except TimeoutError:
        return True


def inside(target, expected_peer):
    expected_peer = str(IPv4Address(expected_peer))
    require(expected_peer != SYNTHETIC_PEER
            and target["listener_host"] != SYNTHETIC_HOST,
            "the expected peer or listener overlaps a synthetic test value")
    require(resolve(target["listener_host"]) == {target["listener_ip"]}
            and resolve(target["gateway_host"]) == {target["gateway_private_ip"]},
            "inside DNS did not resolve the bound private listener and APIM addresses")
    require(direct_connection_times_out(target["gateway_private_ip"]),
            "the inside client can reach APIM directly over TCP 443")
    expectations = (("x-edge-proof-expected-peer", expected_peer), ("x-edge-proof-expected-host", target["listener_host"]))
    reads = {}
    for case, headers in (("clean", expectations), ("synthetic", expectations + SYNTHETIC_FORWARDING_HEADERS)):
        marker = uuid4().hex
        route = target["probe_path"] + "?edge_proof=" + marker
        status, response, body = request(target["listener_host"], route, target["listener_ip"], headers=headers)
        result = synthetic_response(status, response, body)
        require(response.get(FORWARDING_PROOF_HEADER, "").strip() == "matched",
                f"APIM did not confirm the three forwarding header values for the {case} request")
        reads[case] = result | {"marker": marker}
    block_marker = uuid4().hex
    block_route = target["probe_path"] + "?edge_proof=" + block_marker
    status, headers, _ = request(target["listener_host"], block_route, target["listener_ip"],
                                 headers=((PROBE_HEADER, PROBE_VALUE),))
    require(status == 403 and "x-network-proof-request" not in headers and FORWARDING_PROOF_HEADER not in headers,
            "the synthetic control did not return a 403 before the APIM response")
    return reads["clean"] | {"block_marker": block_marker, "block_status": status,
                             "listener_dns": target["listener_ip"], "direct_apim_timeout": True,
                             "forwarding_peer": expected_peer, "forwarding_control": reads["synthetic"]}


def access_event(target, access, marker, observed, status):
    uri = target["probe_path"] + "?edge_proof=" + marker
    events = [row for row in access if row["uri"] == uri]
    require(len(events) == 1, "one scoped WAF access record is required per request")
    event, = events
    require(event["resource_id"].lower() == target["edge_id"] and event["listener"] == LISTENER
            and event["host"] == target["listener_host"] and event["method"] == "GET"
            and event["status"] == status and event["tls"] in {"TLSv1.2", "TLSv1.3"}
            and abs(timestamp(event["utc"]) - observed) <= timedelta(seconds=60),
            "access record differs from the exact HTTPS probe")
    return event


def reconcile(manifest, digest, target, receipts, access, firewall):
    expires = timestamp(manifest["expires_at"])
    for plane in PLANES:
        row = receipts[plane]
        require(row["run"] == manifest["run"] and row["plane"] == plane and row["bindings_sha256"] == digest
                and timestamp(row["utc"]) <= expires, "receipt differs from the approved run or scope")
    demonstrated = receipts["control"]["observed"]
    require(all(demonstrated[key] is True for key in (
        "private_waf", "prevention", "synthetic_rule", "endpoint_nsg_enforced", "private_gateway", "private_backend",
    )) and demonstrated["response_buffering"] is False and demonstrated["approved_private_endpoints"] == 2,
            "control receipt does not verify the required edge and network configuration")
    success = receipts["inside"]["observed"]
    outside = receipts["outside"]["observed"]
    require(success["status"] == 200 and success["block_status"] == 403 and success["empty_synthetic_container"] is True
            and success["direct_apim_timeout"] is True and success["listener_dns"] == target["listener_ip"]
            and outside["status"] == 403 and outside["public_network_denial"] is True,
            "inside or outside network evidence is incomplete")
    marker, block_marker = success["marker"], success["block_marker"]
    forwarding = success.get("forwarding_control")
    markers = [marker, block_marker]
    if forwarding is not None:
        markers.append(forwarding["marker"])
    require(len(set(markers)) == len(markers) and all(re.fullmatch(r"[a-f0-9]{32}", value) for value in markers),
            "invalid or reused synthetic edge markers")
    observed = timestamp(receipts["inside"]["utc"])
    require(isinstance(access, list) and len(access) == len(markers),
            "one scoped WAF access record is required per request")
    event = access_event(target, access, marker, observed, 200)
    denied = access_event(target, access, block_marker, observed, 403)
    allowed_id, denied_id = guid(event["transaction_id"]), guid(denied["transaction_id"])
    require(allowed_id != denied_id and event["origin_status"] == 200
            and denied["origin_status"] in {0, None} and (denied["origin_routed"] or "").strip() in {"", "-"},
            "the access records do not distinguish the successful origin from the pre-origin deny")
    require(isinstance(firewall, list) and len(firewall) == 1, "one exact WAF firewall record is required")
    block, = firewall
    require(block["resource_id"].lower() == target["edge_id"] and block["policy_id"].lower() == target["waf_id"]
            and block["rule_id"] == PROBE_RULE and block["action"] == "Blocked"
            and guid(block["transaction_id"]) == denied_id
            and abs(timestamp(block["utc"]) - timestamp(denied["utc"])) <= timedelta(seconds=60),
            "the WAF firewall record differs from the denied request")
    forwarding_result = {"forwarding_rewrite_runtime_verified": False}
    if forwarding is not None:
        forwarded = access_event(target, access, forwarding["marker"], observed, 200)
        forwarding_id = guid(forwarded["transaction_id"])
        forwarding_request = guid(forwarding["gateway_request"])
        peer = IPv4Address(success["forwarding_peer"])
        require(
            demonstrated.get("forwarding_rewrite_configured") is True
            and str(peer) != SYNTHETIC_PEER
            and target["listener_host"] != SYNTHETIC_HOST
            and forwarding["status"] == 200 and forwarding["empty_synthetic_container"] is True
            and forwarding_request != guid(success["gateway_request"])
            and forwarding_id not in {allowed_id, denied_id} and forwarded["origin_status"] == 200
            and IPv4Address(event["client_ip"]) == peer == IPv4Address(forwarded["client_ip"]),
            "forwarding proof does not match the independent WAF peer, APIM request or origin receipts",
        )
        forwarding_result = {
            "forwarding_rewrite_runtime_verified": True,
            "forwarding_control_transaction_id": forwarding_id,
            "forwarding_control_gateway_request": forwarding_request,
        }
    return {"edge_transaction_id": allowed_id, "blocked_transaction_id": denied_id,
            "waf_block_verified": True, "gateway_request": guid(success["gateway_request"]),
            "forwarding_rewrite_configured": demonstrated.get("forwarding_rewrite_configured") is True,
            **forwarding_result,
            "edge_tls": event["tls"], "inside_https": 200, "direct_apim_timeout": True, "outside_apim": 403,
            "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plane", choices=(*PLANES, "verify"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--outputs", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--receipts", type=Path)
    parser.add_argument("--expected-peer", type=IPv4Address)
    parser.add_argument("--require-forwarding", action="store_true")
    parser.add_argument("--access-log", type=Path)
    parser.add_argument("--firewall-log", type=Path)
    args = parser.parse_args()
    if (args.plane == "inside") != (args.expected_peer is not None):
        parser.error("--expected-peer is required for inside only")
    if args.require_forwarding and args.plane != "verify":
        parser.error("--require-forwarding is supported by verify only")
    try:
        require(re.fullmatch(r"eg-[a-f0-9]{12}", args.run), "invalid run alias")
        directory = RUNS / args.run
        manifest = read(directory / "binding.json")
        require(manifest["run"] == args.run, "run binding mismatch")
        federation_boundary(manifest)
        outputs, digest = load_private(args.outputs)
        target = edge_binding(manifest, outputs)
        if args.plane == "verify":
            require(args.receipts and args.access_log and args.firewall_log,
                    "verification requires the probe receipts, access projection and firewall projection")
            receipts = {plane: load_private(args.receipts / f"{plane}.json")[0] for plane in PLANES}
            access, access_hash = load_private(args.access_log)
            firewall, firewall_hash = load_private(args.firewall_log)
            result = reconcile(manifest, digest, target, receipts, access, firewall) | {
                "access_log_sha256": access_hash, "firewall_log_sha256": firewall_hash,
            }
            require(not args.require_forwarding or result["forwarding_rewrite_runtime_verified"],
                    "these receipts do not prove runtime forwarding")
        else:
            require(not (directory / "cleanup.json").exists() and utc() < timestamp(manifest["expires_at"]),
                    "edge run has expired or was cleaned up")
            result = {"control": lambda: control(manifest, target), "inside": lambda: inside(target, args.expected_peer),
                      "outside": lambda: network_public(target)}[args.plane]()
        write_once(args.out, {"run": args.run, "utc": utc().isoformat(), "plane": args.plane,
                              "bindings_sha256": digest, "observed": result})
        print(args.out)
    except ReadFailure as error:
        parser.exit(2, f"Edge readback stopped ({error.state}).\n")
    except (AttributeError, KeyError, OSError, TypeError, ValueError, ParseError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Edge verification stopped ({type(error).__name__}). Review the scoped inputs.\n")


if __name__ == "__main__":
    main()
