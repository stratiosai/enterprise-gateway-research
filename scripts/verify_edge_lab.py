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


def control(manifest, target):
    network = network_control(manifest, target)
    gateway = arm_resource(manifest, target["edge_id"], "2024-05-01")
    properties = gateway["properties"]
    frontend, = properties["frontendIPConfigurations"]
    listener, = properties["httpListeners"]
    port, = properties["frontendPorts"]
    backend, = properties["backendHttpSettingsCollection"]
    pool, = properties["backendAddressPools"]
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
            and backend["properties"]["hostName"] == target["gateway_host"]
            and backend["properties"]["protocol"] == "Https"
            and pool["properties"]["backendAddresses"] == [{"fqdn": target["gateway_host"]}]
            and buffers["enableRequestBuffering"] is True and buffers["enableResponseBuffering"] is False,
            "Azure has not verified the approved private WAF listener and origin")
    policy = arm_resource(manifest, target["waf_id"], "2024-05-01")["properties"]["policySettings"]
    require(policy["state"] == "Enabled" and policy["mode"] == "Prevention" and policy["requestBodyCheck"] is True,
            "Azure has not verified active prevention and request inspection")
    endpoint_subnet = target["client_subnet_id"].rsplit("/", 1)[0] + "/private-endpoints"
    subnet = arm_resource(manifest, endpoint_subnet, "2024-05-01")["properties"]
    expected_nsg = rg_scope(manifest).lower() + f"/providers/microsoft.network/networksecuritygroups/{manifest['run']}-edge-endpoints"
    require(subnet["privateEndpointNetworkPolicies"] == "NetworkSecurityGroupEnabled"
            and subnet["networkSecurityGroup"]["id"].lower() == expected_nsg, "endpoint subnet lacks its edge NSG")
    return network | {"private_waf": True, "prevention": True, "response_buffering": False,
                      "endpoint_nsg_enforced": True}


def direct_connection_times_out(address):
    try:
        with socket.create_connection((address, 443), timeout=5):
            return False
    except TimeoutError:
        return True


def inside(target):
    require(resolve(target["listener_host"]) == {target["listener_ip"]}
            and resolve(target["gateway_host"]) == {target["gateway_private_ip"]},
            "inside DNS did not resolve the bound private listener and APIM addresses")
    require(direct_connection_times_out(target["gateway_private_ip"]),
            "the inside client can reach APIM directly over TCP 443")
    marker = uuid4().hex
    route = target["probe_path"] + "?edge_proof=" + marker
    result = synthetic_response(*request(target["listener_host"], route, target["listener_ip"]))
    return result | {"marker": marker, "listener_dns": target["listener_ip"], "direct_apim_timeout": True}


def reconcile(manifest, digest, target, receipts, access):
    expires = timestamp(manifest["expires_at"])
    for plane in PLANES:
        row = receipts[plane]
        require(row["run"] == manifest["run"] and row["plane"] == plane and row["bindings_sha256"] == digest
                and timestamp(row["utc"]) <= expires, "receipt differs from the approved run or scope")
    demonstrated = receipts["control"]["observed"]
    require(all(demonstrated[key] is True for key in (
        "private_waf", "prevention", "endpoint_nsg_enforced", "private_gateway", "private_backend",
    )) and demonstrated["response_buffering"] is False and demonstrated["approved_private_endpoints"] == 2,
            "control receipt does not verify the required edge and network configuration")
    success = receipts["inside"]["observed"]
    outside = receipts["outside"]["observed"]
    require(success["status"] == 200 and success["empty_synthetic_container"] is True
            and success["direct_apim_timeout"] is True and success["listener_dns"] == target["listener_ip"]
            and outside["status"] == 403 and outside["public_network_denial"] is True,
            "inside or outside network evidence is incomplete")
    require(re.fullmatch(r"[a-f0-9]{32}", success["marker"]), "invalid synthetic edge marker")
    observed = timestamp(receipts["inside"]["utc"])
    require(isinstance(access, list) and len(access) == 1, "one scoped WAF access record is required")
    event, = access
    require(event["resource_id"].lower() == target["edge_id"] and event["listener"] == LISTENER
            and event["host"] == target["listener_host"] and event["method"] == "GET"
            and event["uri"] == target["probe_path"] + "?edge_proof=" + success["marker"]
            and event["status"] == 200 and event["origin_status"] == 200 and event["tls"] in {"TLSv1.2", "TLSv1.3"}
            and abs(timestamp(event["utc"]) - observed) <= timedelta(seconds=60),
            "access record differs from the exact HTTPS probe")
    return {"edge_transaction_id": guid(event["transaction_id"]), "gateway_request": guid(success["gateway_request"]),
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
    parser.add_argument("--access-log", type=Path)
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"eg-[a-f0-9]{12}", args.run), "invalid run alias")
        directory = RUNS / args.run
        manifest = read(directory / "binding.json")
        require(manifest["run"] == args.run, "run binding mismatch")
        federation_boundary(manifest)
        outputs, digest = load_private(args.outputs)
        target = edge_binding(manifest, outputs)
        if args.plane == "verify":
            require(args.receipts and args.access_log, "verification requires the probe receipts and access projection")
            receipts = {plane: load_private(args.receipts / f"{plane}.json")[0] for plane in PLANES}
            access, access_hash = load_private(args.access_log)
            result = reconcile(manifest, digest, target, receipts, access) | {"access_log_sha256": access_hash}
        else:
            require(not (directory / "cleanup.json").exists() and utc() < timestamp(manifest["expires_at"]),
                    "edge run has expired or was cleaned up")
            result = {"control": lambda: control(manifest, target), "inside": lambda: inside(target),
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
