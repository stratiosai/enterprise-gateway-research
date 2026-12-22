"""Verify the Standard v2 private-network lab from Azure and two client vantage points."""
import argparse
import ast
from datetime import timedelta
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import time
import xml.etree.ElementTree as ET

from federation import guid, require, timestamp
from protected_stage import ALTERNATE_NETWORK_VM, federation_boundary, network_vm_size
from scenario import RUNS, command, read, rg_scope, run_tags, utc, verify_account, checkpoint_once
from tenant_preflight import ARM, ReadFailure, call

SCOPED_PROBE = "/network-proof/probe"
LAB_ADDRESS_SPACE = IPv4Network("10.0.0.0/8")


def binding(manifest, outputs):
    name = manifest["run"]
    group = rg_scope(manifest).lower()
    prefix = group + "/providers/"
    storage_name = f"eg{name[3:]}net"
    expected = {
        "gateway_id": prefix + f"microsoft.apimanagement/service/{name}-network-apim",
        "gateway_host": f"{name}-network-apim.azure-api.net",
        "gateway_endpoint_id": prefix + f"microsoft.network/privateendpoints/{name}-gateway-private",
        "storage_id": prefix + f"microsoft.storage/storageaccounts/{storage_name}",
        "storage_endpoint_id": prefix + f"microsoft.network/privateendpoints/{name}-storage-private",
        "storage_host": f"{storage_name}.blob.core.windows.net",
        "integration_id": prefix + f"microsoft.network/virtualnetworks/{name}-network/subnets/apim-integration",
        "client_subnet_id": prefix + f"microsoft.network/virtualnetworks/{name}-network/subnets/private-test-clients",
        "probe_path": SCOPED_PROBE,
    }
    require(outputs["private_only"] is True and all(outputs[key].lower() == value for key, value in expected.items()),
            "proof outputs do not identify the private-only route and storage for this run")
    addresses = [IPv4Address(outputs[key]) for key in ("gateway_private_ip", "storage_private_ip")]
    require(len(set(addresses)) == len(addresses) and all(ip in LAB_ADDRESS_SPACE for ip in addresses),
            "expected two distinct lab private IPv4 endpoints")
    return expected | {"gateway_private_ip": str(addresses[0]), "storage_private_ip": str(addresses[1])}


def arm_resource(manifest, resource, version):
    row = call("rest", "--method", "get", "--url", f"{ARM}{resource}?api-version={version}",
               "--subscription", manifest["subscription_id"])
    require(row["id"].lower() == resource, "ARM response crossed the run resource boundary")
    return row


def control(manifest, target):
    verify_account(manifest, call("account", "show", "--subscription", manifest["subscription_id"]))
    gateway = arm_resource(manifest, target["gateway_id"], "2024-05-01")
    properties = gateway["properties"]
    require(gateway["sku"]["name"] == "StandardV2" and gateway["sku"]["capacity"] == 1
            and gateway["tags"] == run_tags(manifest)
            and gateway["location"].replace(" ", "").lower() == manifest["region"]
            and properties["provisioningState"] == "Succeeded" and properties["publicNetworkAccess"] == "Disabled"
            and properties["virtualNetworkType"] == "External"
            and properties["virtualNetworkConfiguration"]["subnetResourceId"].lower() == target["integration_id"],
            "Azure has not verified the leased private Standard v2 gateway and outbound integration")

    storage = arm_resource(manifest, target["storage_id"], "2023-05-01")
    props = storage["properties"]
    require(storage["tags"] == run_tags(manifest) and props["publicNetworkAccess"] == "Disabled"
            and props["allowBlobPublicAccess"] is False and props["allowSharedKeyAccess"] is False,
            "synthetic storage backend must be private and use Entra authentication")

    for key, subresource in (("gateway", "gateway"), ("storage", "blob")):
        endpoint = arm_resource(manifest, target[f"{key}_endpoint_id"], "2024-05-01")
        connections = endpoint["properties"]["privateLinkServiceConnections"]
        require(endpoint["tags"] == run_tags(manifest) and len(connections) == 1, f"{key} endpoint has unexpected scope")
        link = connections[0]["properties"]
        require(link["privateLinkServiceId"].lower() == target[f"{key}_id"]
                and [value.lower() for value in link["groupIds"]] == [subresource]
                and link["privateLinkServiceConnectionState"]["status"] == "Approved",
                f"{key} private endpoint has not been approved for the expected group")
    return {"sku": "StandardV2", "capacity": 1, "private_gateway": True, "private_backend": True,
            "approved_private_endpoints": 2}


def resolve(host):
    return {entry[4][0] for entry in socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)}


def request(host, path, address=None, *, headers=()):
    connect = ["--resolve", f"{host}:443:{address}"] if address is not None else []
    header_arguments = [argument for name, value in headers for argument in ("--header", f"{name}: {value}")]
    process = subprocess.run(
        ["curl", "--silent", "--show-error", "--proto", "=https", "--noproxy", "*", "--http1.1",
         "--max-time", "20", "--max-filesize", "16384", "--include", *connect, *header_arguments,
         f"https://{host}{path}"],
        check=True, capture_output=True, timeout=25,
    )
    head, separator, body = process.stdout.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").splitlines()
    require(separator and lines[0].startswith("HTTP/1.1 "), "unrecognized HTTPS response")
    headers = dict(line.lower().split(":", 1) for line in lines[1:] if ":" in line)
    return int(lines[0].split()[1]), headers, body


def synthetic_response(status, headers, body):
    require(status == 200 and len(body) <= 16384 and b"<!DOCTYPE" not in body.upper(),
            "private HTTPS request did not return the expected small synthetic response")
    result = ET.fromstring(body)
    require(result.tag == "EnumerationResults" and result.get("ContainerName") == "synthetic"
            and result.find("Blobs") is not None and not list(result.find("Blobs")),
            "private storage response does not identify the empty test container")
    return {"status": status, "empty_synthetic_container": True,
            "gateway_request": guid(headers["x-network-proof-request"].strip())}


def private(target):
    addresses = {}
    for key in ("gateway", "storage"):
        host, expected = target[f"{key}_host"], target[f"{key}_private_ip"]
        require(resolve(host) == {expected}, f"{key} DNS did not return the expected private endpoint")
        addresses[key] = expected
    result = synthetic_response(*request(target["gateway_host"], target["probe_path"], addresses["gateway"]))
    return result | {"gateway_dns": addresses["gateway"], "storage_dns": addresses["storage"]}


def serial_receipt(log, manifest, target, expected, started):
    # Azure CLI can render boot-log bytes as a single escaped Python literal in TSV output.
    raw = log.strip()
    if len(raw) > 2_000_000:
        raise ValueError("Azure boot diagnostics exceeded the serial log limit")
    if raw.startswith(("b'", 'b"')):
        try:
            decoded = ast.literal_eval(raw)
        except (ValueError, SyntaxError) as error:
            raise ValueError("Azure CLI returned a malformed boot diagnostics byte literal") from error
        if not isinstance(decoded, bytes):
            raise ValueError("Azure CLI boot diagnostics did not contain a byte string")
        log = decoded.decode("utf-8", errors="replace")
    rows = [line.removeprefix("NETWORK_PROOF_V1 ") for line in log.splitlines()
            if line.startswith("NETWORK_PROOF_V1 ")]
    if not rows:
        return None
    require(len(rows) == 1 and len(rows[0]) <= 2048, "invalid or repeated VM probe receipts")
    receipt = json.loads(rows[0])
    logged = timestamp(receipt["utc"])
    require(receipt["run"] == manifest["run"] and receipt["nonce"] == expected["nonce"]
            and timestamp(started) <= logged <= min(timestamp(manifest["expires_at"]), utc() + timedelta(seconds=30)),
            "VM receipt does not match the current run, nonce and lease")
    require("observed" in receipt, "private VM reported a failed probe")
    observed = receipt["observed"]
    require(observed["status"] == 200 and observed["empty_synthetic_container"] is True
            and observed["gateway_dns"] == target["gateway_private_ip"]
            and observed["storage_dns"] == target["storage_private_ip"], "VM probe did not prove the isolated route")
    guid(observed["gateway_request"])
    return observed


def private_vm(manifest, target, directory, attempts):
    name = manifest["run"] + "-network-client"
    group = rg_scope(manifest).lower()
    subscription = manifest["subscription_id"]
    expected = read(directory / "network-client.inputs.json")["runner"]
    started = read(directory / "network-client.started.json")["utc"]
    applied = read(directory / "network-client.applied.json")
    require(applied["stage"] == "network-client", "missing reviewed VM stage")
    verify_account(manifest, call("account", "show", "--subscription", subscription))

    def inspect(identifier, version):
        row = call("rest", "--method", "get", "--url", f"{ARM}{identifier}?api-version={version}",
                   "--subscription", subscription)
        require(row["id"].lower() == identifier and row["tags"] == run_tags(manifest)
                and row["location"].replace(" ", "").lower() == manifest["region"],
                "private VM or NIC readback crossed its run boundary")
        return row

    vm_id = group + f"/providers/microsoft.compute/virtualmachines/{name}"
    nic_id = group + f"/providers/microsoft.network/networkinterfaces/{name}"
    nsg_id = group + f"/providers/microsoft.network/networksecuritygroups/{name}"
    vm = inspect(vm_id, "2024-07-01")
    props = vm["properties"]
    boot = props["diagnosticsProfile"]["bootDiagnostics"]
    image = props["storageProfile"]["imageReference"]
    size = network_vm_size(expected)
    require(props["hardwareProfile"]["vmSize"] == size and props["provisioningState"] == "Succeeded"
            and (size != ALTERNATE_NETWORK_VM or props["storageProfile"].get("diskControllerType") == "NVMe")
            and [row["id"].lower() for row in props["networkProfile"]["networkInterfaces"]] == [nic_id]
            and not vm.get("identity") and boot["enabled"] is True and not boot.get("storageUri")
            and image["publisher"].lower() == "canonical" and image["offer"] == "ubuntu-24_04-lts"
            and image["sku"] == "server" and image["version"] == expected["image_version"],
            "unexpected VM size, image, identity, NIC or diagnostics")
    nic = inspect(nic_id, "2024-05-01")["properties"]
    configurations = nic["ipConfigurations"]
    require(len(configurations) == 1 and nic["networkSecurityGroup"]["id"].lower() == nsg_id
            and configurations[0]["properties"]["subnet"]["id"].lower() == target["client_subnet_id"]
            and not configurations[0]["properties"].get("publicIPAddress"),
            "private client does not have the isolated NIC and NSG")
    rules = inspect(nsg_id, "2024-05-01")["properties"]["securityRules"]
    fields = ("direction", "access", "protocol", "destinationPortRange", "destinationAddressPrefix", "priority")
    actual = {rule["name"]: tuple(rule["properties"][key] for key in fields) for rule in rules}
    require(len(rules) == 3 and actual == {
        "deny-inbound": ("Inbound", "Deny", "*", "*", "*", 100),
        "allow-private-gateway": ("Outbound", "Allow", "Tcp", "443", target["gateway_private_ip"], 100),
        "deny-other-outbound": ("Outbound", "Deny", "*", "*", "*", 400),
    }, "private client NSG differs from the isolated probe policy")
    for attempt in range(attempts):
        try:
            log = command("az", "vm", "boot-diagnostics", "get-boot-log", "--name", name, "--resource-group",
                          "rg-" + manifest["run"], "--subscription", subscription, "--only-show-errors",
                          "--output", "tsv", timeout=25)
        except ValueError:
            log = ""
        result = serial_receipt(log, manifest, target, expected, started)
        if result is not None:
            return result | {"guest_vm_id": vm_id, "transport": "azure_boot_diagnostics"}
        if attempt + 1 < attempts:
            require(utc() < timestamp(manifest["expires_at"]), "VM proof lease expired before log arrived")
            time.sleep(15)
    raise ValueError("no private VM receipt appeared in Azure Boot Diagnostics")


def public(target):
    outside = resolve(target["gateway_host"])
    require(outside and all(IPv4Address(ip).is_global for ip in outside),
            "public test host did not resolve a public gateway address")
    status, _, body = request(target["gateway_host"], target["probe_path"])
    message = body.decode("utf-8", errors="replace").lower()
    require(status == 403 and "public network access" in message and "disabled" in message,
            "did not observe a public-network-disabled rejection")
    return {"status": status, "public_dns": sorted(outside), "public_network_denial": True}


def reconcile(manifest, output_hash, target, receipts):
    results = {}
    expires = timestamp(manifest["expires_at"])
    for lane in ("control", "private", "public"):
        row = receipts[lane]
        require(row["run"] == manifest["run"] and row["plane"] == lane and row["bindings_sha256"] == output_hash
                and timestamp(row["utc"]) <= expires, f"{lane} receipt does not belong to the same leased snapshot")
        results[lane] = row["observed"]
    evidence = results["control"]
    require(evidence == {"sku": "StandardV2", "capacity": 1, "private_gateway": True, "private_backend": True,
                        "approved_private_endpoints": 2}, "control-plane private networking checks are incomplete")
    inside = results["private"]
    require(inside["status"] == 200 and inside["empty_synthetic_container"] is True
            and inside["gateway_dns"] == target["gateway_private_ip"]
            and inside["storage_dns"] == target["storage_private_ip"], "private HTTPS/backend proof is incomplete")
    guid(inside["gateway_request"])
    outside = results["public"]
    require(outside["status"] == 403 and outside["public_network_denial"] is True and outside["public_dns"]
            and all(IPv4Address(ip).is_global for ip in outside["public_dns"]), "public network denial is incomplete")
    return results


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plane", choices=["control", "private", "private-vm", "public", "verify"])
    parser.add_argument("--run", required=True)
    parser.add_argument("--outputs", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--receipts", type=Path, help="directory containing control.json, private.json and public.json")
    parser.add_argument("--json", action="store_true", help="print the private receipt reference")
    parser.add_argument("--attempts", type=int, choices=range(1, 21), default=12, metavar="1..20")
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"eg-[0-9a-f]{12}", args.run), "invalid disposable lab run ID")
        directory = RUNS / args.run
        manifest = read(directory / "binding.json")
        require(manifest["run"] == args.run, "run binding alias differs")
        federation_boundary(manifest)
        raw = args.outputs.read_bytes()
        output_hash = sha256(raw).hexdigest()
        target = binding(manifest, json.loads(raw))
        if args.plane == "verify":
            require(args.receipts is not None, "verification requires the three saved receipts")
            receipts = {name: read(args.receipts / f"{name}.json") for name in ("control", "private", "public")}
            result = reconcile(manifest, output_hash, target, receipts)
        else:
            require(not (directory / "cleanup.json").exists() and utc() < timestamp(manifest["expires_at"]),
                    "network run has expired or was cleaned up")
            result = {"control": lambda: control(manifest, target), "private": lambda: private(target),
                      "private-vm": lambda: private_vm(manifest, target, directory, args.attempts),
                      "public": lambda: public(target)}[args.plane]()
        checkpoint_once(args.out, {"run": args.run, "utc": utc().isoformat(), "plane": "private" if args.plane == "private-vm" else args.plane,
                              "bindings_sha256": output_hash, "observed": result})
        if args.json:
            print(json.dumps({"run": args.run, "receipt": str(args.out)}))
    except ReadFailure as error:
        parser.exit(2, f"Azure network inspection stopped: {error.state}\n")
    except (KeyError, OSError, ValueError, TypeError, AttributeError, ET.ParseError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Network verification stopped: {error}\n")


if __name__ == "__main__":
    main()
