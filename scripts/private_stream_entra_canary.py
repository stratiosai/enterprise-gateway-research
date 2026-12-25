"""Toggle one Entra HTTPS egress canary on the leased private APIM subnet."""

import argparse
from ipaddress import ip_network
import json
from pathlib import Path
import re

from protected_stage import EDGE_PROFILE, EDGE_TRANSPORT_STAGE, cost_check, federation_boundary
from scenario import RUNS, az, checkpoint_once, command, rg_scope, run_lock, run_tags, utc, verify_account
from verify_sse_path import load_private

RULE = "lab-stream-entra-https-canary"
PRIORITY = 120
NETWORK_VERSION = "2024-05-01"


def canary_rule(source):
    return {"priority": PRIORITY, "direction": "Outbound", "access": "Allow", "protocol": "Tcp",
            "sourceAddressPrefix": source, "sourcePortRange": "*",
            "destinationAddressPrefix": "AzureActiveDirectory", "destinationPortRange": "443"}


def inspect(manifest, *, fetch=az):
    scope, run = rg_scope(manifest), manifest["run"]
    gateway = f"{scope}/providers/Microsoft.ApiManagement/service/{run}-network-apim"
    subnet = f"{scope}/providers/Microsoft.Network/virtualNetworks/{run}-network/subnets/apim-integration"
    nsg = f"{scope}/providers/Microsoft.Network/networkSecurityGroups/{run}-apim-outbound"

    def get(resource_id, api_version):
        resource = fetch(manifest, "resource", "show", "--ids", resource_id, "--api-version", api_version)
        if resource["id"].lower() != resource_id.lower():
            raise ValueError("ARM returned a different canary resource")
        return resource

    apim = get(gateway, "2024-05-01")
    config = apim["properties"]
    network = get(subnet, NETWORK_VERSION)["properties"]
    security_group = get(nsg, NETWORK_VERSION)
    tags = run_tags(manifest)
    if (any(apim["tags"].get(key) != value or security_group["tags"].get(key) != value for key, value in tags.items())
            or apim["sku"]["name"] != "StandardV2" or apim["sku"]["capacity"] != 1
            or config["publicNetworkAccess"] != "Disabled" or config["provisioningState"] != "Succeeded"
            or config["virtualNetworkConfiguration"]["subnetResourceId"].lower() != subnet.lower()
            or network["networkSecurityGroup"]["id"].lower() != nsg.lower()):
        raise ValueError("APIM and its outbound NSG do not match the closed private lab")
    source_network = ip_network(network["addressPrefix"], strict=True)
    if source_network.version != 4 or source_network.prefixlen != 27 or not source_network.is_private:
        raise ValueError("the integration subnet differs from the reviewed private IPv4 /27")
    source = str(source_network)
    outbound = [row for row in security_group["properties"]["securityRules"] if row["properties"]["direction"] == "Outbound"]
    expected_names = {"allow-key-vault", "allow-private-endpoints", "deny-internet"}
    names = {row["name"] for row in outbound}
    if len(names) != len(outbound) or names - {RULE} != expected_names:
        raise ValueError("the leased outbound NSG differs from the three-rule baseline")
    deny = next(row["properties"] for row in outbound if row["name"] == "deny-internet")
    expected_deny = {"priority": 400, "access": "Deny", "destinationAddressPrefix": "Internet",
                     "protocol": "*", "sourceAddressPrefix": "*", "sourcePortRange": "*", "destinationPortRange": "*"}
    if any(deny.get(key) != value for key, value in expected_deny.items()):
        raise ValueError("the existing Internet deny rule must remain effective")
    if any(row["properties"]["priority"] == PRIORITY and row["name"] != RULE
           for row in security_group["properties"]["securityRules"]):
        raise ValueError("the canary priority is already in use")
    rule_id = f"{nsg}/securityRules/{RULE}"
    existing = next((row for row in outbound if row["name"] == RULE), None)
    if existing and (existing["id"].lower() != rule_id.lower()
                     or any(existing["properties"].get(key) != value for key, value in canary_rule(source).items())):
        raise ValueError("an existing canary rule differs from the exact approved rule")
    return {"run": run, "nsg_id": nsg, "rule_id": rule_id, "source": source, "enabled": existing is not None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("read", "enable", "rollback"))
    parser.add_argument("--run", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("use a bound disposable run alias")
    try:
        directory = RUNS / args.run
        with run_lock(directory):
            manifest, _ = load_private(directory / "binding.json")
            if (manifest["run"] != args.run or (directory / "cleanup.json").exists()
                    or not (directory / f"{EDGE_TRANSPORT_STAGE}.applied.json").is_file()
                    or args.out.exists() or args.out.is_symlink()):
                raise ValueError("use an active private transport lease and a new receipt path")
            federation_boundary(manifest)
            verify_account(manifest, az(manifest, "account", "show"))
            if args.action == "enable":
                cost_check(directory, manifest, EDGE_PROFILE)
            before = inspect(manifest)
            if args.action == "enable" and not before["enabled"]:
                az(manifest, "rest", "--method", "put", "--url",
                   f"https://management.azure.com{before['rule_id']}?api-version={NETWORK_VERSION}",
                   "--body", json.dumps({"properties": canary_rule(before["source"])}))
            if args.action == "rollback" and before["enabled"]:
                command("az", "resource", "delete", "--ids", before["rule_id"], "--api-version", NETWORK_VERSION,
                        "--subscription", manifest["subscription_id"], "--only-show-errors", timeout=90)
            after = inspect(manifest) if args.action != "read" else before
            expected = before["enabled"] if args.action == "read" else args.action == "enable"
            if after["enabled"] is not expected:
                raise ValueError("ARM has not converged to the requested canary state")
            checkpoint_once(args.out, {"action": args.action, "utc": utc().isoformat(), "before": before, "after": after})
        print(args.out)
    except (KeyError, OSError, ValueError, AttributeError, TypeError) as error:
        parser.exit(2, f"Private Entra egress canary stopped: {error}.\n")


if __name__ == "__main__":
    main()
