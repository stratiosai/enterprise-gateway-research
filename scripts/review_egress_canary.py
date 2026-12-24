"""Check a classic Azure Firewall Terraform plan for overlapping canary web allows."""
import argparse
from ipaddress import ip_address, ip_network
import os
from pathlib import Path

from agent_audit import load_private
from egress_inventory import FIREWALL, FQDN
from scenario import guid, write_once

APP = "azurerm_firewall_application_rule_collection"
NETWORK = "azurerm_firewall_network_rule_collection"


def resources(module):
    yield from module.get("resources", ())
    for child in module.get("child_modules", ()):
        yield from resources(child)


def has_unknown(value):
    if isinstance(value, dict):
        return any(has_unknown(child) for child in value.values())
    if isinstance(value, list):
        return any(has_unknown(child) for child in value)
    return value is True


def source_overlap(rule, canary, groups):
    addresses = list(rule.get("source_addresses") or ())
    for group in rule.get("source_ip_groups") or ():
        key = group.lower()
        if key not in groups:
            raise ValueError("resolve each referenced IP group in the reviewed plan")
        addresses.extend(groups[key])
    if not addresses:
        raise ValueError("a relevant rule is missing its source scope")
    for raw in addresses:
        if raw == "*":
            return True
        if "-" in raw:
            first, last = (ip_address(value.strip()) for value in raw.split("-", 1))
            if first.version != last.version or first > last:
                raise ValueError("invalid source address range")
            if first.version == 4 and first <= canary.broadcast_address and last >= canary.network_address:
                return True
        else:
            subnet = ip_network(raw)
            if subnet.version == 4 and subnet.overlaps(canary):
                return True
    return False


def web_ports(rule):
    protocols = {value.lower() for value in rule["protocols"]}
    if not protocols.intersection({"tcp", "any"}):
        return False
    for port in rule["destination_ports"]:
        if port == "*":
            return True
        start, _, end = port.partition("-")
        minimum, maximum = int(start), int(end or start)
        if not 0 <= minimum <= maximum <= 65535:
            raise ValueError("invalid network destination port range")
        if any(minimum <= web <= maximum for web in (80, 443)):
            return True
    return False


def application_targets(rule):
    if not rule.get("protocol"):
        return None
    protocols = {(row["type"].lower(), row["port"]) for row in rule["protocol"]}
    if all(kind == "mssql" for kind, _ in protocols):
        return set()
    if rule.get("fqdn_tags") or not rule.get("target_fqdns"):
        return None
    targets = {value.lower() for value in rule["target_fqdns"]}
    if (any(not FQDN.fullmatch(host) for host in targets)
            or not protocols <= {("http", 80), ("https", 443)}):
        return None
    return {(host, kind, port) for host in targets for kind, port in protocols}


def inspect(plan, firewall_id, canary_cidr, collection_address):
    match = FIREWALL.fullmatch(firewall_id.lower())
    canary = ip_network(canary_cidr)
    if not match or canary.version != 4 or canary.prefixlen < 16:
        raise ValueError("bind one classic firewall ARM ID and a canonical IPv4 workload subnet")
    guid(match[1])
    rows = [row for row in resources(plan["planned_values"]["root_module"]) if row["mode"] == "managed"]
    unknown = {row["address"]: row["change"].get("after_unknown", {}) for row in plan.get("resource_changes", ())}
    firewalls = [row for row in rows if row["type"] == "azurerm_firewall"
                 and (row["values"].get("id") or "").lower() == firewall_id.lower()]
    if (len(firewalls) != 1 or firewalls[0]["values"].get("firewall_policy_id")
            or unknown.get(firewalls[0]["address"], {}).get("firewall_policy_id")):
        raise ValueError("the plan must manage the exact existing firewall without a Firewall Policy")
    firewall = firewalls[0]
    name, group = (firewall["values"][key].lower() for key in ("name", "resource_group_name"))
    groups = {row["values"]["id"].lower(): row["values"]["cidrs"] for row in rows
              if row["type"] == "azurerm_ip_group" and row["values"].get("id") and row["values"].get("cidrs")}
    relevant = []
    findings = []
    for row in rows:
        if row["type"] not in {APP, NETWORK}:
            continue
        values = row["values"]
        if not values.get("azure_firewall_name") or not values.get("resource_group_name"):
            raise ValueError("a firewall collection has an unresolved target")
        if (values["azure_firewall_name"].lower(), values["resource_group_name"].lower()) != (name, group):
            continue
        if (values.get("id") and not values["id"].lower().startswith(firewall_id.lower() + "/")
                or any(has_unknown(unknown.get(row["address"], {}).get(field)) for field in ("rule", "action"))):
            raise ValueError("cannot review groups or rules that cross scope or remain unknown at plan time")
        relevant.append(row)

    candidates = [row["values"] for row in relevant if row["address"] == collection_address and row["type"] == APP]
    if len(candidates) != 1 or candidates[0]["action"] != "Allow" or not candidates[0]["rule"]:
        raise ValueError("the proposed exact canary application collection is absent")
    expected = set()
    reviewed_rules = []
    for rule in candidates[0]["rule"]:
        targets = application_targets(rule)
        if rule.get("source_addresses") != [str(canary)] or rule.get("source_ip_groups") or not targets:
            raise ValueError("canary collection must contain exact approved web targets for this subnet only")
        expected.update(targets)
        reviewed_rules.extend({"rule": rule["name"], "target": host, "protocol": protocol, "port": port}
                              for host, protocol, port in sorted(targets))

    for row in relevant:
        values = row["values"]
        if row["address"] == collection_address or values["action"] != "Allow":
            continue
        for rule in values["rule"]:
            if not source_overlap(rule, canary, groups):
                continue
            if row["type"] == NETWORK and web_ports(rule):
                findings.append({"collection": row["address"], "rule": rule["name"], "reason": "network_web_allow"})
            if row["type"] == APP:
                targets = application_targets(rule)
                if targets is None or not targets <= expected:
                    findings.append({"collection": row["address"], "rule": rule["name"], "reason": "other_app_allow"})
    return {"state": "overlapping_allow_rules" if findings else "plan_has_no_overlapping_web_allow",
            "findings": findings, "firewall_id": firewall_id, "canary_cidr": str(canary),
            "reviewed_targets": len(expected), "reviewed_collection_name": candidates[0]["name"],
            "reviewed_web_rules": reviewed_rules,
            "live_rule_inventory_and_replay_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--firewall-id", required=True)
    parser.add_argument("--canary-cidr", required=True)
    parser.add_argument("--collection-address", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        plan, digest = load_private(args.plan)
        receipt = inspect(plan, args.firewall_id, args.canary_cidr, args.collection_address) | {"plan_sha256": digest}
        write_once(args.out, receipt)
        print(f"{receipt['state']} ({len(receipt['findings'])} findings) saved to {args.out}")
        return 2 if receipt["findings"] else 0
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Egress plan review stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
