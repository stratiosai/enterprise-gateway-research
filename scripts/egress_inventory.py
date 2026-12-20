"""Collect scoped Azure Firewall dependency observations for a reviewed egress change."""
import argparse
from datetime import timedelta
from ipaddress import IPv4Network, ip_address
import os
from pathlib import Path
import re

from agent_audit import load_private
from lab_cost import timestamp
from scenario import guid, utc, verify_account, write_once
from tenant_preflight import ReadFailure, WORKSPACE, call

FIREWALL = re.compile(r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[a-z0-9_.()-]{1,90}"
                      r"/providers/microsoft\.network/azurefirewalls/[a-z0-9_.()-]{1,90}")
FQDN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
                  r"[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?")
MAX_GROUPS = 500


def scope(config, now):
    start, end = (timestamp(config[key]) for key in ("start", "end"))
    if not (timedelta(0) < end - start <= timedelta(days=7)
            and now - timedelta(days=29) <= start < end <= now):
        raise ValueError("provide a bounded historical collection within the last 29 days")
    resources = {}
    for label, pattern in (("firewall", FIREWALL), ("workspace", WORKSPACE)):
        resource = config[label + "_id"].lower()
        match = pattern.fullmatch(resource)
        if not match:
            raise ValueError(f"invalid approved {label} resource ID")
        resources[label] = {"id": resource, "subscription_id": guid(match[1])}
    sources = config["sources"]
    if not 1 <= len(sources) <= 12:
        raise ValueError("select one to twelve named workload subnets")
    networks = {}
    for label, value in sources.items():
        network = IPv4Network(value)
        if (not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", label) or network.prefixlen < 16
                or any(network.overlaps(other) for other in networks.values())):
            raise ValueError("provide exact nonoverlapping IPv4 source subnets")
        networks[label] = network
    return start, end, resources, networks


def kql(kind, firewall, networks, start, end):
    table, field = {"application": ("AZFWApplicationRule", "Fqdn"),
                    "network": ("AZFWNetworkRule", "DestinationIp")}[kind]
    aliases = ", ".join(f"ipv4_is_in_range(SourceIp, '{network}'), '{label}'"
                        for label, network in networks.items())
    return f""" {table}
| where TimeGenerated >= datetime({start.isoformat()}) and TimeGenerated < datetime({end.isoformat()})
| where _ResourceId =~ '{firewall}'
| extend source = case({aliases}, '')
| where isnotempty(source)
| summarize events=count(), first_utc=min(TimeGenerated), last_utc=max(TimeGenerated)
    by source, target=tolower(tostring({field})), port=DestinationPort, protocol=tolower(Protocol), action=tolower(Action),
        collection=tostring(RuleCollection), rule=tostring(Rule)
| take {MAX_GROUPS + 1}
""".strip()


def destination_key(kind, row, sources):
    protocol, action = row["protocol"], row["action"]
    port = row["port"]
    allowed_protocols = {"http", "https", "mssql"} if kind == "application" else {"tcp", "udp", "icmp"}
    if (row["source"] not in sources or action not in {"allow", "deny"} or protocol not in allowed_protocols
            or (port is not None and (type(port) is not int or not 0 <= port <= 65535))):
        raise ValueError("unexpected firewall observation")
    target = row["target"].lower().removesuffix(".")
    if target:
        if kind == "network":
            target = str(ip_address(target))
        elif not FQDN.fullmatch(target):
            raise ValueError("application observation must contain an exact hostname")
    collection, rule = (row[key] for key in ("collection", "rule"))
    if any(not re.fullmatch(r"[A-Za-z0-9_.-]{0,100}", name) for name in (collection, rule)):
        raise ValueError("firewall rule identifiers are outside the supported inventory format")
    return row["source"], kind, target, protocol, port, action, collection, rule


def summarize(aggregates, sources, start, end):
    observations = {}
    for kind, rows in aggregates.items():
        if not isinstance(rows, list) or len(rows) > MAX_GROUPS:
            raise ValueError("firewall result exceeded the group limit, narrow its source or time range")
        for row in rows:
            key = destination_key(kind, row, sources)
            first, last = (timestamp(row[field]) for field in ("first_utc", "last_utc"))
            if (key in observations or type(row["events"]) is not int or row["events"] <= 0
                    or not start <= first <= last < end):
                raise ValueError("firewall aggregate is duplicated or outside the scoped window")
            source, _, target, protocol, port, action, collection, rule = key
            observations[key] = {"source": source, "layer": kind, "target": target or None, "protocol": protocol,
                                 "port": port, "action": action, "collection": collection or None, "rule": rule or None,
                                 "events": row["events"],
                                 "first_utc": first.isoformat(), "last_utc": last.isoformat(),
                                 "exact_hostname_observed": kind == "application" and bool(target)}
    return sorted(observations.values(), key=lambda row: (
        row["source"], row["layer"], row["target"] or "", row["protocol"], row["port"] or 0, row["action"],
        row["collection"] or "", row["rule"] or ""))


def collect(config, now, query=call):
    start, end, resources, networks = scope(config, now)
    tenant = guid(config["tenant_id"])
    for subscription in sorted({row["subscription_id"] for row in resources.values()}):
        verify_account({"tenant_id": tenant, "subscription_id": subscription},
                       query("account", "show", "--subscription", subscription))
    workspace = resources["workspace"]
    subscription = workspace["subscription_id"]
    metadata = query("resource", "show", "--ids", workspace["id"], "--subscription", subscription)
    if metadata["id"].lower() != workspace["id"]:
        raise ValueError("workspace response crossed the approved boundary")
    workspace_guid = guid(metadata["properties"]["customerId"])
    aggregates = {}
    for kind in ("application", "network"):
        statement = kql(kind, resources["firewall"]["id"], networks, start, end)
        aggregates[kind] = query("monitor", "log-analytics", "query", "--subscription", subscription,
                                 "-w", workspace_guid, "--analytics-query", statement, "--timespan", "P30D")
    observations = summarize(aggregates, networks, start, end)
    return {"start": start.isoformat(), "end": end.isoformat(), "collected_utc": now.isoformat(),
            "firewall": resources["firewall"]["id"], "workspace": workspace["id"],
            "state": "observations_collected" if observations else "no_matching_observations",
            "observations": observations, "owner_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binding", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        config, digest = load_private(args.binding)
        report = collect(config, utc()) | {"binding_sha256": digest}
        write_once(args.out, report)
        print(args.out)
    except ReadFailure as error:
        parser.exit(2, f"Firewall inventory stopped ({error.state}).\n")
    except (KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Firewall inventory stopped: {error}\n")


if __name__ == "__main__":
    main()
