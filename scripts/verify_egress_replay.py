"""Verify a reviewed Azure Firewall baseline, canary and rollback evidence packet offline."""

import argparse
from datetime import timedelta
from hashlib import sha256
from ipaddress import IPv4Address, IPv4Network
import os
from pathlib import Path
import re

from egress_inventory import FIREWALL, FQDN
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import guid, utc, write_once
from tenant_preflight import WORKSPACE

PHASES = ("baseline", "canary", "rollback")
REQUIRED_DEPENDENCIES = {"dns", "identity", "certificate", "telemetry", "model"}
DEPENDENCIES = REQUIRED_DEPENDENCIES | {"vendor", "key-vault", "excluded-test"}
ALIAS = re.compile(r"[a-z][a-z0-9-]{0,39}")
DIGEST = re.compile(r"[a-f0-9]{64}")
PRIVATE_ENDPOINT = re.compile(r"/subscriptions/[a-f0-9-]{36}/resourcegroups/[^/]+"
                              r"/providers/microsoft\.network/privateendpoints/[^/]+")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def review_binding(binding, review, review_digest):
    firewall = binding["firewall_id"].lower()
    workspace = binding["workspace_id"].lower()
    need(FIREWALL.fullmatch(firewall) and WORKSPACE.fullmatch(workspace), "invalid firewall or workspace")
    networks = {source: IPv4Network(cidr) for source, cidr in binding["sources"].items()}
    need(set(networks) == {"canary", "control"} and all(network.prefixlen >= 16 for network in networks.values())
         and not networks["canary"].overlaps(networks["control"]), "bind distinct canary and control subnets")
    need(review_digest == binding["plan_review_sha256"]
         and review["firewall_id"].lower() == firewall and review["canary_cidr"] == str(networks["canary"])
         and review["state"] == "plan_has_no_overlapping_web_allow" and review["findings"] == [],
         "pass the exact successful plan review for the approved firewall and subnet")
    revisions = binding["revisions"]
    need(set(revisions) == {"baseline", "canary"} and all(DIGEST.fullmatch(value) for value in revisions.values())
         and revisions["baseline"] != revisions["canary"], "bind two distinct reviewed revision digests")
    cases = binding["cases"]
    need(3 <= len(cases) <= 48, "provide a bounded set of reviewed cases")
    reviewed_allows = {(rule["rule"], rule["target"], rule["protocol"], rule["port"])
                       for rule in review["reviewed_web_rules"]}
    reviewed_allow_observed = False
    for alias, case in cases.items():
        need(ALIAS.fullmatch(alias) and case["source"] in networks and case["dependency"] in DEPENDENCIES
             and isinstance(case["owner"], str) and bool(case["owner"].strip()), "case needs an owner and exact source")
        paths = case["paths"]
        need(set(paths) == {"baseline", "canary"}, "bind a baseline and canary witness for each case")
        need(case["source"] != "control" or paths["baseline"] == paths["canary"],
             "control cases must retain their baseline rule")
        need(case["dependency"] != "excluded-test" or (
            case["source"] == "canary" and paths["baseline"]["kind"] in {"application", "network"}
            and paths["canary"]["kind"] in {"application", "network"} and "test_locator" in case
        ), "the denied case needs a reviewed synthetic target on the canary subnet")
        locator = case["locator"]
        need(FQDN.fullmatch(locator) or str(IPv4Address(locator)) == locator, "invalid service probe destination")
        if case["dependency"] == "excluded-test":
            need(case["test_locator"] == locator and FQDN.fullmatch(locator),
                 "use the same owner-approved synthetic hostname throughout the replay")
        for phase, path in paths.items():
            denied = phase == "canary" and case["dependency"] == "excluded-test"
            need(type(path["port"]) is int and 1 <= path["port"] <= 65535, "invalid expected destination port")
            kind, target = path["kind"], path["target"]
            if kind == "application":
                need(path["protocol"] in {"http", "https"} and target == locator and FQDN.fullmatch(target),
                     "application rule evidence requires the exact service hostname")
            else:
                need(str(IPv4Address(target)) == target and path["protocol"] in {"tcp", "udp"},
                     "network and Private Link paths require an exact IPv4 peer")
            if kind == "private-link":
                need(PRIVATE_ENDPOINT.fullmatch(path["endpoint_id"].lower()) and FQDN.fullmatch(locator),
                     "bind the exact private endpoint and its service DNS name")
            else:
                need(kind in {"application", "network"} and isinstance(path["collection"], str)
                     and isinstance(path["rule"], str) and (denied or (path["collection"] and path["rule"])),
                     "bind firewall rule identifiers for allowed flows")
            if (phase == "canary" and case["source"] == "canary" and not denied and kind == "application"
                    and path["collection"] == review["reviewed_collection_name"]):
                need((path["rule"], target, path["protocol"], path["port"]) in reviewed_allows,
                     "canary flow is outside the reviewed application's exact rules")
                reviewed_allow_observed = True
    canary = [case["dependency"] for case in cases.values() if case["source"] == "canary"]
    need(REQUIRED_DEPENDENCIES <= set(canary) and canary.count("excluded-test") == 1
         and any(case["source"] == "control" for case in cases.values()),
         "rehearse all required canary dependencies, one synthetic exclusion and a baseline control")
    need(reviewed_allow_observed, "prove an application allow on the reviewed canary collection")
    return firewall, workspace, networks


def check_witness(path, service, witness, firewall, workspace, start, end, denied):
    need(witness["kind"] == path["kind"] and witness["target"] == path["target"]
         and witness["protocol"] == path["protocol"] and witness["port"] == path["port"]
         and witness["source_ip"] == service["source_ip"] and service["destination_port"] == path["port"]
         and (path["kind"] == "application" or service["destination_ip"] == path["target"])
         and start <= timestamp(witness["utc"]) <= end,
         "witness differs from the exact probe window or flow")
    if path["kind"] == "private-link":
        need(witness["endpoint_id"].lower() == path["endpoint_id"].lower()
             and witness["connection_state"] == "Approved" and witness["resolved_ip"] == path["target"]
             and witness["resolved_name"] == service["locator"] and witness["reached_peer"] == path["target"],
             "Private Link requires approved endpoint, DNS and actual peer evidence")
    else:
        need(witness["firewall_id"].lower() == firewall and witness["workspace_id"].lower() == workspace
             and witness["source_port"] == service["source_port"] and type(service["source_port"]) is int
             and 1 <= service["source_port"] <= 65535 and type(witness["matching_rows"]) is int
             and witness["matching_rows"] == 1
             and witness["action"] == ("deny" if denied else "allow")
             and (witness["collection"], witness["rule"]) == (path["collection"], path["rule"]),
             "firewall decision must match the exact source socket and reviewed rule")
        need(not denied or (bool(witness["rule"]) or witness.get("action_reason") == "Default Action"),
             "a denied probe requires an explicit rule or firewall default-action evidence")


def verify(binding, binding_digest, packet, review, review_digest, now):
    firewall, workspace, networks = review_binding(binding, review, review_digest)
    need(re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"]) and packet["run"] == binding["run"]
         and guid(packet["tenant_id"]) == guid(binding["tenant_id"])
         and packet["binding_sha256"] == binding_digest and packet["source_mode"] in {"fixture", "owner_projection"},
         "packet is outside the approved tenant, run or binding")
    phases = packet["phases"]
    need(tuple(phase["name"] for phase in phases) == PHASES, "provide baseline, canary and rollback in order")
    prior_end = None
    references = set()
    revisions = binding["revisions"]
    all_counts = {}

    def reference(value):
        need(isinstance(value, str) and bool(value.strip()) and value not in references,
             "original evidence references must be distinct")
        references.add(value)

    for phase in phases:
        name = phase["name"]
        reviewed_phase = "canary" if name == "canary" else "baseline"
        applied, start, end = (timestamp(phase[key]) for key in ("effective_utc", "starts_utc", "ends_utc"))
        reference(phase["effective_ref"])
        need(phase["effective_sha256"] == revisions[reviewed_phase]
             and (prior_end is None or prior_end < applied) and applied <= start < end <= now
             and end - applied <= timedelta(hours=4),
             "phase evidence must follow an exact reviewed apply or restoration readback")
        prior_end = end
        rows = phase["observations"]
        by_case = {row["case"]: row for row in rows}
        need(len(rows) == len(by_case) and by_case.keys() == binding["cases"].keys(),
             "each phase needs exactly one observation for every reviewed case")
        for alias, case in binding["cases"].items():
            row = by_case[alias]
            service, witness = row["service"], row["witness"]
            for record in (service, witness):
                reference(record["source_ref"])
            sent, received = (timestamp(service[key]) for key in ("sent_utc", "received_utc"))
            denied = reviewed_phase == "canary" and case["dependency"] == "excluded-test"
            need(start <= sent <= received <= end and received - sent <= timedelta(minutes=2)
                 and IPv4Address(service["source_ip"]) in networks[case["source"]]
                 and service["locator"] == case["locator"]
                 and service["result"] == ("network_denied" if denied else "dependency_succeeded"),
                 "probe differs from the planned subnet, service, outcome or phase window")
            check_witness(case["paths"][reviewed_phase], service, witness, firewall, workspace, sent, received, denied)
        all_counts[name] = len(rows)

    return {"binding_sha256": binding_digest, "plan_review_sha256": review_digest,
            "source_mode": packet["source_mode"], "verified_cases": all_counts,
            "prior_revision_restored_in_packet": True, "independent_source_review_required": True,
            "azure_operations_performed": False}


def load_private(path):
    raw = bounded_file(path, 2 * 1024 * 1024, private=True)
    return unique_json(raw), sha256(raw).hexdigest()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("binding", "packet", "plan-review"):
        parser.add_argument("--" + field, type=Path, required=True)
    parser.add_argument("--reviewed-binding-sha256", required=True)
    parser.add_argument("--reviewed-packet-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        binding, binding_digest = load_private(args.binding)
        packet, packet_digest = load_private(args.packet)
        review, review_digest = load_private(args.plan_review)
        need(binding_digest == args.reviewed_binding_sha256 and packet_digest == args.reviewed_packet_sha256,
             "files differ from reviewed evidence")
        result = verify(binding, binding_digest, packet, review, review_digest, utc())
        write_once(args.out, result | {"packet_sha256": packet_digest})
        print(args.out)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Egress replay failed ({type(error).__name__}). Check the private evidence.\n")


if __name__ == "__main__":
    main()
