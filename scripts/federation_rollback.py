"""Reconcile an independent gateway rollback with the untouched peer and source receipts."""

import argparse
import os
from pathlib import Path

from agent_audit import load_private
from federation import CLIENTS, GATEWAYS, require, timestamp
from federation_handoff import assemble
from scenario import checkpoint_once, guid, utc
from verify_agent365_block import POLICY_WRITE

PRESERVED = ("run", "subscription_id", "endpoint", "origin", "insights_id", "workspace_id",
             "table_id", "gateway_principal_id", "telemetry_routing")


def load_phase(folder, slots=None):
    binding, binding_hash = load_private(folder / "bindings.json")
    pair, pair_hash = load_private(folder / "pair.json")
    contract, contract_hash = load_private(folder / "conformance.json")
    require(binding["environment"] == pair["environment"] == contract["environment"] == "lab"
            and pair["bindings_sha256"] == contract["binding_sha256"] == binding_hash
            and contract["pair_sha256"] == pair_hash
            and set(contract["verified_catalog_deployments"]) == set(GATEWAYS),
            "phase requires one exact lab handoff and both verified catalog deployments")
    for side in GATEWAYS:
        verified = contract["routes"][side]
        expected = pair["routes"][side]
        require(verified["gateway"].lower() == binding["gateways"][side]["resource_id"].lower()
                and all(verified[k] == expected[k] for k in ("run", "endpoint", "policy_revision"))
                and verified["direct_origin_status"] == 403 and expected["telemetry_routing"]["configuration_verified"] is True,
                "phase discovery, origin or telemetry differs from its handoff")
    require(timestamp(pair["verified_at"]) <= timestamp(contract["checked_utc"]) <= timestamp(contract["expires_at"])
            <= timestamp(pair["expires_at"]), "phase conformance timestamp is outside its verified lease")
    bundle = None
    if slots is not None:
        evidence = [folder / name for name in ("bindings.json", "attempts.json", "azure.json", "backend.json")]
        bundle = assemble(*evidence, selected_slots=slots, load=load_private)
        require(len(bundle["attempts"]) == len(bundle["gateway"]) == len(bundle["backend"]) == 2,
                "rollback comparison needs one fresh Reader lookup on each gateway per phase")
    return {"binding": binding, "pair": pair, "contract": contract, "bundle": bundle,
            "hashes": {"binding": binding_hash, "pair": pair_hash, "conformance": contract_hash} |
                      (bundle["receipt_digests"] if bundle else {})}


def verify(known, before, after, side, publisher, applied, activity):
    principal = guid(publisher)
    peer = next(name for name in GATEWAYS if name != side)
    for phase in (known, after):
        require(phase["binding"]["tenant_id"] == before["binding"]["tenant_id"]
                and phase["binding"]["actors"] == before["binding"]["actors"]
                and phase["contract"]["tool_contract_sha256"] == before["contract"]["tool_contract_sha256"]
                and phase["contract"]["contract_version"] == before["contract"]["contract_version"]
                and phase["contract"]["verified_catalog_deployments"] == before["contract"]["verified_catalog_deployments"],
                "rollback comparison changed the tenant, actors, tool contract or catalog deployment IDs")
        for name in GATEWAYS:
            a, b = (value["binding"]["gateways"][name] for value in (phase, before))
            require({k: v for k, v in a.items() if k != "policy_revision"}
                    == {k: v for k, v in b.items() if k != "policy_revision"}, "rollback changed a gateway or client binding")
            a, b = (value["pair"]["routes"][name] for value in (phase, before))
            require(all(a[key] == b[key] for key in PRESERVED), "rollback moved a gateway, backend or telemetry destination")

    def version(phase, name):
        row = phase["pair"]["routes"][name]
        return row["policy_raw_sha256"], row["policy_xml_sha256"], row["policy_revision"]

    prior, changed, restored = (version(phase, side) for phase in (known, before, after))
    require(prior[1:] == restored[1:] and all(a != b for a, b in zip(changed, restored, strict=True))
            and version(before, peer) == version(after, peer),
            "expected a rollback to the reviewed prior policy on exactly one gateway")
    policy = before["binding"]["gateways"][side]["resource_id"].lower() + "/apis/hf-lab/policies/policy"
    require(applied["resource"].lower() == policy and applied["outcome"] == "applied"
            and applied.get("refusal_stage") is None and applied["expected_live_sha256"] == changed[0]
            and applied["observed"]["policy_sha256"] == restored[0],
            "the scoped guarded apply does not match the expected policy transition")

    prior_time, pre_time, post_time = (timestamp(phase["pair"]["verified_at"]) for phase in (known, before, after))
    applied_time = timestamp(applied["utc"])
    pre_calls = before["bundle"]["gateway"]
    post_calls = after["bundle"]["gateway"]
    first, last = (timestamp(activity[key]) for key in ("start", "complete_through"))
    start, end = min(timestamp(row["timestamp"]) for row in pre_calls), max(timestamp(row["timestamp"]) for row in post_calls)
    policy_resources = {row["resource_id"].lower() + "/apis/hf-lab/policies/policy"
                        for row in before["binding"]["gateways"].values()}
    require({value.lower() for value in activity["policy_resources"]} == policy_resources
            and prior_time <= timestamp(known["contract"]["checked_utc"]) < pre_time <= first <= start
            and end <= last <= utc()
            and applied_time <= post_time and last >= post_time and activity["source_ref"].strip(),
            "policy activity coverage or phase chronology is incomplete")
    writes = activity["successful_policy_changes"]
    require(len(writes) == 1, "activity must show exactly one successful write across the two scoped policies")
    write = writes[0]
    write_time = timestamp(write["utc"])
    require(write["resource"].lower() == policy and write["operation"].lower() == POLICY_WRITE
            and guid(write["actor_object_id"]) == principal
            and all(pre_time <= timestamp(row["timestamp"]) < min(write_time, timestamp(before["contract"]["expires_at"]))
                    for row in pre_calls)
            and write_time <= applied_time <= post_time
            and all(post_time <= timestamp(row["timestamp"]) <= timestamp(after["contract"]["expires_at"]) for row in post_calls),
            "write authorship, rollback chronology or post-rollback tool calls differ from the reviewed scope")
    ids = [guid(row["request_id"]) for row in (*pre_calls, *post_calls)]
    require(len(set(ids)) == 4, "rollback checks need four independent request IDs")
    return {"rolled_back_route": side, "unchanged_route": peer, "restored_policy_sha256": restored[0],
            "policy_write_operation_id": guid(write["operation_id"]), "verified_requests": ids,
            "rollback_evidence_matched": True, "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--route", choices=GATEWAYS, required=True)
    parser.add_argument("--client", choices=CLIENTS, required=True)
    parser.add_argument("--publisher", required=True)
    for name in ("known", "before", "after", "applied", "activity", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        slots = [f"{args.client}/{side}/reader-lookup" for side in GATEWAYS]
        known, before, after = load_phase(args.known), load_phase(args.before, slots), load_phase(args.after, slots)
        applied, apply_hash = load_private(args.applied)
        activity, activity_hash = load_private(args.activity)
        result = verify(known, before, after, args.route, args.publisher, applied, activity)
        checkpoint_once(args.out, result | {"known": known["hashes"], "before": before["hashes"], "after": after["hashes"],
                                           "apply_sha256": apply_hash, "activity_sha256": activity_hash})
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Federation rollback verification stopped: {error}\n")


if __name__ == "__main__":
    main()
