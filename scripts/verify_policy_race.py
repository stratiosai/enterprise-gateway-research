"""Verify the policy evidence for a scoped APIM block and publication race."""

import argparse
from datetime import timedelta
import os
from pathlib import Path
import re
from xml.etree.ElementTree import ParseError

from agent_audit import load_private
from guard_policy import draft, etag, policy, resource_id, sha256, tree
from lab_cost import timestamp
from scenario import checkpoint_once, guid, utc

SNAPSHOTS = ("baseline", "blocked", "retried", "released")


def observation(snapshot):
    return {"etag": etag(snapshot["etag"]), "policy_sha256": sha256(snapshot["xml"])}


def verify(run, subscription, api_id, snapshots, stale_plan, refusal, retry_plan, applied):
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run):
        raise ValueError("use a disposable gateway run alias")
    resource = resource_id({"run": run, "subscription_id": guid(subscription)}, api_id)
    baseline, blocked, retried, released = (snapshots[key] for key in SNAPSHOTS)
    stale, stale_hash = stale_plan
    retry, retry_hash = retry_plan
    if any(row["resource"].lower() != resource.lower() for row in (*snapshots.values(), refusal, applied)):
        raise ValueError("policy evidence crosses the approved API resource boundary")
    start, block_time, retried_time, released_time = (timestamp(snapshots[key]["utc"]) for key in SNAPSHOTS)
    refusal_time, apply_time = (timestamp(row["utc"]) for row in (refusal, applied))
    if not (start < block_time < apply_time <= retried_time < released_time <= utc()
            and start < refusal_time < apply_time and released_time - start <= timedelta(hours=2)):
        raise ValueError("policy observations are out of sequence or exceed the two-hour lab window")

    original = baseline["xml"]
    proposal = stale["proposed_xml"]
    profile = stale["profile"]
    if tree(policy(original)) == tree(policy(proposal)):
        raise ValueError("rehearse a real, reviewed team policy change")
    for plan, snapshot, blocks in ((stale, baseline, 0), (retry, blocked, 1)):
        if (plan != draft(resource, original, snapshot, proposal, profile=profile)
                or plan["preserved_server_blocks"] != blocks):
            raise ValueError("the stale plan and the retry must differ only in their observed security state")

    for receipt, plan, digest, outcome in ((refusal, stale, stale_hash, "refused"),
                                           (applied, retry, retry_hash, "applied")):
        if (receipt["outcome"], receipt["plan_sha256"], receipt["expected_etag"],
            receipt["expected_live_sha256"], receipt["preserved_server_blocks"]) != (
            outcome, digest, plan["expected_etag"], plan["expected_live_sha256"], plan["preserved_server_blocks"]
        ):
            raise ValueError("the recorded result differs from its exact reviewed plan")
    versions = [observation(row) for row in (baseline, blocked, retried, released)]
    if len({item["etag"] for item in versions}) != len(versions):
        raise ValueError("the review requires a distinct observed ETag at each transition")
    if refusal["refusal_stage"] == "preflight":
        if refusal["observed"] != versions[1] or refusal_time < block_time:
            raise ValueError("preflight did not identify the exact blocked policy as the conflict")
    elif refusal["refusal_stage"] != "arm_412" or refusal["observed"] is not None:
        raise ValueError("the evidence lacks a recognized conditional refusal")
    if (applied["refusal_stage"] is not None or applied["observed"] != versions[2]
            or tree(policy(retried["xml"])) != tree(policy(retry["publish_xml"]))):
        raise ValueError("retry readback differs from the reviewed team change plus managed block")
    if tree(policy(released["xml"])) != tree(policy(proposal)):
        raise ValueError("release did not preserve the exact refreshed team policy")
    return {"run": run, "resource": resource, "conflict_source": refusal["refusal_stage"],
            "versions": dict(zip(SNAPSHOTS, versions, strict=True)), "policy_transition_matched": True,
            "runtime_calls_and_independent_owner_still_require_verification": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("run", "subscription", "api-id"):
        parser.add_argument("--" + name, required=True)
    files = (*SNAPSHOTS, "stale_plan", "refusal", "retry_plan", "applied")
    for name in (*files, "out"):
        parser.add_argument("--" + name.replace("_", "-"), type=Path, required=True)
    args = parser.parse_args()
    try:
        inputs = {name: load_private(getattr(args, name)) for name in files}
        result = verify(args.run, args.subscription, args.api_id, {name: inputs[name][0] for name in SNAPSHOTS},
                        inputs["stale_plan"], inputs["refusal"][0], inputs["retry_plan"], inputs["applied"][0])
        checkpoint_once(args.out, result | {"source_sha256": {name: digest for name, (_, digest) in inputs.items()}})
    except (OSError, KeyError, ValueError, TypeError, AttributeError, IndexError, ParseError) as error:
        parser.exit(2, f"Policy race verification stopped: {error}\n")


if __name__ == "__main__":
    main()
