"""Sign and verify the cost approval for one disposable Azure lease."""

import argparse
from decimal import InvalidOperation
from hashlib import sha256
import json
import os
from pathlib import Path
import re
from subprocess import TimeoutExpired

import lab_cost
from receipt_signatures import bounded_file, load_trust, sign_message, unique_json, verify_signature
from scenario import RUNS, checkpoint_once, run_lock, utc

NAMESPACE = "enterprise-gateway-lab-cost"
FILENAME = "cost-review.json"


def material(directory, run, reviewer, reviewed_at, now):
    files = {}
    digests = {}
    for name in ("binding", "cost-binding", "cost-estimate"):
        payload = bounded_file(directory / f"{name}.json", 128_000, private=True)
        files[name] = unique_json(payload)
        digests[name] = sha256(payload).hexdigest()

    binding, reservation, estimate = (files[name] for name in ("binding", "cost-binding", "cost-estimate"))
    if binding["run"] != run or reservation["estimate_sha256"] != digests["cost-estimate"]:
        raise ValueError("run or estimate differs from the recorded cost reservation")
    profile = reservation["profile"]
    ceiling = lab_cost.number(reservation["ceiling_usd"])
    expiry = lab_cost.timestamp(binding["expires_at"])
    if not lab_cost.timestamp(estimate["as_of"]) <= reviewed_at <= now < expiry:
        raise ValueError("cost review time does not fall within this unexpired lease")
    profiles = unique_json(lab_cost.PROFILES.read_bytes())
    amount = lab_cost.check(estimate, profiles[profile], profile, binding["region"], ceiling, expiry, now)
    if amount != lab_cost.number(reservation["reserved_usd"]):
        raise ValueError("estimate total differs from the reservation")

    return {
        "schema": 1, "run": run, "tenant_id": binding["tenant_id"], "subscription_id": binding["subscription_id"],
        "profile": profile, "region": binding["region"], "currency": "USD",
        "estimate_usd": str(amount), "ceiling_usd": str(ceiling),
        "expires_at": binding["expires_at"], "reviewed_at": reviewed_at.isoformat(), "reviewer": reviewer,
        "source_sha256": digests,
    }


def signed_message(manifest):
    return json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()


def verify_review(manifest, signature, trust):
    reviewer = manifest["reviewer"]
    if trust["signers"].get(reviewer, {}).get("role") != "reviewer":
        raise ValueError("cost review signer is not authorized in the pinned lab registry")
    if not 0 < len(signature) <= 16_000:
        raise ValueError("invalid cost review signature length")
    verify_signature(manifest, signed_message(manifest), "reviewer", trust, signature, namespace=NAMESPACE)


def review(directory, run, trust, now, reviewer=None, signing_key=None):
    path = directory / FILENAME
    if signing_key is not None:
        if trust["signers"].get(reviewer, {}).get("role") != "reviewer":
            raise ValueError("cost review signer is not authorized in the pinned lab registry")
        manifest = material(directory, run, reviewer, now, now)
        signature = sign_message(signed_message(manifest), signing_key, namespace=NAMESPACE)
        verify_review(manifest, signature, trust)
        checkpoint_once(path, {"manifest": manifest, "signature": signature.decode("ascii")})
    else:
        packet = unique_json(bounded_file(path, 128_000, private=True))
        manifest = packet["manifest"]
        verify_review(manifest, packet["signature"].encode("ascii"), trust)
        expected = material(directory, run, manifest["reviewer"], lab_cost.timestamp(manifest["reviewed_at"]), now)
        if manifest != expected:
            raise ValueError("signed approval does not match the current run and estimate")
    return {"run": run, "profile": manifest["profile"], "estimate_usd": manifest["estimate_usd"], "verified": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action in ("sign", "verify"):
        command = actions.add_parser(action)
        command.add_argument("--run", required=True)
        command.add_argument("--trust", type=Path, required=True)
        command.add_argument("--trust-sha256", required=True)
        if action == "sign":
            command.add_argument("--reviewer", required=True)
            command.add_argument("--signing-key", type=Path, required=True)
    args = parser.parse_args()

    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        parser.error("provide a disposable run alias")
    directory = RUNS / args.run
    try:
        if not directory.is_dir():
            raise ValueError("run does not exist")
        trust = load_trust(args.trust, args.trust_sha256, "lab")
        with run_lock(directory):
            result = review(directory, args.run, trust, utc(), getattr(args, "reviewer", None),
                            getattr(args, "signing_key", None))
        print(json.dumps(result))
    except (ValueError, OSError, KeyError, TypeError, InvalidOperation, TimeoutExpired) as error:
        parser.exit(2, f"Cost review refused: {error}\n")


if __name__ == "__main__":
    main()
