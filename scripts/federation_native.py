"""Bind native client evidence to the reviewed federation connections and gateway calls."""

import argparse
from hashlib import file_digest
import os
from pathlib import Path
import re
import stat
from urllib.parse import urlsplit

from agent_audit import load_private
from federation import CLIENTS, GATEWAYS, guid, make_plan, reconcile, require, timestamp
from scenario import checkpoint_once, utc

RUNTIMES = {
    "foundry": {"foundry-agent-service"},
    "studio": {"copilot-studio-agent"},
    "codex-desktop": {"codex-desktop-native", "codex-desktop-with-bridge"},
}
ARTIFACT = re.compile(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,119}")


def artifact(directory, reference):
    if set(reference) != {"file", "sha256"} or not ARTIFACT.fullmatch(reference["file"]):
        raise ValueError("use a private evidence basename and reviewed SHA-256")
    path = directory / reference["file"]
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
        metadata = os.fstat(stream.fileno())
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_mode & 0o077 or not 0 < metadata.st_size <= 20_000_000:
            raise ValueError("native evidence source must be a bounded private regular file")
        observed = file_digest(stream, "sha256").hexdigest()
    if observed != reference["sha256"]:
        raise ValueError("native evidence differs from the reviewed source digest")
    return observed


def verify_settings(binding, pair, rows, identify):
    expected = {(side, client) for side in GATEWAYS for client in CLIENTS}
    verified = {}
    for row in rows:
        side, surface = key = row["route"], row["surface"]
        if key not in expected or key in verified:
            raise ValueError("missing, duplicate or unknown native connection")
        connection = binding["gateways"][side]["connections"][surface]
        endpoint = pair["routes"][side]["endpoint"]
        audience = guid(binding["gateways"][side]["audience"])
        require(row["endpoint"] == endpoint and urlsplit(endpoint).scheme == "https"
                and row["runtime"] in RUNTIMES[surface] and row["auth_mode"] == "delegated-oauth"
                and guid(row["tenant_id"]) == guid(binding["tenant_id"]) and guid(row["client_id"]) == connection["client_id"]
                and row["connection_ref"] == connection["connection_ref"] and row["scope"] == f"api://{audience}/Mcp.Invoke",
                "native runtime, delegated scope, client or endpoint differs from the approved connection")
        require(timestamp(pair["verified_at"]) <= timestamp(row["observed_utc"])
                <= min(utc(), timestamp(pair["expires_at"])), "native setup evidence is outside the approved lease")
        verified[key] = {"runtime": row["runtime"], "settings_sha256": identify(row["source"]),
                         "observed_utc": row["observed_utc"], "endpoint": endpoint}
    require(set(verified) == expected, "expected all six native connection settings")
    return verified


def verify_calls(binding, pair, settings, native, bundle, identify, *, progress=False):
    plan = make_plan(binding)
    primary = {row["slot"]: row for row in bundle["attempts"] if row["primary"]}
    roster = set(plan["cases"])
    if progress:
        require(bool(primary) and set(primary) <= roster, "progress review needs reconciled planned primary calls")
        plan["cases"] = {slot: plan["cases"][slot] for slot in primary}
    else:
        require(bundle.get("review_mode") != "progress", "progress evidence cannot close the native matrix")
    summary = reconcile(plan, bundle)
    require(progress or summary["unmatched_retries"] == 0,
            "reconcile unmatched retry evidence separately before native acceptance")
    decisions = {guid(row["request_id"]): row for row in bundle["gateway"]}
    results, sessions = {}, {}
    for row in native:
        slot = row["slot"]
        require(slot in primary and slot not in results, "unexpected or duplicate native invocation")
        expected, attempt = plan["cases"][slot], primary[slot]
        setting = settings[expected["route"], expected["surface"]]
        request = guid(row["request_id"])
        attempted = timestamp(row["invoked_utc"])
        require(request == guid(attempt["request_id"]) and guid(row["case_ref"]) == guid(attempt["case_ref"])
                and row["runtime"] == setting["runtime"] and guid(row["actor_id"]) == expected["actor_id"]
                and guid(row["client_id"]) == expected["client_id"] and row["connection_ref"] == expected["connection_ref"]
                and row["session_ref"] == attempt["session_ref"] and row["protocol_result"] == attempt["protocol_result"]
                and timestamp(setting["observed_utc"]) <= attempted <= timestamp(decisions[request]["timestamp"])
                <= timestamp(pair["expires_at"]), "native invocation does not match the exact gateway case, session or identity")
        session = expected["route"], expected["surface"], row["session_ref"]
        require(sessions.setdefault(session, expected["actor_id"]) == expected["actor_id"],
                "one native session cannot stand for different test identities")
        runtime_hash = identify(row["source"])
        require(runtime_hash != setting["settings_sha256"], "connection configuration cannot serve as an invocation receipt")
        bridge = row.get("bridge_source")
        bridge_hash = identify(bridge) if bridge is not None else None
        if (row["runtime"] == "codex-desktop-with-bridge") != bool(bridge_hash) or (
            bridge_hash and (bridge_hash == runtime_hash or guid(row["bridge_request_id"]) != request
                             or guid(row["bridge_case_ref"]) != guid(row["case_ref"]))
        ):
            raise ValueError("Codex desktop bridge requires a distinct receipt matching both exact request references")
        for field in ("agent_ref", "model_ref"):
            value = row.get(field)
            require(value is None or (isinstance(value, str) and 0 < len(value.strip()) <= 200),
                    "agent and model observations must have short references or be recorded as unknown")
        results[slot] = {"request_id": request, "runtime": row["runtime"], "invoked_utc": row["invoked_utc"],
                         "source_sha256": runtime_hash,
                         "bridge_sha256": bridge_hash, "agent_observed": bool(row.get("agent_ref")),
                         "model_observed": bool(row.get("model_ref"))}
    require(progress or set(results) == set(primary), "expected a matching native invocation for all 18 primary cases")
    result = {"verified_primary_receipts": len(results), "native": results,
              "basis": "operator_normalized_and_hash_linked", "independent_source_review_required": True}
    if progress:
        result |= {"review_mode": "progress", "missing_gateway_primary_slots": sorted(roster - set(primary)),
                   "missing_native_receipt_slots": sorted(set(primary) - set(results)),
                   "pending_attempt_ids": bundle.get("pending_attempt_ids", []),
                   "unmatched_retries": summary["unmatched_retries"]}
    return result


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pair-dir", type=Path, required=True)
    parser.add_argument("--source-dir", type=Path, required=True)
    parser.add_argument("--settings", type=Path, required=True)
    parser.add_argument("--invocations", type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--progress", action="store_true")
    args = parser.parse_args()
    try:
        require(bool(args.invocations) == bool(args.bundle), "supply both the native invocation projection and the reconciled bundle")
        require(not args.progress or args.bundle is not None, "progress review requires a collected bundle")
        binding, binding_hash = load_private(args.pair_dir / "bindings.json")
        pair, pair_hash = load_private(args.pair_dir / "pair.json")
        rows, settings_hash = load_private(args.settings)
        require(binding["environment"] == pair["environment"] == "lab" and pair["bindings_sha256"] == binding_hash,
                "native evidence must use the exact lab handoff")

        def identify(reference):
            return artifact(args.source_dir, reference)

        settings = verify_settings(binding, pair, rows, identify)
        result = {"connections": {f"{side}/{surface}": row for (side, surface), row in settings.items()},
                  "pair_sha256": pair_hash, "binding_sha256": binding_hash, "settings_sha256": settings_hash}
        if args.invocations:
            native, native_hash = load_private(args.invocations)
            bundle, bundle_hash = load_private(args.bundle)
            result.update(verify_calls(binding, pair, settings, native, bundle, identify, progress=args.progress) |
                          {"invocations_sha256": native_hash, "bundle_sha256": bundle_hash})
        checkpoint_once(args.out, result)
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f"Native federation evidence stopped: {error}\n")


if __name__ == "__main__":
    main()
