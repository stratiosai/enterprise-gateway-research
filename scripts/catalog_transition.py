"""Verify initial, upgraded and restored catalog journeys with exact release evidence."""

import argparse
import json
from pathlib import Path

from catalog_release import document_hash
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc

PHASES = ("initial", "upgrade", "rollback")
STABLE = ("run", "tenant_id", "workspace_id", "catalog_asset", "endpoint", "reader_id", "authorized_invoker_id")
RESTORED = ("catalog_version", "catalog_definition", "source_policy_sha256",
            "tool_contract_sha256", "runtime_policy_revision")


def verify(timeline, journeys, now):
    events = timeline["events"]
    limit = timeline["max_convergence_seconds"]
    if (
        tuple(event["phase"] for event in events) != PHASES or set(journeys) != set(PHASES)
        or type(limit) is not int or limit <= 0
        or not isinstance(timeline["run"], str)
    ):
        raise ValueError("supply exactly three ordered version phases and an approved convergence ceiling")
    initial, upgrade, rollback = (journeys[phase] for phase in PHASES)
    version = {phase: journeys[phase]["version_evidence"] for phase in PHASES}
    before, changed, restored = (version[phase] for phase in PHASES)
    if any(not details for details in version.values()):
        raise ValueError("each journey requires a verified catalog version and runtime policy marker")
    if (
        initial["run"] != timeline["run"] or initial["observation_source_mode"] not in {"fixture", "azure_control_plane"}
        or any(row[field] != initial[field] for row in (upgrade, rollback) for field in STABLE)
        or any(row["observation_source_mode"] != initial["observation_source_mode"] for row in (upgrade, rollback))
        or any(details["source_api_id"].lower() != before["source_api_id"].lower() for details in (changed, restored))
    ):
        raise ValueError("version cases must follow the same catalog asset, APIM API and consumer identities")
    if (
        changed["catalog_version"] == before["catalog_version"]
        or changed["runtime_policy_revision"] == before["runtime_policy_revision"]
        or changed["source_policy_sha256"] == before["source_policy_sha256"]
        or any(restored[key] != before[key] for key in RESTORED)
    ):
        raise ValueError("upgrade must change the reviewed version and runtime policy and rollback must restore both")

    results, findings = [], []
    requests, discoveries, release_refs = set(), set(), set()
    previous_end = None
    for event in events:
        phase = event["phase"]
        journey = journeys[phase]
        published = timestamp(event["apim_change_observed_at"])
        catalog = timestamp(journey["catalog_observed_at"])
        discovery = timestamp(journey["discovery_observed_at"])
        denied, allowed = journey["catalog_only_probe"], journey["authorized_probe"]
        denied_at, denied_end = timestamp(denied["sent_utc"]), timestamp(denied["completed_utc"])
        allowed_at, allowed_end = timestamp(allowed["sent_utc"]), timestamp(allowed["completed_utc"])
        ref = event["change_evidence_ref"]
        discovery_ref = journey["discovery_source_ref"]
        request_ids = {guid(probe["request_id"]) for probe in (denied, allowed)}
        if (
            event["journey_sha256"] != document_hash(journey)
            or event["release_sha256"] != journey["release_sha256"]
            or not isinstance(ref, str) or not ref.strip() or ref in release_refs or ref in discoveries
            or not isinstance(discovery_ref, str) or not discovery_ref.strip()
            or discovery_ref == ref or discovery_ref in discoveries or discovery_ref in release_refs
            or len(request_ids) != 2 or request_ids & requests
            or (denied["http_status"], denied["backend_calls"], allowed["http_status"], allowed["backend_calls"]) != (403, 0, 200, 1)
            or (previous_end is not None and previous_end >= published)
            or not published <= catalog <= discovery <= denied_at <= denied_end <= allowed_at <= allowed_end <= now
        ):
            raise ValueError("version chronology or independent APIM and discovery evidence does not match the review")
        previous_end = allowed_end
        requests |= request_ids
        discoveries.add(discovery_ref)
        release_refs.add(ref)
        waited = (catalog - published).total_seconds()
        if waited > limit:
            findings.append({"phase": phase, "issue": "convergence_limit_exceeded"})
        results.append({
            "phase": phase, "catalog_version": version[phase]["catalog_version"],
            "source_revision": version[phase]["source_revision"], "deployment_id": journey["deployment_id"],
            "observed_convergence_seconds": waited, "catalog_only_http": 403, "authorized_http": 200,
        })
    return {
        "run": timeline["run"], "source_mode": initial["observation_source_mode"],
        "timeline_sha256": document_hash(timeline), "phases": results, "findings": findings,
        "rollback_restored_reviewed_version": True, "azure_collection_performed": False,
        "independent_source_review_required": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("timeline", "journeys"):
        parser.add_argument(f"--{key}", type=Path, required=True)
        parser.add_argument(f"--reviewed-{key}-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        values = []
        for key in ("timeline", "journeys"):
            value = unique_json(bounded_file(getattr(args, key), 2 * 1024 * 1024, private=True))
            if document_hash(value) != getattr(args, f"reviewed_{key}_sha256"):
                raise ValueError("version evidence differs from the reviewed digest")
            values.append(value)
        result = verify(*values, utc())
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Catalog transition check failed ({type(error).__name__}). Check the private version evidence.\n")
    print(json.dumps({"receipt": str(args.out), "phases": len(result["phases"]),
                      "findings": len(result["findings"]), "azure_collection_performed": False}))
    return 2 if result["findings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
