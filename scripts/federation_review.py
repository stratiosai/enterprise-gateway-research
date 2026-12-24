"""Review a federated receipt bundle without contacting Azure or hosted clients."""

from hashlib import sha256

from federation import GATEWAYS, guid, make_plan, match_fields, reconcile, require, timestamp, verify_native
import local_scenario
from receipt_signatures import HEX_DIGEST, bounded_file, unique_json
from verify import contract_sha256
from verify_sentinel import SENTINEL_PRODUCTS

NAMES = ("federation-review.json",)
POST_WITHDRAWAL = ("post_withdrawal_bundle", "post_withdrawal_native", "post_withdrawal_discovery")


def verify_incident(bundle, incident):
    request = guid(incident["request"])
    primary = [row for row in bundle["attempts"] if row["primary"] and row["request_id"] == request]
    require(len(primary) == 1 and primary[0]["status"] == 403,
            "incident must match exactly one primary denied request")
    decision, = (row for row in bundle["gateway"] if row["request_id"] == request)
    observed = incident["federated_denial"]
    fields = ("tenant_id", "subscription_id", "gateway_id", "actor_id", "client_id", "policy_revision", "tool", "reason")
    match_fields(decision, observed, fields, "federated incident")
    require(timestamp(observed["timestamp"]) == timestamp(decision["timestamp"])
            and observed["reason"] == "missing_analyst" and observed["tool"] == "hf_models_search"
            and incident["gateway_pre_forward_403"] is True and incident["actor_matched"] is True
            and incident["alert_source"].lower() in SENTINEL_PRODUCTS
            and incident["independent_source_review_required"] is True
            and HEX_DIGEST.fullmatch(incident["snapshot_sha256"]),
            "incident lacks a pinned federated denial with the same timestamp and Sentinel source")
    defender = incident["defender"]
    require(defender["provider_alert_matches"] is True and defender["actor_matched"] is True
            and defender["service_source"] == "microsoftSentinel",
            "Defender receipt does not link the original Sentinel alert and actor")
    return {"incident_link_verified": True, "sentinel_alert": guid(incident["alert"]),
            "linked_denial_slot": primary[0]["slot"], "defender_service_source": defender["service_source"]}


def verify_catalog_retirement(binding, binding_sha, retirement):
    side = retirement["retired_side"]
    require(side in GATEWAYS and retirement["source_sha256"]["bindings"] == binding_sha
            and guid(retirement["tenant_id"]) == guid(binding["tenant_id"])
            and retirement["independent_source_review_required"] is True
            and retirement["apim_runtime_verified"] is False
            and retirement["registration_plan_sha256"] == retirement["source_sha256"]["registration_plan"],
            "catalog retirement differs from the pinned federation scope")
    other, = set(GATEWAYS) - {side}
    retired = binding["gateways"][side]["resource_id"] + "/apis/hf-lab"
    preserved = binding["gateways"][other]["resource_id"] + "/apis/hf-lab"
    require(retirement["withdrawn_asset"] == f"federation-{side}"
            and f"federation-{other}" in retirement["visible_controls"]
            and retirement["retired_source_api"].lower() == retired.lower()
            and retirement["preserved_source_api"].lower() == preserved.lower(),
            "catalog retirement fails to distinguish the two gateway sources")
    report = {"catalog_retirement_verified": True, "retired_catalog_side": side, "preserved_catalog_side": other}
    if "registration_observation" in retirement["source_sha256"] or "registration_source_mode" in retirement:
        mode = retirement.get("registration_source_mode")
        require(retirement.get("registration_observation_replayed") is True and mode in {"fixture", "azure_control_plane"}
                and HEX_DIGEST.fullmatch(retirement["source_sha256"].get("registration_observation", ""))
                and HEX_DIGEST.fullmatch(retirement["source_sha256"].get("catalog_binding", ""))
                and type(retirement.get("registration_control_plane_reads")) is int
                and retirement["registration_control_plane_reads"] > 0,
                "catalog retirement lacks a replayed and pinned registration observation")
        report["catalog_registration_source_mode"] = mode
    return report


def verify_ownership(binding, access):
    expected = {side: binding["gateways"][side]["resource_id"].lower() for side in GATEWAYS}
    state = access["state_snapshots"]
    require(guid(access["tenant_id"]) == guid(binding["tenant_id"]) and access["gateway_ids"] == expected
            and access["paths"] == access["distinct_release_operators"] == 2
            and access["local_policy_writes"] == access["cross_scope_policy_denials"] == 2
            and access["local_queries"] == access["cross_scope_query_denials"] == 4
            and set(state) == set(GATEWAYS) and
            len({row["lineage_sha256"] for row in state.values()}) == len(GATEWAYS)
            and access["independent_source_review_required"] is True,
            "ownership receipts do not cover the exact federation gateways and separate operator matrix")
    return {"ownership_operations_verified": True, "distinct_release_operators": 2,
            "cross_scope_policy_denials": 2, "cross_scope_query_denials": 4}


def verify_discovery_source(discovery, capture, capture_sha, retirement, binding, runtime_sources):
    """Check two Reader observations against the reviewed discovery projection."""
    require(discovery.get("capture_sha256") == capture_sha
            and capture["environment"] == binding["environment"]
            and guid(capture["tenant_id"]) == guid(binding["tenant_id"])
            and guid(capture["reader_id"]) == guid(discovery["reader_id"])
            and capture["workspace_id"].lower() == discovery["workspace_id"].lower(),
            "Reader discovery capture differs from the pinned source, identity, workspace or environment")
    rows = capture["observations"]
    observations = {row["asset"]: row for row in rows}
    require(len(rows) == len(observations) == 2 and set(observations) == set(discovery["searched_assets"]),
            "Reader discovery capture requires exactly one observation per gateway asset")
    captured_at = timestamp(discovery["observed_at"])
    withdrawal_at = timestamp(retirement["after_utc"])
    refs = set()
    for asset, row in observations.items():
        ref = row["source_ref"]
        require(isinstance(ref, str) and ref.strip() and ref not in runtime_sources and ref not in refs
                and row["lookup_status"] == "completed"
                and withdrawal_at <= timestamp(row["observed_at"]) <= captured_at
                and row["advertised_endpoints"] == discovery["asset_endpoints"].get(asset, []),
                "Reader discovery observations must follow withdrawal and match the endpoint and independent source")
        refs.add(ref)
    require(max(timestamp(row["observed_at"]) for row in rows) == captured_at,
            "Reader discovery projection must use the last observed lookup time")
    return {"post_withdrawal_discovery_capture_verified": True, "discovery_capture_sha256": capture_sha}


def verify_surviving_client(sources, fingerprints, matrix):
    retirement = sources["catalog_retirement"]
    discovery = sources["post_withdrawal_discovery"]
    bundle = sources["post_withdrawal_bundle"]
    baseline = sources["bundle"]
    native = sources["post_withdrawal_native"]
    other, = set(GATEWAYS) - {retirement["retired_side"]}
    key = f"federation-{other}"
    endpoint = retirement["preserved_endpoint"]
    discovered = timestamp(discovery["observed_at"])
    expires = timestamp(retirement["lease_expires_at"])
    require(discovery["workspace_id"].lower() == retirement["workspace_id"].lower()
            and discovery["catalog_retirement_sha256"] == fingerprints["catalog_retirement"]
            and guid(discovery["reader_id"]) == guid(sources["bindings"]["actors"]["reader"])
            and sorted(discovery["searched_assets"]) == sorted((retirement["withdrawn_asset"], key))
            and discovery["asset_endpoints"] == {key: [endpoint]}
            and timestamp(retirement["after_utc"]) <= discovered < expires
            and isinstance(discovery["source_ref"], str) and discovery["source_ref"].strip(),
            "client discovery differs from the surviving catalog entry, approved reader or withdrawal window")
    require(bundle.get("review_mode") == native.get("review_mode") == "progress"
            and not bundle.get("pending_attempt_ids")
            and native["binding_sha256"] == fingerprints["bindings"]
            and native["bundle_sha256"] == fingerprints["post_withdrawal_bundle"]
            and native["verified_primary_receipts"] == 1 and native["independent_source_review_required"] is True,
            "client invocation requires one exact post-withdrawal native receipt")
    attempt, = bundle["attempts"]
    slot, request = attempt["slot"], guid(attempt["request_id"])
    case = matrix["cases"][slot]
    require(attempt["primary"] is True and case["route"] == other and slot.endswith("/reader-lookup")
            and set(native["native"]) == {slot} and guid(native["native"][slot]["request_id"]) == request
            and native["connections"][f"{other}/{case['surface']}"]["endpoint"] == endpoint,
            "client call is outside the approved surviving Reader endpoint")
    require(not any((row["request_id"] and guid(row["request_id"]) == request)
                    or (row.get("case_ref") and guid(row["case_ref"]) == guid(attempt["case_ref"]))
                    for row in baseline["attempts"]), "client call reused a pre-withdrawal request or case")
    pair_sha = retirement.get("registration_pair_sha256")
    if pair_sha is not None:
        require(HEX_DIGEST.fullmatch(pair_sha) and native.get("pair_sha256") == pair_sha
                and ("native_receipt" not in sources or sources["native_receipt"].get("pair_sha256") == pair_sha),
                "native calls and catalog retirement must use the same reviewed federation handoff")
    gateway, = bundle["gateway"]
    backend, = bundle["backend"]
    require(discovered <= timestamp(native["native"][slot]["invoked_utc"]) <= timestamp(gateway["timestamp"])
            < timestamp(backend["window_end"]) <= expires,
            "surviving gateway call does not follow catalog discovery within the lease")
    status = reconcile(matrix | {"cases": {slot: case}}, bundle)
    require(status["status"] == "reconciled" and status["primary_grants"] == 1,
            "the surviving client invocation lacks its backend completion")
    runtime_sources = {row["source_ref"] for name in ("attempts", "gateway", "backend") for row in bundle[name]}
    require(discovery["source_ref"] not in runtime_sources,
            "Reader discovery and the follow-up call require distinct sources")
    report = {"post_withdrawal_client_verified": True, "surviving_route": other, "client_slot": slot,
              "request_id": request, "discovery_source_sha256": fingerprints["post_withdrawal_discovery"],
              "post_withdrawal_discovery_capture_verified": False,
              "post_withdrawal_pair_verified": pair_sha is not None,
              "primary_native_pair_verified": pair_sha is not None and "native_receipt" in sources}
    if "post_withdrawal_discovery_source" in sources:
        report.update(verify_discovery_source(discovery, sources["post_withdrawal_discovery_source"],
                                              fingerprints["post_withdrawal_discovery_source"], retirement,
                                              sources["bindings"], runtime_sources))
    elif "capture_sha256" in discovery:
        raise ValueError("provide the pinned Reader discovery source with its projection")
    return report


def q20_candidate(report, matrix, run, contract_hash):
    cases = matrix["cases"].values()
    normalized = {"subscriptions": len({case["subscription_id"] for case in cases}),
                  "clients": len({case["surface"] for case in cases}),
                  "unique_cases": len(report["primary_cases"]), "allows": report["primary_grants"],
                  "denies": report["primary_refusals"], "denied_forwards": 0}
    native_complete = report["native_primary_receipts"] == len(report["primary_cases"])
    registration_mode = report.get("catalog_registration_source_mode")
    live_registration_missing = matrix["environment"] != "synthetic" and registration_mode == "fixture"
    catalog_verified = report["catalog_retirement_verified"] and not live_registration_missing
    client_linked = report.get("post_withdrawal_client_verified") is True
    live_followup_ready = (report.get("post_withdrawal_discovery_capture_verified") is True
                           and report.get("post_withdrawal_pair_verified") is True
                           and report.get("primary_native_pair_verified") is True)
    client_verified = client_linked and (matrix["environment"] == "synthetic" or live_followup_ready)
    incident_verified = report["incident_link_verified"]
    checks = {"native_primary_invocations": native_complete, "two_catalog_sources": catalog_verified,
              "surviving_client_after_withdrawal": client_verified, "sentinel_and_defender_incident": incident_verified,
              "retry_reconciliation": report["unmatched_retries"] == 0}
    observed = {key: value if native_complete or key in ("subscriptions", "denied_forwards") else None
                for key, value in normalized.items()}
    observed |= {"catalog_sources": 2 if catalog_verified else None,
                 "independent_retirement": 1 if catalog_verified and client_verified else None,
                 "incident_linked": 1 if incident_verified else None}
    open_checks = [name for name, passed in checks.items() if not passed]
    if matrix["environment"] != "synthetic" and client_linked and not live_followup_ready:
        open_checks.append("pinned_reader_discovery_and_gateway_handoff")
    if live_registration_missing:
        open_checks.append("live_catalog_registration_observation")
    if matrix["environment"] == "synthetic":
        open_checks.append("live_source_evidence")
    return {"kind": "federation_review_candidate", "question": "Q20", "run": run,
            "evidence_environment": matrix["environment"], "status": "inconclusive", "acceptance_sha256": contract_hash,
            "normalized_matrix": normalized, "observed": observed, "source_pins": report["source_sha256"],
            "catalog_registration_source_mode": registration_mode,
            "requires_review": [*open_checks, "live_source_provenance", "independent_source_review"]}


def prepare(args, *, archived=None):
    if args.bindings is None or args.bundle is None:
        raise ValueError("provide private federation bindings and a normalized evidence bundle")
    paths = {"bindings": args.bindings, "bundle": args.bundle, "native_receipt": args.native_receipt,
             "incident_receipt": getattr(args, "incident_receipt", None),
             "catalog_retirement": getattr(args, "catalog_retirement", None),
             "access_review": getattr(args, "access_review", None)}
    related = {key: getattr(args, key, None) for key in POST_WITHDRAWAL}
    if any(related.values()) and (not all(related.values()) or not paths["catalog_retirement"]):
        raise ValueError("post-withdrawal client review requires discovery, gateway and native evidence plus catalog retirement")
    paths.update(related)
    capture = getattr(args, "post_withdrawal_discovery_source", None)
    if capture and not all(related.values()):
        raise ValueError("Reader discovery source requires the complete post-withdrawal follow-up packet")
    paths["post_withdrawal_discovery_source"] = capture
    raw = {name: bounded_file(path, 8_000_000, private=True) for name, path in paths.items() if path is not None}
    sources = {name: unique_json(value) for name, value in raw.items()}
    fingerprints = {name: sha256(value).hexdigest() for name, value in raw.items()}
    if sources["bundle"].get("review_mode") == "progress":
        raise ValueError("progress evidence cannot close the federation matrix")
    matrix = make_plan(sources["bindings"])
    contract_hash = contract_sha256("Q20")
    review_fields = {"source_sha256": fingerprints, "input_environment": matrix["environment"],
                     "matrix_cases": len(matrix["cases"]), "acceptance_sha256": contract_hash}
    if archived is None:
        approved = local_scenario.plan(args.run, args.expires_at, "federation", ("verify-two-gateway-matrix",),
                                       **review_fields)
    else:
        if (any(archived.get(key) != value for key, value in review_fields.items())
                or archived["stages"] != ["verify-two-gateway-matrix"]):
            raise ValueError("federation sources or Q20 contract differ from the archived approved plan")
        approved = archived

    def review(_):
        bundle = sources["bundle"]
        receipt = reconcile(matrix, bundle)
        receipt.update(source_sha256=fingerprints, live_collection_performed=False,
                       catalog_retirement_verified=False, incident_link_verified=False)
        if "native_receipt" in sources:
            receipt.update(verify_native(receipt, bundle, fingerprints["bindings"], fingerprints["bundle"],
                                         sources["native_receipt"], fingerprints["native_receipt"]))
        else:
            receipt["native_primary_receipts"] = 0
        if "incident_receipt" in sources:
            receipt.update(verify_incident(bundle, sources["incident_receipt"]))
        if "catalog_retirement" in sources:
            receipt.update(verify_catalog_retirement(sources["bindings"], fingerprints["bindings"],
                                                     sources["catalog_retirement"]))
        if "post_withdrawal_discovery" in sources:
            receipt.update(verify_surviving_client(sources, fingerprints, matrix))
        if "access_review" in sources:
            receipt.update(verify_ownership(sources["bindings"], sources["access_review"]))
        receipt["q20_candidate"] = q20_candidate(receipt, matrix, args.run, contract_hash)
        return receipt

    return approved, ((NAMES[0], review),)


def replay(args, archived):
    _, checkpoints = prepare(args, archived=archived)
    return {name: step(None) for name, step in checkpoints}


def main(argv):
    return local_scenario.main(argv, scenario="federation", names=NAMES, prepare=prepare,
                               inputs=("bindings", "bundle", "native_receipt", "incident_receipt", "catalog_retirement", "access_review",
                                       *POST_WITHDRAWAL, "post_withdrawal_discovery_source"), lane="offline-review", replay=replay)
