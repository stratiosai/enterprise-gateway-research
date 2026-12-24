"""Plan the two-gateway matrix and reconcile private, normalized evidence."""
import argparse
from collections import Counter
from datetime import datetime
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
from uuid import UUID

from probe import LOOKUP, SEARCH

CLIENTS = ("foundry", "studio", "codex-desktop")
GATEWAYS = ("platform", "domain")
CASES = {
    "reader-lookup": ("reader", "hf_repo_info", LOOKUP, 200),
    "reader-search": ("reader", "hf_models_search", SEARCH, 403),
    "analyst-search": ("analyst", "hf_models_search", SEARCH, 200),
}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def guid(value):
    result = UUID(value)
    require(result.int > 0, "identifier must be nonzero")
    return str(result)


def arguments_digest(arguments):
    return sha256(json.dumps(arguments, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def make_plan(binding):
    require(binding["environment"] in ("lab", "corporate", "synthetic"), "unknown environment")
    tenant = guid(binding["tenant_id"])
    actors = {role: guid(binding["actors"][role]) for role in ("reader", "analyst")}
    require(len(set(actors.values())) == 2, "Reader and Analyst must be different identities")
    subscriptions, connections, matrix = set(), set(), {}
    for route in GATEWAYS:
        gateway = binding["gateways"][route]
        subscription = guid(gateway["subscription_id"])
        resource = gateway["resource_id"].lower()
        require(re.fullmatch(rf"/subscriptions/{subscription}/resourcegroups/[^/]+"
                             r"/providers/microsoft\.apimanagement/service/[^/]+", resource),
                f"{route} APIM resource ID and subscription disagree")
        require(subscription not in subscriptions, "the gateways must use different subscriptions")
        subscriptions.add(subscription)
        revision = gateway["policy_revision"]
        recorder = gateway["counter_source"]
        audience = gateway["audience"]
        require(re.fullmatch(r"[0-9a-f]{64}", revision), f"{route} requires a policy digest")
        require(isinstance(recorder, str) and recorder.strip(), f"{route} requires a backend recorder")
        require(isinstance(audience, str) and audience.strip(), f"{route} requires the expected token audience")
        for client in CLIENTS:
            connection = gateway["connections"][client]
            client_id = guid(connection["client_id"])
            connection_ref = connection["connection_ref"]
            require(isinstance(connection_ref, str) and connection_ref.strip() and connection_ref not in connections,
                    f"{route}/{client} requires a distinct connection reference")
            connections.add(connection_ref)
            for name, (role, tool, arguments, status) in CASES.items():
                matrix[f"{client}/{route}/{name}"] = {
                    "surface": client, "route": route, "tenant_id": tenant,
                    "subscription_id": subscription, "gateway_id": resource,
                    "policy_revision": revision, "counter_source": recorder,
                    "client_id": client_id, "connection_ref": connection_ref, "audience": audience,
                    "actor_id": actors[role], "role": role, "tool": tool,
                    "arguments_sha256": arguments_digest(arguments), "status": status,
                }
    return {"schema": 1, "environment": binding["environment"], "cases": matrix}


def indexed(rows, key):
    result = {}
    for row in rows:
        index = guid(row[key])
        require(index not in result, f"duplicate {key}")
        result[index] = row
    return result


def timestamp(value):
    result = datetime.fromisoformat(value)
    require(result.tzinfo is not None, "evidence timestamps require offsets")
    return result


def source(row):
    require(isinstance(row["source_ref"], str) and row["source_ref"].strip(),
            "every receipt needs a source reference")


def match_fields(expected, actual, fields, label):
    require(all(expected[field] == actual[field] for field in fields), f"{label} binding mismatch")


def reconcile(plan, bundle):
    require(bundle["environment"] == plan["environment"], "evidence environment mismatch")
    attempts = indexed(bundle["attempts"], "attempt_id")
    gateway = indexed(bundle["gateway"], "request_id")
    backend = indexed(bundle["backend"], "request_id")
    primary, request_ids, case_refs, spans = {}, set(), set(), set()
    retries, unmatched = 0, 0
    for attempt_id, attempt in attempts.items():
        slot = attempt["slot"]
        label = f"{slot} attempt {attempt_id}"
        wanted = plan["cases"][slot]
        source(attempt)
        match_fields(wanted, attempt, ("surface", "actor_id", "client_id", "connection_ref",
                                       "tool", "arguments_sha256"), label)
        require(isinstance(attempt["primary"], bool), f"{label} needs an explicit primary flag")
        require(isinstance(attempt["session_ref"], str) and attempt["session_ref"].strip(),
                f"{label} needs a session reference")
        if attempt["primary"]:
            require(slot not in primary, f"multiple primary attempts for {slot}")
        else:
            retries += 1
            if attempt["request_id"] is None:
                unmatched += 1
                continue
        request_id = guid(attempt["request_id"])
        case_ref = guid(attempt["case_ref"])
        require(request_id not in request_ids and case_ref not in case_refs, f"{label} reused request identifiers")
        request_ids.add(request_id)
        case_refs.add(case_ref)
        decision, counter = gateway[request_id], backend[request_id]
        source(decision)
        source(counter)
        match_fields(wanted, decision, ("tenant_id", "subscription_id", "gateway_id", "actor_id",
                                        "client_id", "audience", "policy_revision", "role",
                                        "tool", "arguments_sha256"), label)
        match_fields(wanted, counter, ("gateway_id", "counter_source"), label)
        require(guid(decision["case_ref"]) == case_ref, f"{label} case reference mismatch")
        require(len({attempt["source_ref"], decision["source_ref"], counter["source_ref"]}) == 3,
                f"{label} needs distinct client, gateway and backend receipts")
        trace, span = decision["trace_id"], decision["span_id"]
        require(re.fullmatch(r"[0-9a-f]{32}", trace) and int(trace, 16)
                and re.fullmatch(r"[0-9a-f]{16}", span) and int(span, 16)
                and (trace, span) not in spans, f"{label} has an invalid or duplicate HTTP span")
        spans.add((trace, span))
        first, last = timestamp(counter["window_start"]), timestamp(counter["window_end"])
        require(counter["window_complete"] is True and first < timestamp(decision["timestamp"]) < last,
                f"{label} counter window is incomplete")
        calls = counter["calls"]
        completed = counter["completed"]
        require(type(calls) is type(completed) is int and 0 <= completed <= calls,
                f"{label} has invalid backend counts")

        # A denied-role retry may fail earlier, but must never reach the backend.
        if wanted["status"] == 403:
            require(calls == 0 and decision["forwarded"] is False, f"{label} forwarded a forbidden tool")
        if attempt["primary"]:
            allowed = wanted["status"] == 200
            require(attempt["status"] == decision["status"] == wanted["status"]
                    and decision["forwarded"] is allowed and calls == completed == int(allowed)
                    and decision["decision"] == ("allow" if allowed else "deny_before_forward")
                    and attempt["protocol_result"] == ("tool_result" if allowed else "tool_denied"),
                    f"{label} did not prove the expected tool result")
            primary[slot] = wanted["status"]

    require(set(primary) == set(plan["cases"]), "exactly one primary is required for all 18 cases")
    require(request_ids == gateway.keys() == backend.keys(), "gateway or backend receipts are unassigned")
    results = Counter(primary.values())
    return {
        "environment": plan["environment"], "primary_grants": results[200], "primary_refusals": results[403],
        "retries": retries, "unmatched_retries": unmatched, "primary_cases": primary,
        "status": "reconciled" if unmatched == 0 else "primary_reconciled_with_retry_gaps",
        "evidence_basis": "operator_normalized_receipts",
        "independent_source_review_required": True,
    }


def read(path):
    data = path.read_bytes()
    return json.loads(data), sha256(data).hexdigest()


def verify_native(result, bundle, binding_digest, bundle_digest, native, native_digest):
    require(native.get("review_mode") != "progress" and bundle.get("review_mode") != "progress",
            "progress evidence cannot close the native matrix")
    require(result["environment"] == "lab" and native["binding_sha256"] == binding_digest
            and native["bundle_sha256"] == bundle_digest and native["verified_primary_receipts"] == 18
            and native["independent_source_review_required"] is True,
            "native evidence receipt differs from the exact lab binding or verified attempts")
    requests = {item["slot"]: guid(item["request_id"]) for item in bundle["attempts"] if item["primary"]}
    require({slot: guid(entry["request_id"]) for slot, entry in native["native"].items()} == requests,
            "native receipt does not cover all exact primary requests")
    return {"native_receipt_sha256": native_digest, "native_primary_receipts": len(requests)}


def main(argv):
    if argv[:1] == ["offline-review"]:
        from federation_review import main as offline_review

        return offline_review(argv[1:])
    if argv[:1] == ["journal"]:
        from federation_journal import main as journal

        return journal(argv[1:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["plan", "collect-azure", "collect-backend", "verify"])
    parser.add_argument("--bindings", required=True, type=Path)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--collection", type=Path)
    parser.add_argument("--azure-receipt", type=Path)
    parser.add_argument("--native-receipt", type=Path)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        require((args.bundle is not None) == (args.action != "plan"), "--bundle is required for collection and verification")
        collect_action = args.action in ("collect-azure", "collect-backend")
        require((args.collection is not None) == collect_action, "--collection is required for collection")
        require((args.azure_receipt is not None) == (args.action == "collect-backend"),
                "--azure-receipt is required only for collect-backend")
        require(args.native_receipt is None or args.action == "verify", "--native-receipt is only used for verification")
        binding, binding_digest = read(args.bindings)
        result = make_plan(binding)
        incomplete = False
        if collect_action:
            from tenant_preflight import ReadFailure

            approved_tenant = guid(os.environ["LAB_TENANT"])
            for route in GATEWAYS:
                case = result["cases"][f"foundry/{route}/reader-lookup"]
                subscription = guid(os.environ[f"LAB_{route.upper()}_SUBSCRIPTION"])
                require(case["tenant_id"] == approved_tenant and case["subscription_id"] == subscription,
                        f"{route}: binding differs from the approved lab boundary")
            config, config_digest = read(args.collection)
            bundle, bundle_digest = read(args.bundle)
            require(bundle["environment"] == result["environment"], "collection bundle environment mismatch")
            try:
                if args.action == "collect-azure":
                    from federation_azure import collect
                    result = collect(result, config, bundle["attempts"])
                else:
                    from federation_backend import collect
                    azure, azure_digest = read(args.azure_receipt)
                    require(azure["environment"] == "lab" and not azure["gaps"]
                            and azure["bindings_sha256"] == binding_digest
                            and azure["bundle_sha256"] == bundle_digest,
                            "Azure receipt must cover this same binding and attempt bundle with no gaps")
                    result = collect(result, config, bundle["attempts"], azure["gateway"])
                    result["azure_receipt_sha256"] = azure_digest
            except ReadFailure as error:
                raise ValueError(f"Azure account read: {error.state}") from None
            result.update(environment="lab", bundle_sha256=bundle_digest, collection_sha256=config_digest)
            incomplete = bool(result["gaps"])
        if args.action == "verify":
            bundle, bundle_digest = read(args.bundle)
            require(bundle.get("review_mode") != "progress", "progress evidence cannot close the federation matrix")
            result = reconcile(result, bundle)
            result["bundle_sha256"] = bundle_digest
            if args.native_receipt is not None:
                from agent_audit import load_private

                native, native_digest = load_private(args.native_receipt)
                result.update(verify_native(result, bundle, binding_digest, bundle_digest, native, native_digest))
            elif result["environment"] == "lab":
                result["status"] = "primary_reconciled_native_evidence_required"
                incomplete = True
        result["bindings_sha256"] = binding_digest
        with args.out.open("x") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as exc:
        print(f"federation: {exc}", file=sys.stderr)
        return 2
    return 2 if incomplete else 0
