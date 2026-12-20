"""Reconcile the isolated Agent 365 server block, restore and direct-origin proof."""

import argparse
from datetime import timedelta
import os
from pathlib import Path
import re
from xml.etree.ElementTree import ParseError

from agent_audit import load_private
from guard_policy import etag, policy, prepare, resource_id, tree
from lab_cost import timestamp
from scenario import checkpoint_once, guid, rg_scope, utc

V2_SKUS = {"basicv2", "standardv2", "premiumv2"}
PHASES = ("baseline", "blocked", "restored")
CASES = ("baseline", "blocked", "unrelated", "direct", "restored")
POLICY_WRITE = "microsoft.apimanagement/service/apis/policies/write"


def distinct_rows(rows, key, expected):
    indexed = {row[key]: row for row in rows}
    if len(indexed) != len(rows) or set(indexed) != set(expected):
        raise ValueError(f"missing, duplicate or unexpected {key} evidence")
    return indexed


def verify_policies(binding, evidence, start, end):
    bound = resource_id(binding, binding["api_id"]).lower()
    snapshots = distinct_rows(evidence["policy_snapshots"], "phase", PHASES)
    captured = [timestamp(snapshots[phase]["utc"]) for phase in PHASES]
    if not start <= captured[0] < captured[1] < captured[2] < end:
        raise ValueError("policy snapshots are outside the drill window or out of sequence")
    for row in snapshots.values():
        if row["resource"].lower() != bound:
            raise ValueError("policy snapshot belongs to another resource")
        etag(row["etag"])
    baseline, blocked, restored = (snapshots[phase] for phase in PHASES)
    if blocked["etag"] in {baseline["etag"], restored["etag"]}:
        raise ValueError("blocked policy must have a distinct ETag")
    _, removed = prepare(baseline["xml"], blocked["xml"], baseline["xml"], profile=binding["policy_profile"])
    if removed != 1 or tree(policy(baseline["xml"])) != tree(policy(restored["xml"])):
        raise ValueError("expected exactly the scoped server block followed by restored baseline policy")

    writes = distinct_rows(evidence["policy_writes"], "phase", ("blocked", "restored"))
    operations = set()
    for phase, lower, upper in zip(PHASES[1:], captured[:-1], captured[1:], strict=True):
        write = writes[phase]
        reference = guid(write["operation_id"])
        if (reference in operations or write["resource"].lower() != bound
                or write["operation"].lower() != POLICY_WRITE or write["status"].lower() != "succeeded"
                or guid(write["actor_app_id"]) != guid(binding["operator_app_id"])
                or not lower < timestamp(write["utc"]) <= upper):
            raise ValueError("policy write does not identify the approved Agent 365 service identity and scoped transition")
        operations.add(reference)
    return captured, writes


def verify_requests(binding, evidence, gateway, captured, writes, start, end):
    calls = distinct_rows(evidence["client_calls"], "case", CASES)
    log_cases = tuple(case for case in CASES if case != "direct")
    logs = distinct_rows(evidence["gateway_logs"], "case", log_cases)
    backend = distinct_rows(evidence["backend_counts"], "case", CASES)
    block_time, restore_time = (timestamp(writes[phase]["utc"]) for phase in PHASES[1:])
    windows = {"baseline": (captured[0], block_time), "blocked": (captured[1], restore_time),
               "unrelated": (captured[1], restore_time), "direct": (captured[1], restore_time),
               "restored": (captured[2], end)}
    api = binding["api_id"]
    success = {"baseline", "unrelated", "restored"}
    attempts, requests = set(), set()
    for case in CASES:
        call = calls[case]
        attempt = guid(call["attempt_id"])
        fired = timestamp(call["utc"])
        lower, upper = windows[case]
        expected_endpoint = ("origin" if case == "direct" else "unrelated" if case == "unrelated" else "gateway")
        if (attempt in attempts or not lower <= fired < upper
                or call["endpoint_sha256"] != binding["endpoints"][expected_endpoint]
                or call["caller_sha256"] != binding["caller_sha256"] or call["method"] != "tools/call"
                or call["tool"] != (binding["unrelated_tool"] if case == "unrelated" else binding["tool"])):
            raise ValueError("attempt is duplicated or differs in caller, endpoint or phase")
        attempts.add(attempt)

        counts = backend[case]
        count_start, count_end, waterline = (timestamp(counts[field]) for field in ("start", "end", "complete_through"))
        expected_backend = binding["unrelated_backend"] if case == "unrelated" else binding["backend"]
        if (guid(counts["attempt_id"]) != attempt or counts["resource"].lower() != expected_backend.lower()
                or not start <= count_start <= fired < count_end <= waterline <= end
                or type(counts["executions"]) is not int or counts["executions"] != int(case in success)):
            raise ValueError("backend counts lack an exact attempt, complete observation window or expected execution count")
        if case == "direct":
            if (call["http_status"] not in (401, 403) or call["error_code"] != binding["direct_denial_code"]
                    or call.get("gateway_request_id") is not None):
                raise ValueError("direct control needs the expected refusal from the approved origin")
            continue

        event = logs[case]
        request = guid(call["gateway_request_id"])
        event_time = timestamp(event["utc"])
        status = 200 if case in success else 403
        expected_api = binding["unrelated_api"] if case == "unrelated" else api
        if (request in requests or guid(event["request_id"]) != request or event["gateway"].lower() != gateway
                or event["api_id"] != expected_api or not fired <= event_time < upper or event_time >= count_end
                or call["http_status"] != status or event["http_status"] != status
                or event["sent_backend"] is not (case in success)):
            raise ValueError("gateway evidence disagrees with the exact call, route, forwarding or phase")
        requests.add(request)
        if case in success and call["tool_result"] != "success":
            raise ValueError("HTTP 200 must include a successful synthetic tool result")
        if case == "blocked" and (
            call["error_code"] != "AccessBlockedByGateway" or call["error_target"] != api
            or guid(call["error_correlation_id"]) != guid(call["error_header_correlation_id"])
        ):
            raise ValueError("blocked request lacks the documented Agent 365 response")


def verify(binding, evidence):
    run = binding["run"]
    if not re.fullmatch(r"eg-[a-f0-9]{12}", run) or binding["sku"].lower() not in V2_SKUS:
        raise ValueError("proof requires an isolated APIM v2 lab")
    guid(binding["subscription_id"])
    backend_prefix = re.escape(rg_scope(binding).lower()) + r"/providers/[a-z0-9.]+/[a-z0-9-]+/[a-z0-9._-]+"
    if any(not re.fullmatch(backend_prefix, binding[key].lower()) for key in ("backend", "unrelated_backend")):
        raise ValueError("proof backends must be bound to disposable resources in the run group")
    if (not re.fullmatch(r"[a-z][a-z0-9-]{1,63}", binding["unrelated_api"])
            or binding["unrelated_api"] == binding["api_id"]):
        raise ValueError("unrelated control must use a distinct reviewed API")
    if (set(binding["endpoints"]) != {"gateway", "origin", "unrelated"} or len(set(binding["endpoints"].values())) != 3
            or any(not re.fullmatch(r"[a-f0-9]{64}", value)
                   for value in (*binding["endpoints"].values(), binding["caller_sha256"]))
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_.-]{1,63}", binding["direct_denial_code"])):
        raise ValueError("invalid reviewed endpoint, caller or direct-denial binding")
    start, end = (timestamp(binding[key]) for key in ("start", "end"))
    if not timedelta() < end - start <= timedelta(hours=2) or end > utc():
        raise ValueError("proof needs a complete UTC window no longer than two hours")
    gateway = resource_id(binding, binding["api_id"]).lower().split("/apis/")[0]
    captured, writes = verify_policies(binding, evidence, start, end)
    verify_requests(binding, evidence, gateway, captured, writes, start, end)
    return {"run": run, "api_id": binding["api_id"],
            "policy_writes": [guid(writes[phase]["operation_id"]) for phase in PHASES[1:]], "checks": list(CASES),
            "isolated_server_cycle_matched": True, "live_source_review_required": True,
            "off_network_vendor_paths": "out_of_scope"}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("binding", "projection", "out"):
        parser.add_argument(f"--{field}", type=Path, required=True)
    args = parser.parse_args()
    try:
        binding, binding_hash = load_private(args.binding)
        evidence, evidence_hash = load_private(args.projection)
        result = verify(binding, evidence)
        checkpoint_once(args.out, result | {"binding_sha256": binding_hash, "projection_sha256": evidence_hash})
        print(args.out)
    except (OSError, ValueError, ParseError, KeyError, TypeError, AttributeError, IndexError) as error:
        parser.exit(2, f"Agent 365 block proof stopped: {error}.\n")


if __name__ == "__main__":
    main()
