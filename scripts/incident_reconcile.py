"""Reconcile reviewed MCP attempts with gateway, workload, agent and commit receipts."""
import argparse
from collections import Counter, defaultdict
from datetime import timedelta
import os
from pathlib import Path
import re

from agent_audit import hexid, load_private
from lab_cost import timestamp
from scenario import guid, utc, write_once

RESULTS = {
    "read_result": (200, "tool_result", "result"),
    "read_tool_error": (200, "tool_error", "tool_error"),
    "denied_before_forward": (403, "gateway_denied", "not_invoked"),
    "timeout_after_commit": (None, "timeout", "committed"),
    "write_replay": (200, "receipt", "replayed"),
}
WRITES = {"timeout_after_commit", "write_replay"}
SOURCES = {"client": "case_ref", "gateway": "case_ref", "backend": "request_id",
           "agent": "request_id", "commits": "operation_id"}


def bind_plan(plan):
    run = plan["run"]
    start, end = (timestamp(plan[key]) for key in ("start", "end"))
    gateway = plan["gateway_id"].lower()
    scope = re.fullmatch(rf"/subscriptions/([a-f0-9-]{{36}})/resourcegroups/rg-{run}"
                         rf"/providers/microsoft\.apimanagement/service/{run}-apim", gateway)
    if (not re.fullmatch(r"eg-[a-f0-9]{12}", run) or not scope
            or not timedelta(0) < end - start <= timedelta(hours=2) or end > utc()
            or not 1 <= len(plan["attempts"]) <= 100):
        raise ValueError("invalid disposable APIM binding or evidence window")
    guid(scope[1])
    attempts = {}
    operations = defaultdict(list)
    for attempt in plan["attempts"]:
        case = guid(attempt["case_ref"])
        expected = attempt["expected"]
        if (case in attempts or expected not in RESULTS
                or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,120}", attempt["tool"])
                or not re.fullmatch(r"(?:[a-f0-9]{16}|[a-f0-9]{64})", attempt["policy_revision"])):
            raise ValueError("attempt contains a reused case or an invalid tool, outcome or revision")
        normalized = attempt | {"case_ref": case, "actor_id": guid(attempt["actor_id"]),
                                "client_id": guid(attempt["client_id"])}
        if attempt.get("agent_id"):
            normalized["agent_id"] = guid(attempt["agent_id"])
        if expected in WRITES:
            normalized["operation_id"] = guid(attempt["operation_id"])
            operations[normalized["operation_id"]].append(normalized)
        elif attempt.get("operation_id"):
            raise ValueError("only a write attempt may declare a business operation")
        attempts[case] = normalized
    for related in operations.values():
        if (sum(row["expected"] == "timeout_after_commit" for row in related) != 1
                or sum(row["expected"] == "write_replay" for row in related) < 1
                or len({(row["actor_id"], row["client_id"], row["tool"]) for row in related}) != 1):
            raise ValueError("a write group needs one primary timeout and same-caller retries")
    return gateway, start, end, attempts


def by_source(packet, run, start, end):
    indexes = {}
    for source, field in SOURCES.items():
        rows = packet.get(source, [])
        if not isinstance(rows, list) or len(rows) > 300:
            raise ValueError("unsupported source evidence size")
        indexed = defaultdict(list)
        for row in rows:
            if (row["run"] != run or not start <= timestamp(row["utc"]) < end
                    or not isinstance(row["source_ref"], str) or not row["source_ref"].strip()):
                raise ValueError(f"{source} evidence is outside the run boundary or lacks its source reference")
            indexed[guid(row[field])].append(row)
        indexes[source] = indexed
    return indexes


def check_attempt(wanted, gateway_id, client, edge, backend, agent, ledger):
    expected = wanted["expected"]
    http, protocol, outcome = RESULTS[expected]
    forwarded = expected != "denied_before_forward"
    request = guid(edge["request_id"])
    if (edge["gateway_id"].lower() != gateway_id or edge["policy_revision"] != wanted["policy_revision"]
            or guid(edge["actor_id"]) != wanted["actor_id"] or guid(edge["client_id"]) != wanted["client_id"]
            or edge["tool"] != wanted["tool"] or edge["decision"] != ("allow" if forwarded else "deny_before_forward")
            or edge["forwarded"] is not forwarded):
        return "gateway_decision_scope_or_forwarding_disagrees"
    if (client["http_status"] != http or client["protocol_result"] != protocol
            or ((client["request_id"] is not None or http is not None) and guid(client["request_id"]) != request)
            or (http is not None and edge["http_status"] != http)):
        return "client_transport_or_protocol_disagrees"
    if (backend["outcome"] != outcome or backend["window_complete"] is not True
            or type(backend["calls"]) is not int or backend["calls"] != int(forwarded)):
        return "backend_count_or_result_disagrees"
    if len({row["source_ref"] for row in (client, edge, backend, agent, ledger) if row}) != 3 + bool(agent) + bool(ledger):
        return "independent_sources_required"
    if agent and (agent["status"] != "matched" or guid(agent["agent_id"]) != wanted.get("agent_id")
                  or not agent.get("tool_record_id") or not agent.get("invocation_record_id")
                  or guid(agent["actor_id"]) != wanted["actor_id"] or agent["gateway_decision"] != edge["decision"]):
        return "agent_link_is_incomplete_or_conflicting"
    if agent:
        guid(agent["invocation_record_id"])
    if expected in WRITES:
        key = wanted["operation_id"]
        if (guid(backend["operation_id"]) != key or type(ledger["commits"]) is not int or ledger["commits"] != 1
                or guid(backend["receipt_id"]) != guid(ledger["receipt_id"])):
            return "durable_commit_or_retry_receipt_disagrees"
        original = guid(ledger["original_request_id"])
        committed_at = timestamp(ledger["utc"])
        if committed_at > min(timestamp(backend["utc"]), timestamp(client["utc"])):
            return "durable_commit_does_not_precede_the_reported_outcome"
        if expected == "timeout_after_commit":
            if (request != original or committed_at < timestamp(edge["utc"])
                    or edge["http_status"] not in {None, 200, 499, 502, 504}):
                return "timeout_does_not_match_original_commit"
        elif (request == original or committed_at > timestamp(edge["utc"])
              or guid(client["receipt_id"]) != guid(ledger["receipt_id"])):
            return "retry_reused_request_or_returned_different_receipt"
    return None


def reconcile(plan, packet):
    gateway_id, start, end, wanted = bind_plan(plan)
    indexes = by_source(packet, plan["run"], start, end)
    used = {name: set() for name in SOURCES}
    apim_requests = Counter()
    spans = Counter()
    request_spans = {}
    for rows in indexes["gateway"].values():
        for row in rows:
            request = guid(row["request_id"])
            span = hexid(row["trace_id"], 32), hexid(row["span_id"], 16)
            apim_requests[request] += 1
            spans[span] += 1
            request_spans[request] = span
    agent_tools = Counter(guid(row["tool_record_id"]) for rows in indexes["agent"].values() for row in rows
                          if row.get("tool_record_id"))

    results = []
    for case, attempt in wanted.items():
        selected = {}
        keys = {"client": case, "gateway": case}
        gateway_rows = indexes["gateway"][case]
        if len(gateway_rows) == 1:
            request = guid(gateway_rows[0]["request_id"])
            keys["backend"] = request
            if attempt.get("agent_id"):
                keys["agent"] = request
        if attempt["expected"] in WRITES:
            keys["commits"] = attempt["operation_id"]
        for name, key in keys.items():
            used[name].add(key)
            selected[name] = indexes[name][key]
        result = {"case_ref": case, "expected": attempt["expected"]}
        if any(len(rows) > 1 for rows in selected.values()):
            result |= {"status": "ambiguous", "reason": "duplicate_source_records"}
        elif any(not rows for rows in selected.values()):
            result |= {"status": "missing", "reason": "required_evidence_missing"}
        else:
            edge = gateway_rows[0]
            agent = selected.get("agent", [None])[0]
            if (apim_requests[request] != 1 or spans[request_spans[request]] != 1
                    or (agent and agent.get("tool_record_id") and agent_tools[guid(agent["tool_record_id"])] != 1)):
                result |= {"status": "ambiguous", "reason": "reused_gateway_request_span_or_agent_tool"}
            else:
                reason = check_attempt(attempt, gateway_id, selected["client"][0], edge, selected["backend"][0],
                                       agent, selected.get("commits", [None])[0])
                result |= {"status": "conflict" if reason else "matched", "request_id": request}
                if reason:
                    result["reason"] = reason
        results.append(result)
    unmatched = {name: sum(len(rows) for key, rows in values.items() if key not in used[name])
                 for name, values in indexes.items()}
    counts = Counter(row["status"] for row in results)
    return {"run": plan["run"], "attempts": results, "counts": counts, "unmatched": unmatched,
            "reconciled": counts["matched"] == len(wanted) and not any(unmatched.values()),
            "independent_source_review_required": True}


def main(argv=None):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("binding", "packet", "out"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        plan, plan_digest = load_private(args.binding)
        packet, packet_digest = load_private(args.packet)
        receipt = reconcile(plan, packet) | {"binding_sha256": plan_digest, "packet_sha256": packet_digest}
        write_once(args.out, receipt)
        print(args.out)
        return 0 if receipt["reconciled"] else 2
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Incident reconciliation stopped: {error}\n")
