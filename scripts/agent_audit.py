"""Reconcile Agent 365 audit projections to reviewed APIM decisions and HTTP spans."""
import argparse
from collections import Counter
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import stat

from scenario import guid, lab_cost, utc, write_once

TOOL_OPERATIONS = {"ExecuteToolBySDK", "ExecuteToolByGateway", "ExecuteToolByMCPServer"}
OPERATIONS = TOOL_OPERATIONS | {"InvokeAgent", "InferenceCall"}
AUDIT_FIELDS = ("Id", "OrganizationId", "TraceId", "OpId", "ParentId", "ConversationId",
                "AgentId", "TargetAgentId", "UserKey", "ToolName", "ErrorCode", "RequestId")


def audit_projection(item):
    """Project documented Graph fields and the inference-specific nested context."""
    meta = item.get("auditData") or {}
    if isinstance(meta, str):
        meta = json.loads(meta)
    if not isinstance(meta, dict):
        raise ValueError("unexpected Graph audit payload")
    dynamic = meta.get("dynamicProperties") or {}
    if not isinstance(dynamic, dict):
        raise ValueError("unexpected Graph audit dynamic properties")
    nested = meta | dynamic
    copilot = nested.get("CopilotEventData") or {}
    if not isinstance(copilot, dict):
        raise ValueError("unexpected CopilotEventData shape")
    keep = {field: item.get(field) for field in ("id", "createdDateTime", "operation", "service")}
    for key in AUDIT_FIELDS:
        values = [source[key] for source in (meta, dynamic) if isinstance(source.get(key), str) and source[key]]
        if item["operation"] == "InferenceCall" and key in ("TraceId", "OpId", "ParentId", "ConversationId"):
            if isinstance(copilot.get(key), str) and copilot[key]:
                values.append(copilot[key])
        if len(set(values)) > 1:
            raise ValueError(f"conflicting audit {key} fields")
        if values and len(values[0]) <= 256:
            keep[key] = values[0]
    return keep


def hexid(value, width):
    if not isinstance(value, str) or not re.fullmatch(f"[a-fA-F0-9]{{{width}}}", value) or int(value, 16) == 0:
        raise ValueError("missing or invalid full W3C trace or span ID")
    return value.lower()


def optional_guid(value):
    try:
        return guid(value)
    except (ValueError, AttributeError, TypeError):
        return None


def event(row):
    operation = row["operation"]
    parent = row.get("ParentId")
    if operation == "InvokeAgent" and parent == "0" * 16:
        parent = None
    return {
        "id": guid(row.get("Id") or row["id"]), "operation": operation,
        "trace": hexid(row["TraceId"], 32), "span": hexid(row["OpId"], 16),
        "parent": hexid(parent, 16) if parent else None,
        "tenant": guid(row["OrganizationId"]),
        "timestamp": lab_cost.timestamp(row["createdDateTime"]), "conversation": row["ConversationId"],
        "agent": guid(row["TargetAgentId"] if operation == "InvokeAgent" else row["AgentId"]),
        "actor": optional_guid(row.get("UserKey")) if operation == "InvokeAgent" else None,
        "tool": row.get("ToolName"),
    }


def link_case(case, gateway, rows, start, end, tenant):
    relevant = [row for row in rows if isinstance(row.get("TraceId"), str)
                and row["TraceId"].lower() == gateway["trace_id"]]
    if not relevant:
        return {"status": "missing", "reason": "no_full_trace_match"}
    events = []
    inference_gaps = 0
    for row in relevant:
        try:
            events.append(event(row))
        except (KeyError, TypeError, ValueError, AttributeError):
            if row["operation"] == "InferenceCall":
                inference_gaps += 1
            else:
                return {"status": "incomplete", "reason": "missing_or_invalid_audit_fields"}
    if any(e["tenant"] != tenant or not start <= e["timestamp"] <= end for e in events):
        return {"status": "conflict", "reason": "audit_boundary_disagrees"}
    if len({e["id"] for e in events}) != len(events) or len({e["span"] for e in events}) != len(events):
        return {"status": "ambiguous", "reason": "reused_audit_event_or_span"}

    agent = guid(case["agent_id"])
    candidates = [e for e in events if e["operation"] in TOOL_OPERATIONS
                  and e["tool"] == case["audit_tool"] and e["agent"] == agent]
    if not candidates:
        return {"status": "missing", "reason": "no_expected_tool_for_agent"}
    direct = [e for e in candidates if e["span"] == gateway["http_parent_id"]]
    if not direct and any(e["operation"] in TOOL_OPERATIONS and e["span"] == gateway["http_parent_id"]
                          for e in events):
        return {"status": "conflict", "reason": "http_parent_points_to_different_tool"}
    if len(direct) != 1 and len(candidates) != 1:
        return {"status": "ambiguous", "reason": "multiple_tool_spans_without_exact_parent"}
    tool = (direct or candidates)[0]
    invocations = [e for e in events if e["operation"] == "InvokeAgent" and e["span"] == tool["parent"]]
    if not invocations:
        return {"status": "incomplete", "reason": "tool_parent_invocation_not_evidenced"}
    invocation = invocations[0]
    if invocation["actor"] is None:
        return {"status": "incomplete", "reason": "invocation_actor_not_evidenced"}
    if (invocation["agent"] != agent or invocation["actor"] != gateway["actor_id"]
            or not isinstance(invocation["conversation"], str) or not invocation["conversation"].strip()
            or invocation["conversation"] != tool["conversation"]):
        return {"status": "conflict", "reason": "invocation_actor_agent_or_conversation_disagrees"}

    inference = [e["id"] for e in events if e["operation"] == "InferenceCall"
                 and e["parent"] == invocation["span"] and e["conversation"] == invocation["conversation"]
                 and e["agent"] == agent]
    status = "matched" if direct else "contextual"
    return {"status": status, "reason": "apim_parent_is_tool_span" if direct else "shared_trace_only",
            "invocation_record_id": invocation["id"], "tool_record_id": tool["id"],
            "inference_record_ids": sorted(inference), "incomplete_inference_records": inference_gaps,
            "gateway_decision": gateway["decision"]}


def reconcile(binding, gateways, audit):
    start, end = [lab_cost.timestamp(binding[field]) for field in ("start", "end")]
    tenant = guid(binding["tenant_id"])
    if (not re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"]) or not timedelta(0) < end - start <= timedelta(hours=2)
            or end > utc() or not 1 <= len(binding["cases"]) <= 100 or len(audit) > 5000):
        raise ValueError("invalid bounded audit run or evidence size")
    gateway_by_id = {guid(row["request_id"]): row for row in gateways}
    if (len(gateway_by_id) != len(gateways)
            or set(gateway_by_id) != {guid(case["request_id"]) for case in binding["cases"]}
            or len(gateways) != len(binding["cases"])):
        raise ValueError("gateway rows and approved cases must correspond one-to-one")
    rows = [row for row in audit if row.get("operation") in OPERATIONS]
    links = []
    signatures = set()
    for case in binding["cases"]:
        request = guid(case["request_id"])
        gateway = gateway_by_id[request].copy()
        gateway["trace_id"] = hexid(gateway["trace_id"], 32)
        parent = gateway.get("http_parent_id")
        gateway["http_parent_id"] = hexid(parent, 16) if parent else None
        signature = gateway["trace_id"], hexid(gateway["span_id"], 16)
        if (signature in signatures or signature[1] == gateway["http_parent_id"]
                or guid(gateway["tenant_id"]) != tenant
                or not start <= lab_cost.timestamp(gateway["timestamp"]) <= end
                or gateway["gateway_id"].lower() != case["gateway_id"].lower()
                or guid(gateway["actor_id"]) != guid(case["actor_id"])
                or guid(gateway["client_id"]) != guid(case["client_id"])
                or gateway["tool"] != case["apim_tool"] or gateway["decision"] != case["decision"]
                or gateway["decision"] not in ("allow", "deny_before_forward")):
            raise ValueError("APIM receipt disagrees with the approved run or reuses a span")
        signatures.add(signature)
        gateway["actor_id"] = guid(gateway["actor_id"])
        links.append({"request_id": request} | link_case(case, gateway, rows, start, end, tenant))

    # One tool execution cannot prove two attempts, even when they share a trace.
    reused = Counter(link["tool_record_id"] for link in links if link["status"] == "matched")
    for link in links:
        if link["status"] == "matched" and reused[link["tool_record_id"]] > 1:
            link.update(status="ambiguous", reason="tool_record_reused_by_distinct_requests")
    return {"run": binding["run"], "links": links, "counts": Counter(link["status"] for link in links),
            "independent_source_review_required": True}



def load_private(path):
    with path.open("rb") as handle:
        attributes = os.fstat(handle.fileno())
        if not stat.S_ISREG(attributes.st_mode) or attributes.st_mode & 0o077:
            raise ValueError("audit evidence inputs must be private regular files")
        payload = handle.read(8_000_001)
    if len(payload) > 8_000_000:
        raise ValueError("audit evidence input exceeded size limit")
    return json.loads(payload), sha256(payload).hexdigest()


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binding", "gateway", "audit", "out"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    args = parser.parse_args()
    try:
        data = {name: load_private(getattr(args, name)) for name in ("binding", "gateway", "audit")}
        receipt = reconcile(data["binding"][0], data["gateway"][0]["gateway"], data["audit"][0])
        receipt["source_sha256"] = {name: hashed for name, (_, hashed) in data.items()}
        write_once(args.out, receipt)
        print(json.dumps({"run": receipt["run"], "counts": receipt["counts"], "receipt": str(args.out)}))
        return 0 if receipt["counts"].get("matched") == len(receipt["links"]) else 2
    except (OSError, ValueError, KeyError, AttributeError, TypeError) as error:
        parser.exit(2, f"Agent audit reconciliation stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
