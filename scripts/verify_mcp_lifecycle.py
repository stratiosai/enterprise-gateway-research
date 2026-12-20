"""Verify projected APIM lifecycle events against explicit attempts and HTTP request spans."""
import argparse
from collections import defaultdict
from datetime import timedelta
import os
from pathlib import Path
import re

from agent_audit import hexid, load_private
from lab_cost import timestamp
from scenario import guid, utc, write_once

TERMINALS = {
    "ineligible_caller": ("decision", False, {403}),
    "method_not_allowed": ("decision", False, {405}),
    "unsupported_media_type": ("decision", False, {415}),
    "policy_denied": ("decision", False, {403}),
    "authentication_error": ("error", False, {401}),
    "throttle": ("error", False, {403, 429}),
    "backend_connection_error": ("error", True, range(500, 600)),
    "upstream_http_response": ("response", True, range(100, 600)),
}


def case_expectations(binding):
    cases = binding["cases"]
    if not 1 <= len(cases) <= 50:
        raise ValueError("provide one to 50 reviewed attempts")
    expected = {}
    for case in cases:
        identifier, status = guid(case["request_id"]), case["http_status"]
        stage, attempted, statuses = TERMINALS[case["outcome"]]
        if identifier in expected or type(status) is not int or status not in statuses:
            raise ValueError("duplicate attempt or unexpected status for the requested outcome")
        expected[identifier] = (stage, attempted, case["outcome"], status)
    return expected


def verify(binding, rows):
    start, end = (timestamp(binding[key]) for key in ("start", "end"))
    if (not re.fullmatch(r"eg-[a-f0-9]{12}", binding["run"])
            or binding["route"] not in {"catalog", "federation"}
            or not re.fullmatch(r"(?:[a-f0-9]{16}|[a-f0-9]{64})", binding["revision"])
            or not timedelta(0) < end - start <= timedelta(hours=2)
            or end > utc() or not isinstance(rows, list) or len(rows) > 200):
        raise ValueError("invalid run, revision, route, time window or result size")
    expected = case_expectations(binding)
    grouped = defaultdict(list)
    used_spans = {}
    gateway = binding["gateway"].lower()
    run = binding["run"]
    scope = re.fullmatch(rf"/subscriptions/([a-f0-9-]{{36}})/resourcegroups/rg-{run}"
                         rf"/providers/microsoft\.apimanagement/service/{run}-apim", gateway)
    if not scope:
        raise ValueError("bind the exact disposable APIM gateway")
    guid(scope[1])
    for row in rows:
        identifier = guid(row["request_id"])
        span = hexid(row["trace_id"], 32), hexid(row["http_span"], 16)
        if (identifier not in expected or row["run"] != binding["run"] or row["route"] != binding["route"]
                or row["gateway"].lower() != gateway or row["revision"] != binding["revision"]
                or not start <= timestamp(row["event_utc"]) < end
                or used_spans.setdefault(span, identifier) != identifier):
            raise ValueError("lifecycle event crossed the run boundary or reused a request span")
        grouped[identifier].append(row | {"span": span})

    results = []
    for identifier, (stage, attempted, outcome, status) in expected.items():
        events = grouped[identifier]
        forwards = [row for row in events if row["stage"] == "forward"]
        terminals = [row for row in events if row["stage"] == stage]
        matched = (
            len(events) == 1 + int(attempted) and len(forwards) == int(attempted) and len(terminals) == 1
            and all(row["http_status"] == status for row in events)
            and len({row["span"] for row in events}) == 1
        )
        if matched:
            terminal, = terminals
            expected_forwarding = "attempted" if attempted else "not_attempted"
            matched = (terminal["outcome"] == outcome and terminal["forwarding"] == expected_forwarding
                       and (terminal["reported_status"] == status or
                            (stage == "error" and terminal["reported_status"] == 0)))
        if matched and attempted:
            forward, = forwards
            matched = (forward["outcome"] == "forward_attempt" and forward["forwarding"] == "attempted"
                       and forward["reported_status"] is None
                       and timestamp(forward["event_utc"]) <= timestamp(terminal["event_utc"]))
        results.append({"request_id": identifier, "expected_outcome": outcome,
                        "status": "matched" if matched else "missing" if not events else "conflict",
                        "event_count": len(events)})
    return {"run": binding["run"], "attempts": results,
            "all_matched": all(result["status"] == "matched" for result in results),
            "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("binding", "projection", "out"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    args = parser.parse_args()
    try:
        binding, binding_hash = load_private(args.binding)
        rows, rows_hash = load_private(args.projection)
        receipt = verify(binding, rows) | {"binding_sha256": binding_hash, "projection_sha256": rows_hash}
        write_once(args.out, receipt)
        print(args.out)
        return 0 if receipt["all_matched"] else 2
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"MCP lifecycle verification stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
