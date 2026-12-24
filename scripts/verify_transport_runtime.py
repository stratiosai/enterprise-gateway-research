"""Join three synthetic MCP transport attempts to the approved runtime's terminal events."""
import argparse
from collections import defaultdict
from datetime import timedelta
import json
import os
from pathlib import Path
import re

from agent_audit import load_private
from lab_cost import timestamp
from scenario import guid, write_once
from transport import VERSION

ATTEMPTS = {
    "first": "result_yielded",
    "client_disconnect": "stream_closed_before_result",
    "fresh_request": "result_yielded",
}
THRESHOLDS = {"hold", "first_max", "gap_max", "timeout"}


def milliseconds(value, upper):
    return type(value) is int and 0 <= value <= upper


def verify_timing(probe, targets):
    if set(targets) != THRESHOLDS | {"completion_max"} or any(
            not milliseconds(value, 600000) or not value for value in targets.values()):
        raise ValueError("invalid reviewed transport timing targets")
    hold, first_max, gap_max, timeout, completion_max = (
        targets[name] for name in ("hold", "first_max", "gap_max", "timeout", "completion_max"))
    if not (200 <= hold <= 120000 and 2 * hold < timeout and first_max < timeout
            and gap_max < timeout and completion_max <= timeout):
        raise ValueError("inconsistent reviewed transport timing targets")
    settings = probe["threshold_ms"]
    if (settings != {name: targets[name] for name in THRESHOLDS}
            or any(type(value) is not int for value in settings.values())):
        raise ValueError("probe settings differ from reviewed transport timing targets")
    outcomes = {"client_disconnect": milliseconds(probe["client_disconnect"]["first_progress_ms"], first_max)}
    for attempt in ("first", "fresh_request"):
        row = probe[attempt]
        progress, heartbeats, completion = (row[key] for key in ("progress_ms", "heartbeat_ms", "completion_ms"))
        if (not isinstance(progress, list) or not isinstance(heartbeats, list)
                or not 2 <= len(progress) <= 1000 or not 1 <= len(heartbeats) <= 1000
                or not milliseconds(completion, timeout)
                or any(not milliseconds(stamp, completion) for stamp in progress + heartbeats)
                or progress != sorted(progress) or heartbeats != sorted(heartbeats)):
            raise ValueError("invalid transport event timings")
        arrivals = sorted(progress + heartbeats + [completion])
        max_gap = max(b - a for a, b in zip(arrivals, arrivals[1:]))
        if any(type(row[field]) is not int or row[field] != value for field, value in {
                "first_progress_ms": progress[0], "max_gap_ms": max_gap,
                "progress_events": len(progress), "heartbeats": len(heartbeats)}.items()):
            raise ValueError("stream timing summary does not match the recorded events")
        # Each timestamp is rounded to milliseconds. A difference can move by one millisecond.
        outcomes[attempt] = (progress[0] <= first_max and max_gap <= gap_max and completion <= completion_max
                             and 10 * (progress[-1] - progress[0] + 1) >= 7 * hold
                             and 10 * (completion - progress[-1] + 1) >= 3 * hold
                             and any(progress[0] < stamp < progress[-1] for stamp in heartbeats))
    return {"targets_met": all(outcomes.values()), "attempts": outcomes}


def verify(probe, rows, resource_id, app):
    start, finish = (timestamp(probe[field]) for field in ("started_utc", "finished_utc"))
    resource_id = resource_id.lower()
    match = re.fullmatch(r"/subscriptions/([a-f0-9-]{36})/resourcegroups/[^/]+/providers/"
                         r"microsoft\.app/(?:containerapps|managedenvironments)/[^/]+", resource_id)
    if not match or not re.fullmatch(r"[a-z][a-z0-9-]{0,31}", app):
        raise ValueError("invalid Container Apps evidence scope")
    guid(match[1])
    if (probe["protocol"] != VERSION or probe["client_disconnect"]["disconnect_after_progress"] is not True
            or not timedelta(0) < finish - start <= timedelta(hours=1) or len(rows) > 100):
        raise ValueError("invalid transport attempt receipt or evidence bounds")
    requests = {attempt: probe[attempt]["request_id"] for attempt in ATTEMPTS}
    if len(set(requests.values())) != len(ATTEMPTS) or any(
            not re.fullmatch(r"[a-f0-9]{32}", request) for request in requests.values()):
        raise ValueError("transport attempt IDs must be valid and distinct")

    by_request = defaultdict(list)
    for row in rows:
        occurred = timestamp(row["event_utc"])
        if (row["request_id"] not in requests.values() or row["app"] != app
                or row["resource_id"].lower() != resource_id or row["event"] != "transport_probe_terminal"
                or not start <= occurred <= finish + timedelta(seconds=30)):
            raise ValueError("runtime event falls outside the approved attempt, resource or UTC window")
        by_request[row["request_id"]].append((row["outcome"], occurred))

    results = {}
    for attempt, request in requests.items():
        observed = by_request[request]
        matched = len(observed) == 1 and observed[0][0] == ATTEMPTS[attempt]
        status = "matched" if matched else "conflict" if observed else "missing"
        results[attempt] = {"request_id": request, "status": status, "event_count": len(observed)}
        if matched:
            results[attempt]["event_utc"] = observed[0][1].isoformat()
    passed = all(result["status"] == "matched" for result in results.values())
    return {"server_cancellation_verified": passed, "attempts": results,
            "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("probe", "runtime", "out"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--resource-id", required=True)
    parser.add_argument("--app", required=True)
    parser.add_argument("--timing-targets", type=Path, help="Private, independently reviewed timing targets JSON")
    args = parser.parse_args()
    try:
        probe, probe_hash = load_private(args.probe)
        runtime, runtime_hash = load_private(args.runtime)
        receipt = verify(probe, runtime, args.resource_id, args.app)
        receipt["source_sha256"] = {"probe": probe_hash, "runtime": runtime_hash}
        if args.timing_targets:
            targets, targets_hash = load_private(args.timing_targets)
            receipt["timing"] = verify_timing(probe, targets)
            receipt["source_sha256"]["timing_targets"] = targets_hash
        write_once(args.out, receipt)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Transport runtime reconciliation stopped: {error}\n")
    timing_met = receipt.get("timing", {}).get("targets_met")
    print(json.dumps({"server_cancellation_verified": receipt["server_cancellation_verified"],
                      "timing_targets_met": timing_met,
                      "receipt": str(args.out)}))
    return 0 if receipt["server_cancellation_verified"] and timing_met is not False else 2


if __name__ == "__main__":
    raise SystemExit(main())
