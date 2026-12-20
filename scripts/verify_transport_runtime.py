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
    args = parser.parse_args()
    try:
        probe, probe_hash = load_private(args.probe)
        runtime, runtime_hash = load_private(args.runtime)
        receipt = verify(probe, runtime, args.resource_id, args.app)
        receipt["source_sha256"] = {"probe": probe_hash, "runtime": runtime_hash}
        write_once(args.out, receipt)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Transport runtime reconciliation stopped: {error}\n")
    print(json.dumps({"server_cancellation_verified": receipt["server_cancellation_verified"],
                      "receipt": str(args.out)}))
    return 0 if receipt["server_cancellation_verified"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
