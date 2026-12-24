"""Check exact gateway and backend coverage for an ordinary HTTP API proof."""

import argparse
from datetime import timedelta
import re
from pathlib import Path
from urllib.parse import urlsplit

from catalog_release import APIM_ROUTE
from lab_cost import timestamp
from scenario import checkpoint_once, guid
from verify_sse_path import load_private

CASES = {"allowed": (200, 200), "denied": (403, None)}
GATEWAY_FIELDS = {"resource_id", "api", "operation", "revision", "method", "url", "request_id", "utc",
                  "status", "backend_status"}
BACKEND_FIELDS = {"resource_id", "request_id", "utc", "status"}


def verify(binding, packet, observed):
    started, finished = (timestamp(binding[field]) for field in ("started_utc", "finished_utc"))
    route = APIM_ROUTE.fullmatch(binding["api_id"])
    endpoint = urlsplit(binding["url"])
    operation = binding["operation"]
    runtime = binding["backend_resource_id"].lower()
    if (route is None or endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password
            or endpoint.query or endpoint.fragment or not endpoint.path.startswith("/")
            or not re.fullmatch(r"[A-Za-z0-9_-]{1,100}", operation)
            or not re.fullmatch(r"[1-9][0-9]*", binding["revision"])
            or binding["method"] not in {"GET", "HEAD"} or not runtime.startswith("/subscriptions/")
            or not timedelta(0) < finished - started <= timedelta(hours=1) or finished > observed):
        raise ValueError("invalid API, backend, read method or evidence window")
    ids = {case: guid(value) for case, value in binding["requests"].items()}
    if set(ids) != CASES.keys() or len(set(ids.values())) != len(CASES):
        raise ValueError("use distinct allowed and denied gateway request IDs")

    gateway, api = binding["api_id"].lower().rsplit("/apis/", 1)
    if set(packet) != {"gateway", "backend", "coverage"}:
        raise ValueError("use only metadata-only gateway, backend and coverage projections")
    coverage = packet["coverage"]
    if set(coverage) != {"backend_resource_id", "query_start_utc", "query_end_utc", "observed_at",
                         "pagination_complete", "sampling_disabled", "requested_ids", "row_count"}:
        raise ValueError("incomplete backend coverage projection")
    if (coverage["backend_resource_id"].lower() != runtime
            or timestamp(coverage["query_start_utc"]) > started
            or timestamp(coverage["query_end_utc"]) < finished
            or not timestamp(coverage["query_end_utc"]) <= timestamp(coverage["observed_at"]) <= observed
            or coverage["pagination_complete"] is not True or coverage["sampling_disabled"] is not True
            or not isinstance(coverage["requested_ids"], list) or len(coverage["requested_ids"]) != len(CASES)
            or {guid(value) for value in coverage["requested_ids"]} != set(ids.values())
            or type(coverage["row_count"]) is not int or coverage["row_count"] != len(packet["backend"])):
        raise ValueError("backend query must cover both request IDs and the full unsampled window")
    if not isinstance(packet["gateway"], list) or not isinstance(packet["backend"], list):
        raise ValueError("gateway and backend rows must be arrays")
    if len(packet["gateway"]) != 2 or len(packet["backend"]) != 1:
        raise ValueError("expected two gateway rows and one forwarded backend row")

    apim_rows = {}
    for row in packet["gateway"]:
        if set(row) != GATEWAY_FIELDS:
            raise ValueError("gateway row contains fields outside the metadata projection")
        request = guid(row["request_id"])
        if (request not in ids.values() or request in apim_rows
                or row["resource_id"].lower() != gateway or row["api"].lower() != api
                or row["operation"] != operation or row["revision"] != binding["revision"]
                or row["url"] != binding["url"] or row["method"] != binding["method"]
                or not started <= timestamp(row["utc"]) <= finished or type(row["status"]) is not int
                or row["backend_status"] is not None and type(row["backend_status"]) is not int):
            raise ValueError("gateway event differs from the bound request, route or window")
        apim_rows[request] = row
    for case, (status, backend_status) in CASES.items():
        row = apim_rows[ids[case]]
        if (row["status"], row["backend_status"]) != (status, backend_status):
            raise ValueError("gateway result differs from the reviewed allow or pre-forward deny")

    backend, = packet["backend"]
    if (set(backend) != BACKEND_FIELDS or backend["resource_id"].lower() != runtime
            or guid(backend["request_id"]) != ids["allowed"] or type(backend["status"]) is not int or backend["status"] != 200
            or not started <= timestamp(backend["utc"]) <= finished):
        raise ValueError("backend event does not independently match the allowed request")
    return {"api_id": binding["api_id"], "operation": operation, "requests": ids,
            "allow_joined": True, "denied_backend_events": 0, "verified_in_supplied_projection": True}


def main():
    from scenario import utc

    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binding", "packet", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reviewed-binding-sha256", required=True)
    args = parser.parse_args()
    try:
        binding, binding_sha = load_private(args.binding)
        if binding_sha != args.reviewed_binding_sha256:
            raise ValueError("binding differs from the reviewed digest")
        packet, packet_sha = load_private(args.packet)
        result = verify(binding, packet, utc())
        checkpoint_once(args.out, result | {"binding_sha256": binding_sha, "packet_sha256": packet_sha})
    except (KeyError, OSError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f"HTTP evidence stopped: {error}.\n")


if __name__ == "__main__":
    main()
