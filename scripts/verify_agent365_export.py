"""Validate Agent 365 routing for the expected OTLP spans and destinations."""

import argparse
import json
from pathlib import Path
import re

SPAN = re.compile(r"^(?!0{16}$)[0-9a-f]{16}$")
SINKS = {"flashpoint", "sentinel", "esp"}


def verify(status, response, spans, sinks):
    if not spans or len(spans) != len(set(spans)) or any(not SPAN.fullmatch(span) for span in spans):
        raise ValueError("expected distinct nonzero OTLP span IDs")
    if not sinks or not set(sinks) <= SINKS:
        raise ValueError("specify the destinations required for this approved test")
    if status != 200:
        raise ValueError(f"export request returned HTTP {status}")
    rejected = response["partialSuccess"]["rejectedSpans"]
    if type(rejected) is not int or rejected != 0:
        raise ValueError("the partial-success summary did not confirm zero rejected spans")
    actual = {}
    for record in response["results"]:
        span = record["spanId"]
        if span in actual:
            raise ValueError("export receipt contains a duplicate span")
        actual[span] = record["sinks"]
    if set(actual) != set(spans):
        raise ValueError("export receipt differs from the expected span IDs")
    for span in spans:
        for sink in sinks:
            route = actual[span].get(sink, {})
            status = route.get("status")
            if status != "sent":
                observed = status if status in {"rejected", "not_routed"} else "missing_or_unknown"
                reason = route.get("reason")
                if not isinstance(reason, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,60}", reason):
                    reason = "unreported"
                raise ValueError(f"{sink} routing status {observed} ({reason})")
    return {"routing_accepted": True, "span_count": len(spans),
            "required_sinks": sorted(set(sinks)), "destination_readback_verified": False}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--http-status", required=True, type=int)
    parser.add_argument("--response", required=True, type=Path)
    parser.add_argument("--span-id", required=True, action="append")
    parser.add_argument("--require-sink", required=True, action="append", choices=sorted(SINKS))
    args = parser.parse_args()
    try:
        if args.response.stat().st_size > 1024 * 1024:
            raise ValueError("export receipt is larger than 1 MiB")
        with args.response.open() as source:
            result = verify(args.http_status, json.load(source), args.span_id, args.require_sink)
        print(json.dumps(result))
    except (OSError, AttributeError, KeyError, TypeError, ValueError) as error:
        parser.exit(2, f"Agent 365 export was not verified: {error}\n")


if __name__ == "__main__":
    main()
