"""Reconcile approved client coverage scope with independently reviewed observations."""

import argparse
from collections import Counter
from datetime import timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re

from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc

CLASSES = {"app-only", "browser", "managed-desktop", "unsupported-agent"}
DIMENSIONS = ("discovery", "enrollment", "enforcement", "telemetry", "correlation")
SOURCES = {"registry", "directory", "apim", "byo-gateway", "application", "purview",
           "agent365", "defender-xdr", "defender-endpoint", "sentinel", "client"}
STATES = {"observed", "permission-denied", "unsupported", "no-events", "stale", "unknown"}
ALIAS = re.compile(r"[a-z][a-z0-9-]{1,63}")


def source_file(root, observation):
    relative = Path(observation["artifact"])
    path = root / relative
    if relative.is_absolute() or ".." in relative.parts or path.resolve() != path or not path.is_relative_to(root):
        raise ValueError("coverage artifact must be in the private evidence root")
    payload = bounded_file(path, 4_000_000, private=True)
    if sha256(payload).hexdigest() != observation["sha256"]:
        raise ValueError("coverage evidence differs from its recorded SHA-256")
    return observation["sha256"]


def native_reference(row):
    key = row["native_key"]
    if re.fullmatch(r"[a-fA-F0-9]{32}:[a-fA-F0-9]{16}", key):
        trace, span = key.split(":")
        if int(trace, 16) and int(span, 16):
            return key.lower()
        raise ValueError("W3C trace and span must both be nonzero")
    return guid(key)


def verify_observed(dimension, observation, approved, use_artifact):
    source = observation["source"]
    expected = approved["sources"]
    if source not in expected[dimension]:
        raise ValueError("observation uses a source outside the approved coverage contract")
    fingerprint = use_artifact(observation)
    if dimension == "enforcement":
        allowed, denied = observation["allowed"], observation["denied"]
        allow_id, deny_id = native_reference(allowed), native_reference(denied)
        if (allow_id == deny_id or allowed["decision"] != "allow" or denied["decision"] != "deny"
                or type(allowed["backend_executions"]) is not int or allowed["backend_executions"] != 1
                or type(denied["backend_executions"]) is not int or denied["backend_executions"] != 0
                or source not in {"apim", "byo-gateway", "application"}):
            raise ValueError("enforcement requires separate successful and denied attempts with exact backend counts")
        return {"artifact_sha256": fingerprint, "request_ids": [allow_id, deny_id]}
    if dimension == "correlation":
        left, right = observation["left"], observation["right"]
        join = native_reference(left)
        if (join != native_reference(right) or left["source"] == right["source"]
                or {left["source"], right["source"]} - set(expected[dimension]) or source != left["source"]):
            raise ValueError("correlation requires the same full native reference across two approved sources")
        if use_artifact(left) == use_artifact(right):
            raise ValueError("correlation requires independent source artifacts")
        return {"artifact_sha256": fingerprint, "request_ids": [join]}
    if dimension == "telemetry":
        return {"artifact_sha256": fingerprint, "request_ids": [native_reference(observation)]}
    return {"artifact_sha256": fingerprint}


def approved_paths(binding):
    if binding["lane"] not in {"lab", "corporate"} or not ALIAS.fullmatch(binding["scope"]):
        raise ValueError("invalid review lane or scope")
    guid(binding["tenant_id"])
    paths = binding["paths"]
    if not 1 <= len(paths) <= 200 or {path["client_class"] for path in paths} != CLASSES:
        raise ValueError("the coverage denominator must account for all four client classes")
    result = {}
    for path in paths:
        alias = path["path"]
        if (not ALIAS.fullmatch(alias) or alias in result or not ALIAS.fullmatch(path["owner"])
                or path["route"] not in {"apim", "byo-gateway", "direct", "outside-controlled-route"}):
            raise ValueError("invalid or ambiguous approved client path")
        if "excluded" in path:
            if not path["excluded"].strip():
                raise ValueError("intentional exclusion requires an owner-recorded reason")
        else:
            required = path["required"]
            if (not required or len(set(required)) != len(required) or set(required) - set(DIMENSIONS)
                    or set(path["sources"]) != set(required)
                    or any(not values or set(values) - SOURCES for values in path["sources"].values())):
                raise ValueError("every required dimension needs exact sources and a unique name")
        if path["client_class"] == "unsupported-agent" and (
            path.get("alternative_source") not in SOURCES or not path.get("residual_gap", "").strip()
        ):
            raise ValueError("unsupported clients require an alternative source and residual gap")
        result[alias] = path
    if all("excluded" in path for path in result.values()):
        raise ValueError("the approved coverage review has no in-scope path")
    return result


def review(binding, observations, root, now):
    paths = approved_paths(binding)
    if not isinstance(observations, list) or len(observations) > len(paths) * len(DIMENSIONS):
        raise ValueError("coverage evidence exceeds the approved matrix")
    freshness = binding["freshness_hours"]
    if type(freshness) is not int or not 1 <= freshness <= 168:
        raise ValueError("set the approved freshness window between 1 and 168 hours")
    by_path = {}
    used_requests = {}
    for observation in observations:
        alias, dimension = observation["path"], observation["dimension"]
        path = paths[alias]
        key = (alias, dimension)
        if (key in by_path or "excluded" in path or dimension not in path["required"]
                or observation["lane"] != binding["lane"] or observation["scope"] != binding["scope"]
                or guid(observation["tenant_id"]) != guid(binding["tenant_id"])
                or observation["state"] not in STATES
                or observation["source"] not in path["sources"][dimension]):
            raise ValueError("coverage observation is duplicated or outside the approved matrix")
        age = now - timestamp(observation["observed_utc"])
        if age < timedelta():
            raise ValueError("evidence timestamp is in the future")
        result = {"state": observation["state"], "observed_utc": observation["observed_utc"],
                  "source": observation["source"]}
        if observation["state"] == "observed":
            detail = verify_observed(dimension, observation, path, lambda row: source_file(root, row))
            for request in detail.get("request_ids", []):
                if used_requests.setdefault(request, alias) != alias:
                    raise ValueError("a native request was reused to claim coverage on different client paths")
            result.update(detail)
            if age > timedelta(hours=freshness):
                result["state"] = "stale"
        else:
            if not observation.get("reason", "").strip():
                raise ValueError("non-observed coverage needs a specific reason")
            result["reason"] = observation["reason"]
        by_path[key] = result
    rows = {}
    for alias, path in paths.items():
        if "excluded" in path:
            rows[alias] = {"owner": path["owner"], "route": path["route"], "client_class": path["client_class"],
                           "status": "excluded", "reason": path["excluded"]}
            continue
        dimensions = {name: by_path.get((alias, name), {"state": "unknown", "reason": "no evidence supplied"})
                      for name in path["required"]}
        status = "all_required_dimensions_observed" if all(row["state"] == "observed" for row in dimensions.values()) else "evidence_open"
        rows[alias] = {"owner": path["owner"], "route": path["route"], "client_class": path["client_class"],
                       "status": status, "dimensions": dimensions}
    for alias, path in paths.items():
        if path["client_class"] == "unsupported-agent":
            rows[alias] |= {"alternative_source": path["alternative_source"], "residual_gap": path["residual_gap"]}
    return {"scope": binding["scope"], "lane": binding["lane"], "as_of": now.isoformat(),
            "approved_path_count": len(paths), "path_status_counts": dict(Counter(row["status"] for row in rows.values())),
            "paths": rows, "independent_source_review_required": True}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ("binding", "projection", "evidence-root", "out"):
        parser.add_argument(f"--{flag}", type=Path, required=True)
    parser.add_argument("--approved-binding-sha256", required=True)
    args = parser.parse_args()
    try:
        config = bounded_file(args.binding, 128_000, private=True)
        if sha256(config).hexdigest() != args.approved_binding_sha256:
            raise ValueError("client coverage denominator differs from the independently approved SHA-256")
        root = args.evidence_root.resolve(strict=True)
        if not root.is_dir() or root.stat().st_mode & 0o077:
            raise ValueError("coverage evidence root must be a private directory")
        projection = bounded_file(args.projection, 1_000_000, private=True)
        result = review(unique_json(config), unique_json(projection), root, utc())
        checkpoint_once(args.out, result | {"binding_sha256": args.approved_binding_sha256,
                                            "projection_sha256": sha256(projection).hexdigest()})
        print(json.dumps(result["path_status_counts"]))
        return 2 if result["path_status_counts"].get("evidence_open") else 0
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        parser.exit(2, f"Coverage review stopped: {error}.\n")


if __name__ == "__main__":
    raise SystemExit(main())
