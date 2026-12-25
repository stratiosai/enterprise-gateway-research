"""Join a timed MCP client probe, APIM gateway logs and Container Apps runtime events offline."""

import argparse
from datetime import timedelta
from ipaddress import IPv4Address
from pathlib import Path
import re

from lab_cost import timestamp
from scenario import checkpoint_once, guid
from transport import edge_stream_query, marked_stream_path, target
from verify_sse_path import load_private, operation_id
from verify_transport_runtime import ATTEMPTS, verify as verify_runtime, verify_timing

INPUTS = ("probe", "gateway", "runtime", "timing", "configuration", "configuration_binding")
LOG_DELAY = timedelta(seconds=30)


def require(condition, explanation):
    if not condition:
        raise ValueError(explanation)


def verify_configuration(binding, configuration, configuration_binding, configuration_binding_sha, probe_start):
    requested = operation_id(binding)
    require(configuration["binding_sha256"] == configuration_binding_sha
            and configuration["run"] == configuration_binding["run"] == binding["run"]
            and guid(configuration["tenant_id"]) == guid(configuration_binding["tenant_id"]) == guid(binding["tenant_id"])
            and configuration["source_mode"] == binding["source_mode"]
            and requested in configuration["sse_operations_with_verified_settings"]
            and timedelta() <= probe_start - timestamp(configuration["ends_utc"]) <= timedelta(hours=4),
            "SSE configuration receipt is stale, mismatched or from another scope")
    route, = [row for row in configuration_binding["routes"] if operation_id(row) == requested]
    apim = requested.split("/apis/", 1)[0]
    runtime = binding["runtime_app_id"].lower()
    hops = [(hop["kind"], hop["resource_id"].lower()) for hop in route["hops"]]
    require(hops[-2:] == [("api_management", apim), ("runtime", runtime)]
            and runtime.endswith(f"/containerapps/{binding['app']}")
            and (binding["runtime_log_resource_id"].lower() == runtime
                 or re.fullmatch(r"/subscriptions/[0-9a-f-]{36}/resourcegroups/[^/]+/providers/"
                                 r"microsoft\.app/managedenvironments/[^/]+", binding["runtime_log_resource_id"].lower())),
            "the tested APIM and Container Apps runtime must match the verified SSE topology")
    return apim, route



def edge_observations(binding, route, configuration, probe, records):
    edge = route["edge"] if route["hops"][0]["kind"] == "application_gateway" else None
    marked = probe.get("edge_marked", False)
    if edge is None or (binding["source_mode"] == "fixture" and not marked and "edge_access" not in records):
        require(not marked and "edge_access" not in records, "edge evidence requires the reviewed WAF topology")
        return {}
    require(marked is True and "edge_access" in records, "the private route requires exact WAF access evidence")
    client = target(binding["url"])
    gateway = target(binding["gateway_url"])
    apim_origin = configuration.get("edge_apim_origins", {}).get(operation_id(binding), "")
    require(client.hostname == edge["listener_host"].lower() and client.path == gateway.path
            and binding["gateway_url"] == apim_origin + gateway.path,
            "client or APIM URL differs from the verified private route")
    backend = IPv4Address(binding["edge_backend_ipv4"])
    require(backend.is_private and not (backend.is_loopback or backend.is_link_local or backend.is_unspecified
                                         or backend.is_reserved or backend.is_multicast),
            "the reviewed APIM endpoint must have a private IPv4 address")
    rows = records["edge_access"]
    require(isinstance(rows, list) and len(rows) == len(ATTEMPTS), "one WAF access row is required per stream attempt")
    by_uri = {row["uri"]: row for row in rows}
    used = set()
    verified = {}
    for attempt in ATTEMPTS:
        case = probe[attempt]
        uri = marked_stream_path(client.path, case["request_id"])
        require(uri in by_uri, "a WAF access row has a different or duplicated stream marker")
        row = by_uri[uri]
        tx = guid(row["transaction_id"])
        # Application Gateway emits access-log timestamps at whole-second precision.
        first = timestamp(case["started_utc"]).replace(microsecond=0)
        last = timestamp(case["finished_utc"]) + timedelta(seconds=60)
        statuses = {200, 499} if attempt == "client_disconnect" else {200}
        require(tx not in used and first <= timestamp(row["event_utc"]) <= last
                and row["resource_id"].lower() == route["hops"][0]["resource_id"].lower()
                and row["listener"].lower() == edge["listener_id"].lower().rsplit("/", 1)[-1]
                and row["host"].lower() == edge["listener_host"].lower()
                and row["waf_policy_id"].lower() == edge["waf_id"].lower()
                and row["waf_mode"] == "Prevention"
                and row["method"] == "POST" and row["tls"] in {"TLSv1.2", "TLSv1.3"}
                and row["origin_routed"] in {str(backend), f"{backend}:443"}
                and type(row["status"]) is int and row["status"] in statuses
                and type(row["origin_status"]) is int and row["origin_status"] == 200,
                "WAF access evidence differs from the reviewed listener, private backend or request")
        used.add(tx)
        verified[attempt] = tx
    return verified


def verify(binding, records, configuration_binding_sha):
    mode = binding["source_mode"]
    require(mode in {"fixture", "owner_projection"}, "invalid transport evidence source mode")
    probe, gateway, runtime, timing, configuration, configuration_binding = (records[key] for key in INPUTS)
    require(target(binding["url"]).geturl() == probe["url"] and target(binding["gateway_url"]).scheme == "https"
            and re.fullmatch(r"[1-9][0-9]*", binding["api_revision"])
            and probe["challenge_verified"] is True
            and (mode == "fixture" or probe["fixture_scope"] == "remote"),
            "client endpoint, revision, environment or discovery challenge is outside the approved test")
    start, finish = (timestamp(probe[key]) for key in ("started_utc", "finished_utc"))
    apim, route = verify_configuration(binding, configuration, configuration_binding, configuration_binding_sha, start)
    edge = edge_observations(binding, route, configuration, probe, records)
    runtime_proof = verify_runtime(probe, runtime, binding["runtime_log_resource_id"], binding["app"])
    timing_proof = verify_timing(probe, timing)
    require(runtime_proof["server_cancellation_verified"] and timing_proof["targets_met"],
            "runtime outcomes or reviewed stream timing failed")
    runtime_by_id = {row["request_id"]: row for row in runtime}
    gateway_by_id = {guid(row["gateway_request_id"]): row for row in gateway}
    require(len(gateway_by_id) == len(gateway) == len(ATTEMPTS), "one APIM log row is required per stream attempt")

    results = {}
    seen_ids = set()
    prior_end = start
    expected_api = binding["api_id"].lower().rsplit("/", 1)[-1]
    for case in ATTEMPTS:
        attempt = probe[case]
        request_id = attempt["request_id"]
        gateway_id = guid(attempt["gateway_request_id"])
        require(gateway_id not in seen_ids and gateway_id in gateway_by_id, "missing or reused APIM request ID")
        seen_ids.add(gateway_id)
        forwarded = gateway_by_id[gateway_id]
        terminal = runtime_by_id[request_id]
        sent, received = (timestamp(attempt[key]) for key in ("started_utc", "finished_utc"))
        require(prior_end <= sent < received <= finish
                and sent <= timestamp(forwarded["event_utc"]) <= received + LOG_DELAY
                and sent <= timestamp(terminal["event_utc"]) <= received + LOG_DELAY
                and guid(terminal["gateway_request_id"]) == gateway_id,
                "gateway or runtime event is unrelated to the per-attempt window or correlation ID")
        prior_end = received
        status = forwarded["response_status"], forwarded["backend_status"]
        allowed = {(200, 200)}
        if case == "client_disconnect":
            allowed |= {(499, 200), (0, 200)}
        expected_url = binding["gateway_url"]
        if edge:
            expected_url += "?" + edge_stream_query(request_id)
        require(forwarded["resource_id"].lower() == apim and forwarded["api_id"].lower() == expected_api
                and forwarded["operation"].lower() == binding["operation"].lower()
                and forwarded["api_revision"] == binding["api_revision"]
                and forwarded["method"] == "POST" and forwarded["url"] == expected_url
                and all(type(code) is int for code in status) and status in allowed,
                "APIM log does not match the reviewed operation, API revision, URL or outcome")
        results[case] = {"request_id": request_id, "gateway_request_id": gateway_id,
                         "runtime_outcome": terminal["outcome"]}
        if edge:
            results[case]["waf_transaction_id"] = edge[case]
    return {"source_mode": mode, "run": binding["run"], "operation": operation_id(binding), "attempts": results,
            "timing_targets_met": True, "server_cancellation_verified_in_packet": True,
            "independent_source_review_required": True, "azure_operations_performed": False,
            "private_edge_verified_in_packet": bool(edge)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("binding", *INPUTS):
        parser.add_argument("--" + name.replace("_", "-"), required=True, type=Path)
    parser.add_argument("--edge-access", type=Path)
    parser.add_argument("--reviewed-binding-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    try:
        binding, binding_hash = load_private(args.binding)
        require(binding_hash == args.reviewed_binding_sha256, "transport binding did not match the reviewed digest")
        inputs = (*INPUTS, "edge_access") if args.edge_access else INPUTS
        loaded = {key: load_private(getattr(args, key)) for key in inputs}
        digests = {key: value[1] for key, value in loaded.items()}
        require(digests == binding["source_sha256"], "transport evidence differs from the reviewed inputs")
        receipt = verify(binding, {key: value[0] for key, value in loaded.items()}, digests["configuration_binding"])
        checkpoint_once(args.out, receipt | {"binding_sha256": binding_hash, "source_sha256": digests})
        print(args.out)
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Transport path verification failed ({type(error).__name__}). Check the private evidence.\n")


if __name__ == "__main__":
    main()
