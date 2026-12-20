"""Capture one operator-controlled phase of the isolated Basic v2 server-control drill."""

import argparse
from hashlib import sha256
import http.client
import json
import os
import re
import subprocess
import sys
from uuid import uuid4
from xml.etree.ElementTree import ParseError

from guard_policy import ArmPolicy, block, policy, prepare, tree
from lab_cost import BASIC_AGENT_PROFILE, timestamp
from protected_login import Forbidden, SigningKeysUnavailable, Unauthorized, sign_in
from protected_probe import READ, endpoints, identifier, initialize, request, wait_for_catalog
from protected_run import evidence_file, lease_limit
from protected_stage import cloud_preflight, cost_check, outputs, protected_profile
from scenario import ROOT, RUNS, az, checkpoint_once, provider_override, read, rg_scope, run_lock, utc

API = "catalog"
CONTROL = "agent365-control"
CASES = {"baseline": ("baseline",), "blocked": ("blocked", "unrelated", "direct"), "restored": ("restored",)}
DIRECT_REFUSAL = "empty_403"
SERVER_DENIAL = "AccessBlockedByGateway"


def fingerprint(value):
    return sha256(value.encode()).hexdigest()


def guid_candidate(value):
    try:
        return identifier(value)
    except (TypeError, AttributeError, ValueError):
        return None


def capture_case(case, endpoint, token, caller, *, send=request):
    attempt = str(uuid4())
    headers = {}
    status, trusted_id, doc, marker, began, finished = send(
        endpoint, token, "tools/call", READ, attempt_id=attempt, captured_headers=headers,
    )
    result = doc.get("result")
    error = doc.get("error")
    error = error if isinstance(error, dict) else {}
    call_id = None
    successful = False
    if isinstance(result, dict):
        metadata = result.get("_meta")
        if isinstance(metadata, dict):
            call_id = guid_candidate(metadata.get("labCallId"))
        content = result.get("content")
        if (isinstance(content, list) and len(content) == 1
                and isinstance(content[0], dict) and content[0].get("type") == "text"):
            try:
                payload = json.loads(content[0]["text"])
            except (ValueError, TypeError, KeyError):
                payload = None
            successful = (status == 200 and result.get("isError", False) is False and bool(call_id)
                          and payload == {"id": "R", "value": "synthetic restricted record"})
    native_candidate = headers.get("apim-request-id")
    header_correlation = headers.get("x-correlation-id")
    error_correlation = guid_candidate(error.get("correlationId"))
    blocked = (status == 403 and error.get("code") == SERVER_DENIAL and error.get("target") == API
               and bool(error_correlation) and error_correlation == header_correlation and not marker)
    direct = (status == 403 and headers["empty_body"] and trusted_id is None and native_candidate is None and not marker)
    if trusted_id is not None and native_candidate is not None and trusted_id != native_candidate:
        request_id, request_source = None, "conflicting_headers"
    elif trusted_id:
        request_id, request_source = trusted_id, "policy_request_header"
    elif native_candidate:
        request_id, request_source = native_candidate, "native_header_candidate"
    else:
        request_id, request_source = None, "unavailable"
    return {
        "case": case, "attempt_id": attempt, "utc": began.isoformat(), "finished_utc": finished.isoformat(),
        "endpoint_sha256": fingerprint(endpoint), "caller_sha256": caller, "method": "tools/call", "tool": READ["name"],
        "http_status": status, "gateway_request_id": request_id, "gateway_request_source": request_source,
        "tool_result": "success" if successful else "denied" if blocked or direct else "unverified",
        "error_code": SERVER_DENIAL if blocked else DIRECT_REFUSAL if case == "direct" and direct else None,
        "error_target": API if blocked else None, "error_correlation_id": error_correlation,
        "error_header_correlation_id": header_correlation, "catalog_call_id": call_id,
        "matched_response": (direct if case == "direct" else blocked if case == "blocked" else successful)
        and request_source != "conflicting_headers",
    }


def check_phase_policy(phase, snapshot, baseline=None):
    current = policy(snapshot["xml"])
    if phase == "baseline":
        if any(block(node) for node in current.iter("return-response")):
            raise ValueError("capture the unblocked baseline before the owner switches policy")
        return
    if phase == "blocked":
        _, count = prepare(baseline["xml"], snapshot["xml"], baseline["xml"], profile="standalone-lab")
        if count != 1 or snapshot["etag"] == baseline["etag"]:
            raise ValueError("expected one managed leading block with a distinct ETag")
    elif tree(current) != tree(policy(baseline["xml"])):
        raise ValueError("owner restoration must return the route to its baseline policy")


def capture(phase, run, directory, folder, binding_path):
    manifest = read(directory / "binding.json")
    if (manifest["run"] != run or (directory / "cleanup.json").exists()
            or not (directory / "publish-gateway.applied.json").is_file()
            or protected_profile(directory) != BASIC_AGENT_PROFILE):
        raise ValueError("the capture requires a published, active Basic v2 lab run")
    cost_check(directory, manifest, BASIC_AGENT_PROFILE)
    cloud_preflight(manifest)
    gateway_id = rg_scope(manifest) + f"/providers/Microsoft.ApiManagement/service/{run}-apim"
    observed = az(manifest, "resource", "show", "--ids", gateway_id, "--api-version", "2024-05-01")
    sku = observed["sku"]
    if observed["id"].lower() != gateway_id.lower() or (sku["name"], sku["capacity"]) != ("BasicV2", 1):
        raise ValueError("live APIM identity or capacity differs from the reviewed one-unit Basic v2 profile")
    gateway, origin = endpoints(directory, run)
    control = outputs(directory, "publish-gateway")["agent365_control_endpoint"]
    if control != gateway.removesuffix("/catalog/mcp") + f"/{CONTROL}/mcp":
        raise ValueError("the control endpoint is outside the published lab routes")
    routes = {"baseline": gateway, "blocked": gateway, "unrelated": control, "direct": origin, "restored": gateway}
    identity = outputs(directory, "identity")["protected_route"] | {
        "subjects": read(directory / "identity.inputs.json")["subjects"],
    }
    caller = fingerprint("/".join((manifest["tenant_id"], identity["public_client_id"], identity["subjects"]["A"])))
    backend = rg_scope(manifest) + f"/providers/Microsoft.App/containerApps/{run}-catalog"
    expected = {
        "run": run, "subscription_id": manifest["subscription_id"], "sku": "BasicV2",
        "api_id": API, "unrelated_api": CONTROL, "policy_profile": "standalone-lab", "caller_sha256": caller,
        "endpoints": {"gateway": fingerprint(gateway), "origin": fingerprint(origin), "unrelated": fingerprint(control)},
        "tool": READ["name"], "unrelated_tool": READ["name"], "direct_denial_code": DIRECT_REFUSAL,
        "backend": backend, "unrelated_backend": backend,
    }
    if binding_path.exists() and read(evidence_file(folder, binding_path)) != expected:
        raise ValueError("published routes or approved identity changed after baseline")
    receipt = folder / f"{phase}.json"
    started = folder / f"{phase}-started.json"
    if started.exists() or receipt.exists():
        raise ValueError("phase already attempted. Inspect the private receipts before proceeding")
    baseline = None
    if phase != "baseline":
        previous = read(evidence_file(folder, folder / "baseline.json"))
        if previous["matched"] is not True:
            raise ValueError("expected a verified baseline before the operator changes policy")
        baseline = previous["policy_snapshot"]
    if phase == "restored" and not (folder / "blocked-started.json").is_file():
        raise ValueError("the blocked phase has no capture attempt")
    if lease_limit(manifest, 240) < 240:
        raise ValueError("allow at least four minutes for sign-in and scoped capture")
    if phase == "baseline":
        wait_for_catalog(origin, timestamp(manifest["expires_at"]))
    print("Sign in to Entra as approved lab subject A.", file=sys.stderr, flush=True)
    token = sign_in(identity, "A")
    policy_reader = ArmPolicy(manifest, API)
    live = policy_reader.snapshot()
    snapshot = live | {"phase": phase, "resource": policy_reader.resource, "utc": utc().isoformat()}
    check_phase_policy(phase, snapshot, baseline)
    if not binding_path.exists():
        checkpoint_once(binding_path, expected)
    checkpoint_once(started, {"run": run, "phase": phase, "utc": utc().isoformat()})

    def bounded_request(*args, **kwargs):
        return request(*args, **kwargs, timeout=lease_limit(manifest, 20))

    for case in CASES[phase]:
        if case not in {"blocked", "direct"}:
            initialize(routes[case], token, send=bounded_request)
        row = capture_case(case, routes[case], token, caller, send=bounded_request)
        checkpoint_once(folder / f"client-{case}.json", row)
    captured = [read(evidence_file(folder, folder / f"client-{case}.json")) for case in CASES[phase]]
    if policy_reader.snapshot() != live:
        raise ValueError("policy changed during the client capture")
    matched = all(item["matched_response"] for item in captured)
    checkpoint_once(receipt, {"policy_snapshot": snapshot, "client_calls": captured, "matched": matched})
    return matched


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--phase", choices=CASES, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run) or provider_override():
        parser.error("use an exact disposable run and the approved Azure CLI configuration")
    directory = RUNS / args.run
    folder = ROOT / "evidence" / args.run / "agent365-block"
    try:
        with run_lock(directory), run_lock(folder):
            matched = capture(args.phase, args.run, directory, folder, folder / "capture-binding.json")
        print(json.dumps({"phase": args.phase, "client_responses_matched": matched,
                          "evidence": str(folder.relative_to(ROOT)), "independent_source_collection_required": True}))
        return 0 if matched else 2
    except (OSError, RuntimeError, ValueError, TypeError, AttributeError, KeyError, ParseError,
            Unauthorized, Forbidden, SigningKeysUnavailable, http.client.HTTPException, subprocess.SubprocessError) as error:
        parser.exit(2, f"Agent 365 capture stopped ({type(error).__name__}). Inspect the private phase receipts.\n")


if __name__ == "__main__":
    raise SystemExit(main())
