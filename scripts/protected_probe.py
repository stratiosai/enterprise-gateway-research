"""Exercise the deployed disposable Catalog with two interactive lab sign-ins."""
import argparse
from contextlib import suppress
from concurrent.futures import ThreadPoolExecutor
import http.client
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import msal
from azure.core.exceptions import AzureError
from azure.identity import CertificateCredential
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey

from protected_login import sign_in
from receipt_signatures import bounded_file
from protected_stage import cloud_preflight, cost_check, outputs, protected_profile
from scenario import ROOT, RUNS, az, checkpoint_once, lab_cost, read, run_lock, utc, write_once
from tool_contract import schema_digest, verify_tool_list
from services.catalog_mcp.app import TOOL
from services.shared.entra import AccessTokens, DelegatedTokens, TLS_CONTEXT, app_id

VERSION = "2025-06-18"
LIMIT = 65_536
READ = {"name": "read_record", "arguments": {"record_id": "R"}}


def exchange_for_records(binding, identity, workload, token):
    """Obtain a lab Records token from the approved Catalog client for the audience control."""
    suffix = binding["run"][3:]
    secret = az(binding, "keyvault", "secret", "show", "--vault-name", f"eg-{suffix}-kv",
                "--name", "catalog-client", "--version", workload["catalog_secret_version"])
    client = msal.ConfidentialClientApplication(
        identity["catalog_app_id"], authority=f"https://login.microsoftonline.com/{binding['tenant_id']}",
        client_credential=secret["value"], timeout=10,
    )
    records = identity["records_app_id"]
    result = client.acquire_token_on_behalf_of(user_assertion=token, scopes=[f"api://{records}/Records.Read"])
    exchanged = result.get("access_token")
    if not exchanged:
        raise ValueError("the controlled OBO exchange did not issue a Records token")
    verifier = DelegatedTokens(binding["tenant_id"], records, identity["catalog_app_id"], "Records.Read")
    oid, _ = verifier.verify("Bearer " + exchanged)
    if oid != identity["subjects"]["B"]:
        raise ValueError("the audience control did not preserve subject B")
    return exchanged


def verify_workload_token(identity, fixture, token):
    tenant, audience = (app_id(identity[field]) for field in ("tenant_id", "catalog_app_id"))
    client, principal = (app_id(fixture[field]) for field in ("client_id", "principal_id"))
    oid, claims, _ = AccessTokens(tenant, audience).validated_claims("Bearer " + token)
    if (oid != principal or claims["azp"] != client or claims.get("idtyp") not in (None, "app")
            or "scp" in claims or claims.get("roles") != ["Probe.AppOnly"]):
        raise ValueError("token does not correspond to the dedicated app-only control")
    return {"tenant_id": tenant, "audience": audience, "client_id": client, "principal_id": principal,
            "role": "Probe.AppOnly", "delegated_scope_present": False}


def app_only_certificate(credential_file, public_pem, expires_at):
    bundle = bounded_file(credential_file, 32_768, private=True)
    certificate = x509.load_pem_x509_certificate(public_pem.encode())
    supplied = x509.load_pem_x509_certificate(bundle)
    private = serialization.load_pem_private_key(bundle, password=None)
    if (certificate != supplied or not isinstance(private, RSAPrivateKey) or private.key_size < 2048
            or private.public_key() != certificate.public_key()
            or not certificate.not_valid_before_utc <= utc() < lab_cost.timestamp(expires_at)
            <= certificate.not_valid_after_utc):
        raise ValueError("app-only key, certificate, and lease do not match")
    return bundle


def app_only_case(endpoint, identity, fixture, certificate):
    with CertificateCredential(identity["tenant_id"], fixture["client_id"], certificate_data=certificate,
                               retry_total=0, connection_timeout=10, read_timeout=15) as credential:
        token = credential.get_token(f"api://{identity['catalog_app_id']}/.default").token
        workload = verify_workload_token(identity, fixture, token)
        return measure("app_only", endpoint, token, READ, "deny_app_only") | {"workload": workload}


def identifier(value):
    return str(UUID(value)) if value else None


def request(endpoint, token, method, params=None, *, notification=False, attempt_id=None, captured_headers=None,
            timeout=65):
    parts = urlsplit(endpoint)
    call = {"jsonrpc": "2.0", "method": method, "params": params or {}}
    rpc_id = None if notification else str(uuid4())
    if rpc_id is not None:
        call["id"] = rpc_id
    headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
               "MCP-Protocol-Version": VERSION, "x-mcp-case-ref": identifier(attempt_id) if attempt_id else str(uuid4())}
    if token:
        headers["Authorization"] = "Bearer " + token
    started = utc()
    connection = http.client.HTTPSConnection(parts.hostname, timeout=timeout, context=TLS_CONTEXT)
    try:
        connection.request("POST", parts.path, json.dumps(call), headers=headers)
        response = connection.getresponse()
        body = response.read(LIMIT + 1)
        if len(body) > LIMIT:
            raise ValueError("response exceeded the bounded JSON probe")
        content_type = response.getheader("Content-Type", "").split(";", 1)[0].lower()
        if content_type == "text/event-stream":
            raise ValueError("endpoint returned SSE, which this JSON probe does not verify")
        document = json.loads(body) if body and content_type == "application/json" else {}
        if not isinstance(document, dict):
            raise ValueError("unexpected JSON response shape")
        if response.status == 200 and (document.get("id") != rpc_id or document.get("jsonrpc") != "2.0"):
            raise ValueError("JSON-RPC response is not correlated to the request")
        if captured_headers is not None:
            captured_headers["empty_body"] = not body
            for name in ("apim-request-id", "x-correlation-id"):
                try:
                    captured_headers[name] = identifier(response.getheader(name))
                except ValueError:
                    captured_headers[name] = None
        return (response.status, identifier(response.getheader("x-mcp-request-id")),
                document, b"synthetic restricted record" in body, started, utc())
    finally:
        connection.close()


def initialize(endpoint, token, *, send=None):
    send = send or request
    status, _, doc, _, _, _ = send(endpoint, token, "initialize", {
        "protocolVersion": VERSION, "capabilities": {}, "clientInfo": {"name": "protected-read-lab", "version": "1"},
    })
    if status != 200 or doc.get("result", {}).get("protocolVersion") != VERSION:
        raise ValueError(f"Catalog protocol negotiation failed (HTTP {status})")
    acknowledgment = send(endpoint, token, "notifications/initialized", notification=True)[0]
    if acknowledgment != 202:
        raise ValueError(f"Catalog did not acknowledge initialization (HTTP {acknowledgment})")
    status, _, doc, _, _, _ = send(endpoint, token, "tools/list")
    if status != 200:
        raise ValueError(f"Catalog returned an unexpected tool inventory (HTTP {status})")
    approved = [{"name": TOOL["name"], "schema_sha256": schema_digest(TOOL["inputSchema"])}]
    return verify_tool_list(approved, doc)


def measure(label, endpoint, token, params, expected, *, send=None):
    send = send or request
    code, gateway_id, doc, marker, start, end = send(endpoint, token, "tools/call", params)
    result = doc.get("result") or {}
    catalog_id = identifier((result.get("_meta") or {}).get("labCallId"))
    content = result.get("content", [])
    if expected == "allow":
        value = json.loads(content[0]["text"]) if len(content) == 1 and content[0].get("type") == "text" else {}
        correct = code == 200 and not result.get("isError") and value == {
            "id": "R", "value": "synthetic restricted record"}
    elif expected == "deny_record_acl":
        correct = (code == 200 and result.get("isError") is True
                   and content == [{"type": "text", "text": "Record access denied."}])
    elif expected == "deny_tool":
        correct = code == 403 and doc == {"error": "mcp_policy_denied"}
    elif expected == "deny_suspended":
        correct = code == 403 and doc == {"error": "suspended"}
    elif expected == "deny_direct":
        correct = code == 403 and not doc
    else:
        correct = code == 401 and "result" not in doc
    forwarded_expected = expected in {"allow", "deny_record_acl"}
    correct = correct and (expected == "allow" or not marker) and bool(catalog_id) == forwarded_expected and (
        bool(gateway_id) if expected != "deny_direct" else gateway_id is None
    )
    return {"case": label, "expected": expected, "http": code, "gateway_request": gateway_id,
            "catalog_call": catalog_id, "verified_response": correct, "started": start.isoformat(),
            "finished": end.isoformat()}


def endpoints(directory, run):
    gateway = outputs(directory, "publish-gateway")["catalog"]["endpoint"]
    direct = outputs(directory, "publish-runtime")["catalog_origin"]
    suffix = urlsplit(direct)
    if gateway != f"https://{run}-apim.azure-api.net/catalog/mcp":
        raise ValueError("published APIM endpoint is not the expected lab route")
    if not re.fullmatch(rf"https://{re.escape(run)}-catalog\.[a-z0-9.-]+\.azurecontainerapps\.io", direct):
        raise ValueError("published Catalog origin does not match the lab run")
    if suffix.path:
        raise ValueError("unexpected path in Catalog origin")
    return gateway, direct + "/mcp"


def wait_for_catalog(direct, expires_at):
    host = urlsplit(direct).hostname
    for attempt in range(12):
        if (expires_at - utc()).total_seconds() <= 20:
            break
        connection = http.client.HTTPSConnection(host, timeout=5, context=TLS_CONTEXT)
        try:
            connection.request("GET", "/healthz")
            response = connection.getresponse()
            if response.status == 200 and json.loads(response.read(512)) == {"ready": True}:
                return
        except (OSError, ValueError, http.client.HTTPException):
            pass
        finally:
            connection.close()
        if attempt < 11:
            time.sleep(5)
    raise ValueError("Catalog runtime did not become ready within the probe window")


def wait_for_gateway(endpoint, expires_at, *, send=request, pause=time.sleep):
    """Allow the reviewed route time to become live without sending a user token."""
    last_status = None
    for attempt in range(12):
        if (expires_at - utc()).total_seconds() <= 20:
            break
        try:
            last_status, request_id, _, _, _, _ = send(endpoint, None, "initialize", {
                "protocolVersion": VERSION, "capabilities": {},
                "clientInfo": {"name": "protected-read-readiness", "version": "1"},
            }, timeout=5)
        except (OSError, http.client.HTTPException):
            last_status = None
        if last_status == 401 and request_id:
            return last_status
        if last_status is not None and 200 <= last_status < 300:
            raise ValueError(f"Catalog gateway unexpectedly accepted anonymous initialization (HTTP {last_status})")
        if attempt < 11:
            pause(5)
    if last_status is None:
        raise ValueError("Catalog gateway did not respond within the probe window")
    raise ValueError(f"Catalog gateway did not return a bound authorization challenge (HTTP {last_status})")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--app-only-key", type=Path, help="private PEM bundle for the provisioned workload control")
    parser.add_argument("--attempt", default=uuid4().hex, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run) or not re.fullmatch(r"[a-f0-9]{32}", args.attempt):
        parser.error("invalid run or attempt")
    directory = RUNS / args.run
    phase = "run_preflight"
    evidence = None
    try:
        with run_lock(directory):
            binding = read(directory / "binding.json")
            if binding["run"] != args.run or (directory / "cleanup.json").exists():
                raise ValueError("no active workload")
            cost_check(directory, binding, protected_profile(directory))
            cloud_preflight(binding)
            gateway, direct = endpoints(directory, args.run)
            identity_outputs = outputs(directory, "identity")
            fixture = identity_outputs.get("app_only_control")
            if bool(fixture) != bool(args.app_only_key):
                raise ValueError("the app-only control requires both the reviewed fixture and its private key")
            identity = identity_outputs["protected_route"] | {
                "subjects": read(directory / "identity.inputs.json")["subjects"],
            }
            workload = read(directory / "publish-runtime.inputs.json")["workload"]
            evidence = ROOT / "evidence" / args.run / ("protected-" + args.attempt)
            evidence.mkdir(parents=True, mode=0o700)
            phase = "catalog_readiness"
            expiry = lab_cost.timestamp(binding["expires_at"])
            wait_for_catalog(direct, expiry)
            phase = "gateway_readiness"
            status = wait_for_gateway(gateway, expiry)
            write_once(evidence / "gateway-readiness.json", {"run": args.run, "status": status, "utc": utc().isoformat()})
            write_once(evidence / "signin.json", {"run": args.run, "started": utc().isoformat()})
            print("Sign in to Entra as approved lab subject A.", file=sys.stderr, flush=True)
            phase = "subject_a_sign_in"
            a = sign_in(identity, "A")
            print("Sign in to Entra as approved lab subject B.", file=sys.stderr, flush=True)
            phase = "subject_b_sign_in"
            b = sign_in(identity, "B")
            if lab_cost.timestamp(binding["expires_at"]) <= utc():
                raise ValueError("lease expired during sign-in")
            phase = "records_token_exchange"
            wrong_audience = exchange_for_records(binding, identity, workload, b)
            start = utc()
            write_once(evidence / "attempt.json", {"run": args.run,
                "started": start.isoformat(), "gateway": gateway, "direct": direct})
            phase = "subject_a_mcp_discovery"
            schema_a = initialize(gateway, a)
            phase = "subject_b_mcp_discovery"
            discovered = {"A": schema_a, "B": initialize(gateway, b)}
            phase = "authorization_matrix"
            write_once(evidence / "tool-schemas.json", {"run": args.run, "endpoint": gateway, "tool_schemas": discovered})
            specs = (
                ("a_read", gateway, a, READ, "allow"),
                ("b_read", gateway, b, READ, "deny_record_acl"),
                ("b_unapproved", gateway, b, {"name": "unapproved_probe", "arguments": {}}, "deny_tool"),
                ("b_wrong_audience", gateway, wrong_audience, READ, "deny_audience"),
                ("no_token", gateway, None, READ, "deny_authentication"),
                ("b_direct", direct, b, READ, "deny_direct"),
            )
            cases = []
            def keep(result):
                cases.append(result)
                write_once(evidence / (result["case"] + ".json"), result)
            for spec in specs:
                if lab_cost.timestamp(binding["expires_at"]) <= utc():
                    raise ValueError("lease expired during probe")
                keep(measure(*spec))
            if fixture:
                if lab_cost.timestamp(binding["expires_at"]) <= utc():
                    raise ValueError("lease expired before the app-only probe")
                configured = read(directory / "identity.inputs.json")["app_only_control"]
                if lab_cost.timestamp(configured["expires_at"]) != lab_cost.timestamp(fixture["expires_at"]):
                    raise ValueError("app-only credential expiry differs from the reviewed lease")
                certificate = app_only_certificate(args.app_only_key, configured["certificate_pem"],
                                                   configured["expires_at"])
                keep(app_only_case(gateway, identity, fixture, certificate))
            with ThreadPoolExecutor(max_workers=2) as pool:
                concurrent = [pool.submit(measure, "a_concurrent", gateway, a, READ, "allow"),
                              pool.submit(measure, "b_concurrent", gateway, b, READ, "deny_record_acl")]
                for completed in concurrent:
                    keep(completed.result())
            summary = {"run": args.run, "started": start.isoformat(), "finished": utc().isoformat(),
                       "cases": cases, "all_expected_responses": all(row["verified_response"] for row in cases)}
            checkpoint_once(evidence / "probe.json", summary)
            print(json.dumps({"evidence": str(evidence.relative_to(ROOT)), "cases": len(cases),
                              "all_expected_responses": summary["all_expected_responses"]}))
            return 0 if summary["all_expected_responses"] else 2
    except (OSError, RuntimeError, ValueError, TypeError, KeyError, AttributeError,
            IndexError, subprocess.SubprocessError, http.client.HTTPException, AzureError) as error:
        failure = {"run": args.run, "phase": phase, "error_type": type(error).__name__, "utc": utc().isoformat()}
        match = re.fullmatch(r"Catalog (?:protocol negotiation failed|did not acknowledge initialization|"
                             r"returned an unexpected tool inventory|gateway unexpectedly accepted anonymous "
                             r"initialization|gateway did not return a bound authorization challenge) "
                             r"\(HTTP ([1-5][0-9]{2})\)", str(error))
        if match:
            failure["http_status"] = int(match[1])
        if evidence is not None and evidence.is_dir():
            with suppress(OSError):
                checkpoint_once(evidence / "failure.json", failure)
        parser.exit(2, f"Protected probe stopped in {phase} ({type(error).__name__}). Inspect private run evidence.\n")


if __name__ == "__main__":
    raise SystemExit(main())
