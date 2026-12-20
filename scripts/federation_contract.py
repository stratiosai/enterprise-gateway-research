"""Capture and compare a versioned MCP discovery contract across both lab gateways."""

import argparse
from hashlib import sha256
import http.client
import json
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit

from agent_audit import load_private
from catalog_release import document_hash
from federation import CLIENTS, GATEWAYS, make_plan, timestamp
from federation_handoff import arm_get
from probe import call
from protected_probe import request as origin_request
from scenario import ROOT, az, checkpoint_once, guid, rg_scope, utc, verify_account
from tool_contract import complete_tool_list, reviewed_schemas, verify_tool_list

sys.path.insert(0, str(ROOT))
from services.shared.entra import AccessTokens, Forbidden, SigningKeysUnavailable, Unauthorized

CONTRACT = ROOT / "schemas/federation-tools-v1.json"


def route(binding, pair, side):
    target = binding["gateways"][side]
    observed = pair["routes"][side]
    run = observed["run"]
    scope = f"/subscriptions/{guid(target['subscription_id'])}/resourcegroups/rg-{run}/providers"
    api = f"{scope}/microsoft.apimanagement/service/{run}-apim"
    if (not re.fullmatch(r"eg-[a-f0-9]{12}", run) or target["resource_id"].lower() != api
            or observed["subscription_id"] != target["subscription_id"]
            or observed["endpoint"] != f"https://{run}-apim.azure-api.net/hf-lab/mcp"
            or observed.get("policy_revision") != target["policy_revision"]):
        raise ValueError("discovery endpoint or revision differs from the verified route")
    return observed, target


def destination_check(binding, observed, target):
    manifest = {"run": observed["run"], "subscription_id": guid(target["subscription_id"]),
                "tenant_id": guid(binding["tenant_id"])}
    verify_account(manifest, az(manifest, "account", "show"))
    gateway = target["resource_id"].lower()
    api = arm_get(manifest, gateway + "/apis/hf-lab", "api-version=2025-09-01-preview")["properties"]
    identifier = rg_scope(manifest).lower() + f"/providers/microsoft.app/containerapps/{manifest['run']}-federation"
    app = arm_get(manifest, identifier, "api-version=2025-01-01")
    live = "https://" + app["properties"]["configuration"]["ingress"]["fqdn"]
    if (not re.fullmatch(rf"https://{manifest['run']}-federation\.[a-z0-9.-]+\.azurecontainerapps\.io", live)
            or live != observed["origin"] or api["serviceUrl"].rstrip("/") != live
            or app["tags"]["run"] != manifest["run"] or timestamp(app["tags"]["expires_at"]) <= utc()):
        raise ValueError("gateway or direct origin is outside the approved disposable run")
    return live


def capture(binding, pair, side, client, token, contract, *, send=call, token_verifier=AccessTokens,
            check_destination=destination_check, send_origin=origin_request):
    observed, target = route(binding, pair, side)
    if not timestamp(pair["verified_at"]) <= utc() < timestamp(pair["expires_at"]):
        raise ValueError("discovery requires a current verified route lease")
    verifier = token_verifier(binding["tenant_id"], target["audience"])
    oid, claims, _ = verifier.validated_claims("Bearer " + token)
    connection = target["connections"][client]
    if (oid != binding["actors"]["reader"] or claims["azp"] != connection["client_id"]
            or claims.get("idtyp") not in (None, "user") or claims.get("roles") != ["Mcp.Reader"]
            or "Mcp.Invoke" not in claims.get("scp", "").split()):
        raise ValueError("discovery needs the approved Reader and that route's delegated OAuth client")
    origin = check_destination(binding, observed, target)
    host = urlsplit(observed["endpoint"]).hostname
    started = utc()
    version = contract["protocol_version"]
    status, initialized, session, _, _ = send(host, token, "initialize", {
        "protocolVersion": version, "capabilities": {}, "clientInfo": {"name": "federation-discovery", "version": "1"},
    }, 1)
    if (status != 200 or initialized.get("jsonrpc") != "2.0" or initialized.get("id") != 1
            or initialized.get("result", {}).get("protocolVersion") != version):
        raise ValueError("gateway did not confirm the reviewed MCP protocol version")
    if send(host, token, "notifications/initialized", {}, None, session)[0] != 202:
        raise ValueError("gateway did not acknowledge initialization")
    pages, cursors = [], set()
    cursor = None
    for index in range(2, 32):
        if utc() >= timestamp(pair["expires_at"]):
            raise ValueError("the route lease expired before discovery completed")
        status, response, session, _, _ = send(host, token, "tools/list", {"cursor": cursor} if cursor else {}, index, session)
        if (status != 200 or "error" in response or not isinstance(response.get("result"), dict)
                or not isinstance(response["result"].get("tools"), list)):
            raise ValueError("tools/list returned no successful discovery result")
        projection = {"tools": [{key: item[key] for key in ("name", "inputSchema", "outputSchema") if key in item}
                                for item in response["result"]["tools"]]}
        next_cursor = response["result"].get("nextCursor")
        if "nextCursor" in response["result"]:
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor in cursors or len(next_cursor) > 2048:
                raise ValueError("discovery cursor is missing, overlong or repeated")
            cursors.add(next_cursor)
            projection["nextCursor"] = sha256(next_cursor.encode()).hexdigest()
        pages.append({"request_id": index, "cursor": sha256(cursor.encode()).hexdigest() if cursor else None,
                      "response": {"jsonrpc": response.get("jsonrpc"), "id": response.get("id"), "result": projection}})
        if next_cursor is None:
            break
        cursor = next_cursor
    verify_tool_list(contract["tools"], complete_tool_list(pages))
    headers = {}
    status, gateway_request, payload, marker, _, _ = send_origin(
        origin + "/mcp", token, "initialize", {"protocolVersion": version}, captured_headers=headers, timeout=15)
    if status != 403 or gateway_request is not None or payload or marker or not headers.get("empty_body"):
        raise ValueError("direct origin did not return the expected refusal without the gateway credential")
    finished = utc()
    if finished > timestamp(pair["expires_at"]):
        raise ValueError("the route lease expired before discovery completed")
    return {"route": side, "run": observed["run"], "gateway": target["resource_id"],
            "endpoint": observed["endpoint"], "policy_revision": target["policy_revision"],
            "contract_version": contract["version"], "protocol_version": version,
            "started": started.isoformat(), "finished": finished.isoformat(), "pages": pages,
            "origin_sha256": sha256(origin.encode()).hexdigest(), "direct_origin_status": status}


def verify(binding, pair, contract, captures, catalog=None):
    projected = reviewed_schemas(contract["tools"])
    digest = document_hash({name: entry if "output_schema_sha256" in entry else entry["schema_sha256"]
                            for name, entry in projected.items()})
    routes = {}
    for side in GATEWAYS:
        observed, target = route(binding, pair, side)
        capture_row = captures[side]
        expected = {"route": side, "run": observed["run"], "gateway": target["resource_id"],
                    "endpoint": observed["endpoint"], "policy_revision": target["policy_revision"],
                    "contract_version": contract["version"], "protocol_version": contract["protocol_version"]}
        if (any(capture_row[key] != value for key, value in expected.items())
                or capture_row["origin_sha256"] != sha256(observed["origin"].encode()).hexdigest()
                or capture_row["direct_origin_status"] != 403
                or not timestamp(pair["verified_at"]) <= timestamp(capture_row["started"])
                <= timestamp(capture_row["finished"]) <= min(utc(), timestamp(pair["expires_at"]))):
            raise ValueError("discovery is stale or belongs to a different route, version or policy")
        verify_tool_list(contract["tools"], complete_tool_list(capture_row["pages"]))
        routes[side] = expected | {"direct_origin_status": 403}
    deployments = {}
    expires = timestamp(pair["expires_at"])
    if catalog is not None:
        expires = min(expires, timestamp(catalog.get("expires_at", pair["expires_at"])))
        if not timestamp(pair["verified_at"]) <= timestamp(catalog["utc"]) <= min(utc(), expires):
            raise ValueError("API Center verification is outside the reviewed route lease")
        for side, evidence in routes.items():
            matches = [row for row in catalog["verified"] if row["source_api"].lower() == evidence["gateway"].lower() + "/apis/hf-lab"]
            if len(matches) != 1:
                raise ValueError("API Center does not identify one registration for the exact source API")
            row = matches[0]
            if (row["tool_contract_sha256"] != digest or row["policy_sha256"] != pair["routes"][side]["policy_raw_sha256"]
                    or not row["deployment"].lower().startswith(catalog["workspace"].lower() + "/apis/")):
                raise ValueError("API Center registration differs from the reviewed contract, policy or workspace")
            deployments[side] = row["deployment"].lower()
        if len(set(deployments.values())) != 2:
            raise ValueError("API Center must identify two distinct deployments")
    return {"environment": "lab", "contract_version": contract["version"], "tool_contract_sha256": digest,
            "expires_at": expires.isoformat(), "checked_utc": utc().isoformat(), "routes": routes,
            "verified_catalog_deployments": deployments, "independent_rollback_verified": False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    probe = commands.add_parser("capture")
    probe.add_argument("--route", choices=GATEWAYS, required=True)
    probe.add_argument("--client", choices=CLIENTS, required=True)
    review = commands.add_parser("verify")
    review.add_argument("--catalog-receipt", type=Path)
    for side in GATEWAYS:
        review.add_argument(f"--{side}", type=Path, required=True)
    for command in (probe, review):
        command.add_argument("--pair-dir", type=Path, required=True)
        command.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        binding, digest = load_private(args.pair_dir / "bindings.json")
        pair, pair_hash = load_private(args.pair_dir / "pair.json")
        if pair["bindings_sha256"] != digest or binding["environment"] != "lab" or pair["environment"] != "lab":
            raise ValueError("pair differs from the verified lab handoff")
        make_plan(binding)
        contract = json.loads(CONTRACT.read_text())
        if args.action == "capture":
            if guid(binding["tenant_id"]) != guid(os.environ["LAB_TENANT"]) or any(
                guid(binding["gateways"][side]["subscription_id"]) != guid(os.environ[f"LAB_{side.upper()}_SUBSCRIPTION"])
                for side in GATEWAYS
            ):
                raise ValueError("capture is outside the approved lab tenant or subscription pair")
            token = os.environ.pop("LAB_MCP_TOKEN", "")
            if not token:
                raise ValueError("provide the approved delegated test token through the private credential broker")
            result = capture(binding, pair, args.route, args.client, token, contract)
        else:
            sources = {side: load_private(getattr(args, side)) for side in GATEWAYS}
            captures = {side: value for side, (value, _) in sources.items()}
            if any(row["pair_sha256"] != pair_hash for row in captures.values()):
                raise ValueError("discovery capture is not bound to the supplied handoff")
            catalog, catalog_hash = load_private(args.catalog_receipt) if args.catalog_receipt else (None, None)
            result = verify(binding, pair, contract, captures, catalog) | {
                "capture_sha256": {side: source[1] for side, source in sources.items()},
                "catalog_receipt_sha256": catalog_hash,
            }
        checkpoint_once(args.out, result | {"pair_sha256": pair_hash, "binding_sha256": digest})
    except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError, http.client.HTTPException,
            Unauthorized, Forbidden, SigningKeysUnavailable) as error:
        parser.exit(2, f"Federation contract evidence stopped: {error}\n")


if __name__ == "__main__":
    main()
