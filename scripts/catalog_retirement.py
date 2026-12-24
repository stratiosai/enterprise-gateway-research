"""Authorize owner review of a suspended route and assess its catalog withdrawal evidence."""

import argparse
from datetime import timedelta
import json
from pathlib import Path
import re
from xml.etree.ElementTree import ParseError

from catalog import indexed_snapshot
from catalog_release import APIM_ROUTE, document_hash
from guard_policy import assess_hold
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid, utc
from services.shared.suspension import validate

SHA = re.compile(r"[a-f0-9]{64}")
ASSET = re.compile(r"[a-z0-9-]{3,90}")


def bind(intent, release, publication):
    requested = intent["catalog_assets_to_withdraw"]
    asset, = requested
    retiring = intent["retiring_route"]
    if (
        intent["deployment_performed"] is not False or retiring["kind"] != "mcp" or not ASSET.fullmatch(asset)
        or asset != f"{intent['scope']['service']}-{retiring['name']}"
        or requested[asset]["endpoint"] != retiring["endpoint"]
        or release["promotion_sha256"] != intent["previous_promotion_sha256"]
        or publication["release_sha256"] != document_hash(release)
        or publication["workspace"].lower() != release["workspace_id"].lower()
        or publication["run"] != release["run"]
    ):
        raise ValueError("retirement must match the reviewed route, installed release and catalog publication")
    source = release["routes"][asset]
    workspace = release["workspace_id"]
    api = source["apim_api_id"]
    deployment = f"{workspace}/apis/{asset}/deployments/{source['deployment']}"
    matches = [row for row in publication["verified"] if row["key"] == asset]
    if len(matches) != 1 or not APIM_ROUTE.fullmatch(api):
        raise ValueError("one exact APIM source and catalog deployment is required")
    row, = matches
    if (
        row["source_api"].lower() != api.lower() or row["deployment"].lower() != deployment.lower()
        or row["source_revision"] != source["apim_revision"] or row["policy_sha256"] != source["policy_sha256"]
    ):
        raise ValueError("catalog publication is for a different source, revision, or deployment")
    return {
        "asset": asset, "source_api_id": api, "deployment_id": deployment, "workspace_id": workspace,
        "run": release["run"], "tenant_id": guid(release["tenant_id"]), "endpoint": retiring["endpoint"],
    }


def authorize(intent, release, publication, packet, now):
    target = bind(intent, release, publication)
    if (
        packet["intent_sha256"] != document_hash(intent) or packet["release_sha256"] != document_hash(release)
        or guid(packet["tenant_id"]) != target["tenant_id"] or packet["run"] != target["run"]
        or packet["source_mode"] not in {"fixture", "azure_control_plane"}
        or publication["observation_source_mode"] != packet["source_mode"]
    ):
        raise ValueError("suspension evidence is bound to a different retirement or evidence lane")

    gateway = packet["gateway_hold"]
    backend = packet["backend_hold"]
    path = target["source_api_id"] + "/policies/policy"
    if (
        gateway["resource"].lower() != path.lower() or backend["run"] != target["run"]
        or backend["source_api_id"].lower() != target["source_api_id"].lower()
        or backend["backend_key"] != intent["retiring_route"]["backend"]
        or backend["backend_id"] != release["routes"][target["asset"]]["backend_id"]
        or not backend["etag"] or not isinstance(backend["rules"], dict)
    ):
        raise ValueError("APIM and backend hold records must refer to the exact retiring API")
    # The owner binds the backend server name used by its suspension controller.
    hold = assess_hold(path, gateway, backend["server"], lambda: (validate(backend["rules"]), backend["etag"]))
    if not hold["managed_gateway_block"] or not hold["backend_server_hold"]:
        raise ValueError("both APIM and backend must hold the route before removal")

    seen, session = packet["session_before_hold"], packet["session_after_hold"]
    earliest = timestamp(publication.get("observed_at") or publication["utc"])
    gateway_utc, backend_utc = timestamp(gateway["utc"]), timestamp(backend["utc"])
    observed, replayed = timestamp(seen["utc"]), timestamp(session["utc"])
    if not earliest <= observed < min(gateway_utc, backend_utc) <= max(gateway_utc, backend_utc) < replayed <= now:
        raise ValueError("active-session evidence must bracket both suspension observations")
    if (
        (seen["http_status"], seen["backend_calls"], session["http_status"], session["backend_calls"]) != (200, 1, 403, 0)
        or session["decision"] != "deny_before_forward" or session["backend_window_complete"] is not True
        or not SHA.fullmatch(seen["session_sha256"])
        or any(seen[field] != session[field] for field in ("session_sha256", "actor_id", "client_id", "tool"))
        or guid(seen["request_id"]) == guid(session["request_id"])
    ):
        raise ValueError("the same active session must be refused before forwarding with zero backend calls")
    guid(seen["actor_id"])
    guid(seen["client_id"])
    tools = {row["name"] for row in intent["retiring_route"].get("tools", [])}
    if seen["tool"] not in tools:
        raise ValueError("session did not call a tool from the retirement intent")
    refs = [row["source_ref"] for row in (gateway, backend, seen, session)]
    if len(set(refs)) != 4 or any(not isinstance(ref, str) or not ref.strip() for ref in refs):
        raise ValueError("use independent hold and session evidence records")
    for row in (seen, session):
        if row["source_api_id"].lower() != target["source_api_id"].lower() or row["endpoint"] != target["endpoint"]:
            raise ValueError("session request differs from the approved API or runtime endpoint")
    return target | {
        "intent_sha256": document_hash(intent), "packet_sha256": document_hash(packet),
        "source_mode": packet["source_mode"], "denial_observed_at": replayed.isoformat(),
        "active_session_http": 403, "backend_calls_after_hold": 0,
        "ready_for_owner_removal": True, "route_removal_performed": False,
        "independent_source_review_required": True,
    }


def snapshots(authority, before, observations):
    """Compare full deployment IDs, including invisible deployment rows."""
    target = authority["asset"]
    baseline = indexed_snapshot(before, authority["workspace_id"])
    original = baseline[target]
    deployment, = original["deployments"]
    if (
        deployment["id"].lower() != authority["deployment_id"].lower()
        or original["endpoints"] != [authority["endpoint"]]
    ):
        raise ValueError("catalog baseline does not advertise exactly the reviewed deployment")
    survivors = {name: item for name, item in baseline.items() if name != target}
    previous = timestamp(before["observed_at"])
    first_converged = None
    for snapshot in observations:
        at = timestamp(snapshot["observed_at"])
        if at <= previous:
            raise ValueError("catalog observations must be chronological")
        previous = at
        items = indexed_snapshot(snapshot, authority["workspace_id"])
        if {name: item for name, item in items.items() if name != target} != survivors:
            return "unexpected_inventory_change", at, None, survivors
        retired = items.get(target)
        if retired == original | {"deployments": [], "endpoints": []}:
            first_converged = first_converged or at
        elif retired != original or first_converged is not None:
            return "unexpected_inventory_change", at, None, survivors
    return "converged" if first_converged else "pending", previous, first_converged, survivors


def monitor(authority, change, before, observations, now):
    if (
        authority["ready_for_owner_removal"] is not True or authority["backend_calls_after_hold"] != 0
        or change["authority_sha256"] != document_hash(authority) or change["source_mode"] != authority["source_mode"]
        or change["source_api_id"].lower() != authority["source_api_id"].lower()
        or change["deployment_id"].lower() != authority["deployment_id"].lower()
        or change["action"] != "delete_curated_deployment"
        or change["apim_readback_status"] != 404 or change["apim_readback_code"] != "ResourceNotFound"
        or change["gateway_suspension_maintained_until_removal"] is not True
        or change["backend_suspension_maintained_until_removal"] is not True
        or any(not isinstance(change[key], str) or not change[key].strip()
               for key in ("apim_readback_ref", "catalog_removal_ref"))
        or change["apim_readback_ref"] == change["catalog_removal_ref"]
    ):
        raise ValueError("monitoring requires exact owner removal and APIM absence evidence")
    started = timestamp(change["catalog_removal_utc"])
    deadline = timestamp(change["deadline_utc"])
    if not (
        timestamp(authority["denial_observed_at"]) <= timestamp(before["observed_at"])
        < timestamp(change["apim_readback_utc"]) <= started < deadline
        and deadline - started <= timedelta(hours=24)
        and isinstance(observations, list) and 1 <= len(observations) <= 200
        and all(started <= timestamp(row["observed_at"]) <= now for row in observations)
    ):
        raise ValueError("observations must follow the exact withdrawal in the approved evidence window")

    status, last, first, survivors = snapshots(authority, before, observations)
    late = (first is not None and first > deadline) or (first is None and last >= deadline)
    if status == "pending" and late:
        status = "deadline_breached"
    if status == "converged" and late:
        status = "late_convergence"

    survivor = change.get("surviving_discovery")
    surviving_discovery_verified = False
    if survivor is not None:
        name = survivor["asset"]
        if (
            status not in {"converged", "late_convergence"} or name not in survivors
            or survivor["endpoint"] not in survivors[name]["endpoints"]
            or not first <= timestamp(survivor["observed_at"]) <= now
            or not isinstance(survivor["source_ref"], str) or not survivor["source_ref"].strip()
            or survivor["source_ref"] in (change["apim_readback_ref"], change["catalog_removal_ref"])
        ):
            raise ValueError("surviving discovery must be a fresh observation of an unrelated asset after convergence")
        surviving_discovery_verified = True

    alert = None
    if status == "pending" and now >= deadline and last < deadline:
        status = "observation_overdue"
    if late or status in {"unexpected_inventory_change", "observation_overdue"}:
        alert = {
            "event": "catalog.withdrawal_review_required", "run": authority["run"], "asset": authority["asset"],
            "status": status, "deadline_utc": deadline.isoformat(), "observed_at": last.isoformat(),
        }
    return {
        "run": authority["run"], "asset": authority["asset"], "source_mode": authority["source_mode"],
        "status": status, "deadline_utc": deadline.isoformat(), "last_observed_at": last.isoformat(),
        "first_converged_at": first.isoformat() if first else None,
        "preserved_assets": sorted(survivors) if status != "unexpected_inventory_change" else [],
        "surviving_discovery_verified": surviving_discovery_verified,
        "historical_snapshot_sha256": document_hash(before), "authority_sha256": document_hash(authority),
        "alert_event": alert, "azure_collection_performed": False, "catalog_writes_performed": False,
        "independent_source_review_required": True,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("authorize-removal", "monitor"))
    parser.add_argument("--inputs", type=Path, required=True)
    parser.add_argument("--reviewed-inputs-sha256", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    try:
        inputs = unique_json(bounded_file(args.inputs, 12 * 1024 * 1024, private=True))
        if document_hash(inputs) != args.reviewed_inputs_sha256:
            raise ValueError("retirement inputs differ from the reviewed digest")
        action = authorize if args.command == "authorize-removal" else monitor
        result = action(**inputs, now=utc())
        checkpoint_once(args.out, result)
    except (AttributeError, KeyError, OSError, ParseError, TypeError, ValueError) as error:
        parser.exit(2, f"Catalog retirement review failed ({type(error).__name__}). Check the private scope and evidence.\n")
    print(json.dumps({"receipt": str(args.out), "status": result.get("status", "ready_for_owner_review"),
                      "alert_event": result.get("alert_event"), "catalog_writes_performed": False}))
    if result.get("alert_event"):
        return 2
    if args.command == "monitor" and (
        result["status"] != "converged" or not result["surviving_discovery_verified"]
    ):
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
