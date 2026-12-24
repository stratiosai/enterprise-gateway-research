"""Join a reviewed catalog release to a consumer's discovery and two protected calls."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sys

from catalog_release import document_hash, promotion_metadata
from incident_reconcile import reconcile
from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import checkpoint_once, guid

SOURCES = {"promotion", "release", "catalog_review", "discovery", "incident_binding", "incident_packet"}


def verify_journey(promotion, release, catalog_review, discovery, incident_binding, incident_packet):
    assets = promotion_metadata(promotion)["assets"]
    if len(assets) != 1 or set(release["routes"]) != assets.keys() or len(catalog_review["verified"]) != 1:
        raise ValueError("consumer journey requires one approved MCP asset and deployment")
    asset, = assets
    route, metadata = release["routes"][asset], assets[asset]
    row, = catalog_review["verified"]
    workspace = release["workspace_id"]
    source_api = route["apim_api_id"]
    deployment = f"{workspace}/apis/{asset}/deployments/{route['deployment']}"
    run = release["run"]
    if (release["promotion_sha256"] != document_hash(promotion) or catalog_review["release_sha256"] != document_hash(release)
            or catalog_review["workspace"].lower() != workspace.lower() or catalog_review["run"] != run
            or row["key"] != asset or row["deployment"].lower() != deployment.lower()
            or row["source_api"].lower() != source_api.lower() or row["source_revision"] != route["apim_revision"]
            or row["policy_sha256"] != route["policy_sha256"] or row["tool_contract_sha256"] != metadata["tool_contract_sha256"]
            or catalog_review.get("release_evidence") != release.get("release_evidence")):
        raise ValueError("catalog review is for a different release, source or deployment")

    tenant = guid(release["tenant_id"])
    reader = guid(discovery["reader_id"])
    invoker = guid(discovery.get("authorized_invoker_id", reader))
    source_mode = catalog_review["observation_source_mode"]
    if (source_mode not in {"fixture", "azure_control_plane"} or discovery["run"] != run
            or discovery["observation_source_mode"] != source_mode or guid(discovery["tenant_id"]) != tenant
            or discovery["workspace_id"].lower() != workspace.lower() or discovery["deployment_id"].lower() != deployment.lower()
            or discovery["asset"] != asset or {key: discovery[key] for key in ("endpoint", "owner", "support")}
            != {key: metadata[key] for key in ("endpoint", "owner", "support")}
            or not isinstance(discovery["source_ref"], str) or not discovery["source_ref"].strip()):
        raise ValueError("reader discovery differs from the reviewed catalog entry or evidence lane")
    observed = timestamp(discovery["observed_at"])
    if observed < timestamp(catalog_review["observed_at"]):
        raise ValueError("reader discovery predates the verified catalog observation")

    if (incident_binding["run"] != run or guid(incident_binding["tenant_id"]) != tenant
            or incident_binding["release_sha256"] != catalog_review["release_sha256"]
            or incident_binding["observation_source_mode"] != source_mode
            or incident_binding["gateway_id"].lower() != source_api.rsplit("/", 2)[0].lower()):
        raise ValueError("runtime evidence is outside the discovered gateway or tenant")
    attempts = {row["expected"]: row for row in incident_binding["attempts"]}
    if len(incident_binding["attempts"]) != 2 or set(attempts) != {"denied_before_forward", "read_result"}:
        raise ValueError("consumer proof requires one catalog-only denial and one authorized read")
    mcp, = (row for row in promotion["routes"] if row["kind"] == "mcp")
    allowed = attempts["read_result"]
    denied = attempts["denied_before_forward"]
    reviewed_tools = {tool["name"] for tool in mcp["tools"] if tool["effect"] == "read"}
    if (guid(denied["actor_id"]) != reader or guid(allowed["actor_id"]) != invoker
            or allowed["tool"] != denied["tool"] or allowed["tool"] not in reviewed_tools
            or guid(allowed["client_id"]) not in {guid(value) for value in mcp["authorization"]["clients"]}):
        raise ValueError("runtime proof differs from the approved reader, client or read tool")
    version_evidence = {}
    if (runtime_marker := route.get("runtime_policy_revision")) is not None:
        version = route["version"]
        definition = route["definition"]
        if (row.get("runtime_policy_revision") != runtime_marker or discovery.get("version") != version
                or discovery.get("definition") != definition
                or any(attempt["policy_revision"] != runtime_marker for attempt in attempts.values())):
            raise ValueError("discovery or runtime policy marker differs from the verified catalog version")
        version_evidence = {
            "catalog_version": version, "catalog_definition": definition,
            "source_api_id": source_api, "source_revision": route["apim_revision"],
            "source_policy_sha256": route["policy_sha256"], "runtime_policy_revision": runtime_marker,
            "tool_contract_sha256": metadata["tool_contract_sha256"],
        }
    if any(discovery["source_ref"] == row["source_ref"] for rows in incident_packet.values() for row in rows):
        raise ValueError("catalog discovery and runtime require independent source records")
    reconciled = reconcile(incident_binding, incident_packet, approved_source_api=source_api)
    if not reconciled["reconciled"]:
        raise ValueError("runtime incident lacks the exact gateway decisions and backend results")
    clients = {guid(row["case_ref"]): row for row in incident_packet["client"]}
    edges = {guid(row["case_ref"]): row for row in incident_packet["gateway"]}
    backends = {guid(row["request_id"]): row for row in incident_packet["backend"]}
    for expected, kind in ((denied, "catalog_only"), (allowed, "runtime_granted")):
        case = guid(expected["case_ref"])
        client, edge = clients[case], edges[case]
        backend = backends[guid(edge["request_id"])]
        if (client["endpoint"] != metadata["endpoint"] or client["credential_class"] != kind
                or edge["source_api_id"].lower() != source_api.lower()
                or not observed <= timestamp(client["sent_utc"]) <= timestamp(edge["utc"]) <= timestamp(client["utc"])
                or (kind == "runtime_granted" and not timestamp(edge["utc"]) <= timestamp(backend["utc"]) <= timestamp(client["utc"]))):
            raise ValueError("runtime call does not follow discovery on the approved endpoint with its reviewed credential class")
    if timestamp(clients[guid(denied["case_ref"])]["utc"]) > timestamp(clients[guid(allowed["case_ref"])]["sent_utc"]):
        raise ValueError("the authorized call must follow the catalog-only denial")
    return {"run": run, "catalog_asset": asset, "observation_source_mode": source_mode,
            "tenant_id": tenant, "workspace_id": workspace, "deployment_id": deployment,
            "endpoint": metadata["endpoint"], "reader_id": reader, "authorized_invoker_id": invoker,
            "release_sha256": catalog_review["release_sha256"], "catalog_observed_at": catalog_review["observed_at"],
            "version_evidence": version_evidence,
            "discovery_observed_at": observed.isoformat(), "discovery_source_ref": discovery["source_ref"],
            "catalog_only_probe": {"request_id": guid(edges[guid(denied["case_ref"])]["request_id"]),
                                   "http_status": 403, "backend_calls": 0,
                                   "sent_utc": clients[guid(denied["case_ref"])]["sent_utc"],
                                   "completed_utc": clients[guid(denied["case_ref"])]["utc"]},
            "authorized_probe": {"request_id": guid(edges[guid(allowed["case_ref"])]["request_id"]),
                                 "http_status": 200, "backend_calls": 1,
                                 "sent_utc": clients[guid(allowed["case_ref"])]["sent_utc"],
                                 "completed_utc": clients[guid(allowed["case_ref"])]["utc"]},
            "azure_collection_performed": False, "independent_source_review_required": True}


def main(argv):
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index", required=True, type=Path)
    parser.add_argument("--index-sha256", required=True)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        raw = bounded_file(args.index, 32_000, private=True)
        if sha256(raw).hexdigest() != args.index_sha256:
            raise ValueError("consumer evidence index differs from the approved digest")
        index = unique_json(raw)
        if set(index) != SOURCES:
            raise ValueError("consumer evidence index must list each required source")
        folder = args.index.parent.absolute()
        if folder.resolve() != folder or folder.stat().st_mode & 0o077:
            raise ValueError("consumer evidence directory must be private and unaliased")
        sources = {}
        for name, expected in index.items():
            data = bounded_file(folder / f"{name}.json", 2 * 1024 * 1024, private=True)
            if sha256(data).hexdigest() != expected:
                raise ValueError(f"consumer evidence source {name} differs from the approved digest")
            sources[name] = unique_json(data)
        receipt = verify_journey(**sources)
        checkpoint_once(args.out, receipt | {"index_sha256": args.index_sha256, "source_sha256": index})
        print(json.dumps({"receipt": str(args.out), "azure_collection_performed": False}))
        return 0
    except (AttributeError, KeyError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Catalog consumer journey stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
