"""Publish or verify two leased APIM passthrough routes in a disposable Free API Center."""

import argparse
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sys
import time

from agent_audit import load_private
from catalog import inventory, pages, verify_withdrawal
from catalog_fixture import asset_path, request
from catalog_release import (APIM_API, MAX_OBSERVATION_BYTES, arm_get, capture_reads, check_observation_size,
                             document_hash, replay_reads, verify_catalog)
from federation import GATEWAYS, make_plan, timestamp
from federation_contract import CONTRACT, route
from protected_stage import cloud_preflight, federation_boundary
from receipt_signatures import HEX_DIGEST, bounded_file, unique_json
from scenario import RUNS, az, checkpoint_once, guid, provider_override, read, run_lock, utc, verify_account
from tool_contract import reviewed_schemas

METADATA = ("owner", "supportQueue", "toolContractSha256")


def registration(manifest, binding, pair, owners, contract):
    if set(owners) != set(GATEWAYS) or binding["tenant_id"] != manifest["tenant_id"]:
        raise ValueError("catalog owner mapping or tenant differs from the reviewed pair")
    platform, domain = (guid(binding["gateways"][side]["subscription_id"]) for side in GATEWAYS)
    if platform == domain or guid(manifest["subscription_id"]) not in (platform, domain):
        raise ValueError("catalog must be in one of the two verified subscriptions")
    root, parent = asset_path(manifest)
    schemas = reviewed_schemas(contract["tools"])
    tool_digest = document_hash({name: entry if "output_schema_sha256" in entry else entry["schema_sha256"]
                                 for name, entry in schemas.items()})
    entries = {}
    for side in GATEWAYS:
        observed, target = route(binding, pair, side)
        public_endpoint, origin = observed["endpoint"], observed["origin"]
        if not re.fullmatch(rf"https://{observed['run']}-federation\.[a-z0-9.-]+\.azurecontainerapps\.io", origin):
            raise ValueError("passthrough origin must match the exact disposable backend name")
        review = owners[side]
        if set(review) != {"owner", "support", "apim_revision"} or any(
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@ -]{0,99}", review[key]) for key in ("owner", "support")
        ) or not re.fullmatch(r"[1-9][0-9]{0,9}", review["apim_revision"]):
            raise ValueError("provide the approved owner, support queue and numeric API revision for each route")
        raw_hash = observed["policy_raw_sha256"]
        if not re.fullmatch(r"[a-f0-9]{64}", raw_hash):
            raise ValueError("handoff lacks the exact raw APIM policy hash")
        key = f"federation-{side}"
        entries[key] = review | {"source_api": target["resource_id"] + "/apis/hf-lab",
                                  "subscription_id": target["subscription_id"], "origin": origin,
                                  "endpoint": public_endpoint, "policy_sha256": raw_hash,
                                  "environment": key, "deployment": "leased-apim", "version_lifecycle": "preview",
                                  "version": "v" + contract["version"].replace(".", "-"), "definition": "streamable",
                                  "tool_contract_sha256": tool_digest}
    return {"run": manifest["run"], "tenant_id": manifest["tenant_id"], "workspace": parent.removesuffix("/apis"),
            "root": root, "expires_at": min(timestamp(pair["expires_at"]), timestamp(manifest["expires_at"])).isoformat(),
            "contract_version": contract["version"], "entries": entries}


def verify_sources(plan, fetch=az):
    for row in plan["entries"].values():
        account = {"tenant_id": plan["tenant_id"], "subscription_id": row["subscription_id"]}
        verify_account(account, fetch(account, "account", "show"))
        source = row["source_api"]
        props = arm_get(account, source, APIM_API, fetch)
        mcp = props["mcpProperties"]
        kinds = {props[key].lower() for key in ("type", "apiType") if props.get(key)}
        if (kinds != {"mcp"} or props.get("protocols") != ["https"] or props.get("path") != "hf-lab"
                or props.get("apiRevision") != row["apim_revision"] or props.get("isCurrent") is not True
                or props.get("isOnline") is False or props.get("backendId") != "hf-lab"
                or mcp["endpoints"] != {"mcp": {"uriTemplate": "/mcp"}}):
            raise ValueError("live APIM passthrough route differs from the reviewed source")
        backend = arm_get(account, source.rsplit("/apis/", 1)[0] + "/backends/hf-lab", "2024-05-01", fetch)
        if backend["url"].rstrip("/") != row["origin"]:
            raise ValueError("live APIM passthrough backend differs from the reviewed origin")
        policy = arm_get(account, source + "/policies/policy", "2024-05-01", fetch, format="rawxml")
        if sha256(policy["value"].encode()).hexdigest() != row["policy_sha256"]:
            raise ValueError("live APIM policy differs from the reviewed handoff")


def catalog_verify(manifest, plan, fetch=az):
    verify_sources(plan, fetch)
    assets = inventory(manifest, fetch, details=True)
    rows = []
    for key, reviewed in plan["entries"].items():
        matches = [row for row in assets if row["key"] == key]
        if len(matches) != 1:
            raise ValueError("expected one registration for each exact federation source")
        deployment = verify_catalog(manifest, plan["workspace"], key, reviewed, matches[0], fetch)
        rows.append({"key": key, "source_api": reviewed["source_api"], "source_revision": reviewed["apim_revision"],
                     "deployment": deployment, "policy_sha256": reviewed["policy_sha256"],
                     "tool_contract_sha256": reviewed["tool_contract_sha256"]})
    checked = utc()
    if checked >= timestamp(plan["expires_at"]):
        raise ValueError("registration readback finished after the applicable lease expired")
    return {"run": manifest["run"], "utc": checked.isoformat(), "workspace": plan["workspace"], "verified": rows,
            "expires_at": plan["expires_at"], "registration_readback": True}


def inventory_fingerprint(assets):
    rows = indexed_assets(assets)
    normalized = [rows[key] | {"deployments": sorted(rows[key].get("deployments", []), key=lambda row: row["id"].lower())}
                  for key in sorted(rows)]
    return document_hash(normalized)


def publish(manifest, plan, checkpoint, *, fetch=az, writer=request):
    verify_sources(plan, fetch)
    workspace = plan["workspace"]
    before = inventory(manifest, fetch, details=True)
    expected_inventory = plan.get("inventory_baseline_sha256")
    if expected_inventory is not None and inventory_fingerprint(before) != expected_inventory:
        raise ValueError("API Center inventory changed after registration review; reconcile before publication")
    if set(plan["entries"]) & {asset["key"] for asset in before}:
        raise ValueError("registration assets already exist; reconcile ownership and verify instead")
    environments = {row["name"].lower() for row in pages(manifest, workspace + "/environments", fetch)}
    if environments & {row["environment"] for row in plan["entries"].values()}:
        raise ValueError("a registration environment already exists")
    schemas = {row["name"].casefold(): row["properties"]
               for row in pages(manifest, plan["root"] + "/metadataSchemas", fetch)}
    for field in METADATA:
        existing = schemas.get(field.casefold())
        if existing is not None and (json.loads(existing["schema"])["type"] != "string"
                                     or not any(item["entity"] == "api" for item in existing["assignedTo"])):
            raise ValueError("existing API Center metadata schema differs from the approved API field")

    def create(resource, props):
        if utc() >= timestamp(plan["expires_at"]):
            raise ValueError("a source lease expired before registration finished")
        writer(manifest, "put", resource, {"properties": props})

    if expected_inventory is not None and inventory_fingerprint(inventory(manifest, fetch, details=True)) != expected_inventory:
        raise ValueError("API Center inventory changed during preflight; reconcile before publication")
    checkpoint()
    for field in METADATA:
        if field.casefold() not in schemas:
            create(plan["root"] + "/metadataSchemas/" + field,
                   {"schema": json.dumps({"type": "string", "title": field}),
                    "assignedTo": [{"entity": "api", "required": False}]})
    for key, row in plan["entries"].items():
        environment = f"{workspace}/environments/{row['environment']}"
        asset = f"{workspace}/apis/{key}"
        version = f"{asset}/versions/{row['version']}"
        definition = f"{version}/definitions/{row['definition']}"
        create(environment, {"title": key, "kind": "testing"})
        create(asset, {"title": key, "kind": "mcp", "lifecycleStage": "preview",
                       "description": f"Disposable federation pilot {manifest['run']} expiring {plan['expires_at']}.",
                       "customProperties": {"owner": row["owner"], "supportQueue": row["support"],
                                            "toolContractSha256": row["tool_contract_sha256"]}})
        create(version, {"title": row["version"], "lifecycleStage": "preview"})
        create(definition, {"title": "Reviewed MCP discovery schema reference"})
        create(f"{asset}/deployments/{row['deployment']}", {
            "title": "Leased APIM MCP endpoint", "state": "active", "server": {"runtimeUri": [row["endpoint"]]},
            "environmentId": environment.removeprefix(plan["root"]), "definitionId": definition.removeprefix(plan["root"]),
        })
    after = inventory(manifest, fetch, details=True)
    if inventory_fingerprint([asset for asset in after if asset["key"] not in plan["entries"]]) != inventory_fingerprint(before):
        raise ValueError("unrelated API Center inventory changed during registration")
    result = catalog_verify(manifest, plan, fetch)
    if expected_inventory is not None:
        result["inventory_baseline_sha256"] = expected_inventory
    return result


def plan_withdrawal(manifest, registration, registration_sha, side, fetch=az):
    root, parent = asset_path(manifest)
    if (registration["run"] != manifest["run"] or registration["tenant_id"] != manifest["tenant_id"]
            or registration["root"] != root or registration["workspace"] != parent.removesuffix("/apis")
            or set(registration["entries"]) != {f"federation-{name}" for name in GATEWAYS}
            or side not in GATEWAYS or not HEX_DIGEST.fullmatch(registration_sha)
            or utc() >= timestamp(registration["expires_at"])):
        raise ValueError("withdrawal requires the live reviewed disposable catalog and registration lease")
    assets = indexed_assets(inventory(manifest, fetch, details=True))
    retired = f"federation-{side}"
    deployment = None
    for key, reviewed in registration["entries"].items():
        asset = assets[key]
        selected = verify_catalog(manifest, registration["workspace"], key, reviewed, asset, fetch)
        if key == retired:
            if len(asset["deployments"]) != 1 or asset["deployments"][0]["id"].lower() != selected.lower():
                raise ValueError("the selected asset includes another catalog deployment")
            deployment = selected
    asset = f"{registration['workspace']}/apis/{retired}"
    version = registration["entries"][retired]["version"]
    history = deployment_history(manifest, asset, version, fetch)
    return {"run": manifest["run"], "workspace": registration["workspace"], "expires_at": registration["expires_at"],
            "registration_plan_sha256": registration_sha, "side": side, "asset": retired,
            "deployment": deployment, "assets_before": assets, "asset_version": version,
            "history_before": history, "observed_at": utc().isoformat()}


def deployment_history(manifest, asset, version, fetch):
    return {"versions": sorted(pages(manifest, asset + "/versions", fetch), key=lambda row: row["id"]),
            "definitions": sorted(pages(manifest, f"{asset}/versions/{version}/definitions", fetch),
                                  key=lambda row: row["id"])}


def recover_registration(manifest, plan, plan_sha, started, *, fetch=az, clock=utc):
    """Read back an attempted publication without submitting any catalog writes."""
    began = timestamp(started["utc"])
    if (started["plan_sha256"] != plan_sha or plan["run"] != manifest["run"]
            or plan["tenant_id"] != manifest["tenant_id"]
            or not began <= clock() < timestamp(plan["expires_at"]) <= timestamp(manifest["expires_at"])):
        raise ValueError("registration recovery differs from the original approved attempt or lease")
    baseline = plan.get("inventory_baseline_sha256")
    if baseline is None:
        raise ValueError("registration recovery requires the original reviewed inventory baseline")
    verify_sources(plan, fetch)
    workspace = plan["workspace"]
    assets = indexed_assets(inventory(manifest, fetch, details=True))
    unrelated = [row for key, row in assets.items() if key not in plan["entries"]]
    if inventory_fingerprint(unrelated) != baseline:
        raise ValueError("unrelated inventory differs from the reviewed registration baseline")

    def listed(parent, name, rows, *, exclusive=False):
        matches = [row for row in rows if row["name"].casefold() == name.casefold()]
        if exclusive and len(matches) != len(rows):
            raise ValueError("recovered catalog asset contains an unexpected child resource")
        if len(matches) > 1 or (matches and matches[0]["id"].lower() != f"{parent}/{name}".lower()):
            raise ValueError("recovered catalog resource has an ambiguous or unexpected identity")
        return matches[0]["properties"] if matches else None

    metadata_root = plan["root"] + "/metadataSchemas"
    metadata_rows = list(pages(manifest, metadata_root, fetch))
    environment_root = workspace + "/environments"
    environments = list(pages(manifest, environment_root, fetch))
    schemas = {}
    for field in METADATA:
        props = listed(metadata_root, field, metadata_rows)
        if props is not None and (json.loads(props["schema"])["type"] != "string"
                                  or not any(item["entity"] == "api" for item in props["assignedTo"])):
            raise ValueError("recovered API Center metadata schema differs from the approved API field")
        schemas[field] = props is not None

    entries = {}
    verified = []
    for key, row in plan["entries"].items():
        asset = assets.get(key)
        asset_id = f"{workspace}/apis/{key}"
        environment = listed(environment_root, row["environment"], environments) is not None
        versions = asset_id + "/versions"
        version = (listed(versions, row["version"], list(pages(manifest, versions, fetch)), exclusive=True)
                   if asset is not None else None)
        definitions = f"{versions}/{row['version']}/definitions"
        definition = (listed(definitions, row["definition"], list(pages(manifest, definitions, fetch)), exclusive=True) is not None
                      if version is not None else False)
        if asset is not None and (asset["kind"] != "mcp" or asset["owner"] != row["owner"]
                                  or asset["support"] != row["support"]
                                  or asset["metadata"].get("toolContractSha256") != row["tool_contract_sha256"]):
            raise ValueError(f"{key}: recovered asset ownership or tool contract differs")
        if version is not None and version["lifecycleStage"].lower() != row["version_lifecycle"]:
            raise ValueError(f"{key}: recovered version lifecycle differs")
        present = {"environment": environment, "asset": asset is not None,
                   "version": version is not None, "definition": definition}
        if asset is not None and asset["deployments"]:
            if len(asset["deployments"]) != 1 or not all(present.values()) or not all(schemas.values()):
                raise ValueError(f"{key}: a deployment exists without its reviewed prerequisites")
            deployment = verify_catalog(manifest, workspace, key, row, asset, fetch)
            verified.append({"key": key, "source_api": row["source_api"], "source_revision": row["apim_revision"],
                             "deployment": deployment, "policy_sha256": row["policy_sha256"],
                             "tool_contract_sha256": row["tool_contract_sha256"]})
        entries[key] = present | {"deployment": bool(asset and asset["deployments"])}

    checked = clock()
    if checked >= timestamp(plan["expires_at"]):
        raise ValueError("registration recovery finished after the applicable lease expired")
    complete = all(schemas.values()) and len(verified) == len(plan["entries"])
    return {"run": manifest["run"], "workspace": workspace, "utc": checked.isoformat(),
            "expires_at": plan["expires_at"], "inventory_baseline_sha256": baseline,
            "plan_sha256": plan_sha, "attempt_started_utc": started["utc"], "registration_readback": complete,
            "registration_progress": "complete" if complete else "incomplete", "writes_performed": 0,
            "metadata_schemas": schemas, "entries": entries, "verified": verified}


def observe_registration(manifest, plan, plan_sha, started, *, fetch=az):
    capture, requests = capture_reads(fetch)
    receipt = recover_registration(manifest, plan, plan_sha, started, fetch=capture)
    observation = {"run": receipt["run"], "observed_at": receipt["utc"], "started": started,
                   "binding_sha256": document_hash(manifest), "plan_sha256": plan_sha,
                   "source_mode": "azure_control_plane" if fetch is az else "fixture", "requests": requests}
    check_observation_size(observation)
    return receipt, observation


def verify_registration_observation(manifest, plan, plan_sha, observation):
    if (observation["run"] != manifest["run"] or observation["binding_sha256"] != document_hash(manifest)
            or observation["plan_sha256"] != plan_sha):
        raise ValueError("registration observation differs from the reviewed run binding or plan")
    observed_at = timestamp(observation["observed_at"])
    with replay_reads(observation) as replay:
        receipt = recover_registration(manifest, plan, plan_sha, observation["started"],
                                       fetch=replay, clock=lambda: observed_at)
    return receipt | {"pair_sha256": plan["pair_sha256"], "observation_source_mode": observation["source_mode"],
                      "control_plane_reads_verified": len(observation["requests"]),
                      "reviewed_at": utc().isoformat(), "azure_collection_performed": False}


def indexed_assets(assets):
    indexed = {row["key"]: row for row in assets}
    if len(indexed) != len(assets):
        raise ValueError("the catalog inventory contains duplicate assets")
    return indexed


def snapshot_projection(workspace, observed_at, assets):
    fields = ("key", "kind", "owner", "support", "endpoints")
    return {"workspace_id": workspace, "observed_at": observed_at,
            "assets": [{field: row[field] for field in fields} for _, row in sorted(assets.items())]}


def observe_withdrawal(manifest, approved, before_observed_at, *, fetch=az, pause=time.sleep):
    asset = approved["asset"]
    baseline = approved["assets_before"]
    expected = baseline | {asset: baseline[asset] | {"endpoints": [], "deployments": []}}
    for attempt in range(6):
        if utc() >= timestamp(approved["expires_at"]):
            raise ValueError("catalog withdrawal observation reached the lease deadline")
        current = indexed_assets(inventory(manifest, fetch, details=True))
        if current == expected:
            history = deployment_history(manifest, f"{approved['workspace']}/apis/{asset}",
                                         approved["asset_version"], fetch)
            if history != approved["history_before"]:
                raise ValueError("catalog version or definition history changed during withdrawal")
            observed_at = utc()
            if not (timestamp(approved["observed_at"]) <= timestamp(before_observed_at)
                    < observed_at < timestamp(approved["expires_at"])):
                raise ValueError("withdrawal snapshot times differ from the reviewed execution window")
            workspace = approved["workspace"]
            after = observed_at.isoformat()
            return {"run": manifest["run"], "workspace": workspace, "deployment": approved["deployment"],
                    "withdrawn_asset": asset, "preserved_assets": sorted(set(expected) - {asset}),
                    "asset_history_preserved": True, "deployment_absent": True,
                    "history_sha256": document_hash(history), "observed_at": after,
                    "before": snapshot_projection(workspace, before_observed_at, baseline),
                    "after": snapshot_projection(workspace, after, current)}
        if current != baseline:
            raise ValueError("unexpected catalog change while observing withdrawal")
        if attempt < 5:
            pause(min(2, max(0, (timestamp(approved["expires_at"]) - utc()).total_seconds())))
    raise ValueError("catalog withdrawal is pending; use resume-withdraw to observe without deletion")


def apply_withdrawal(manifest, registration, registration_sha, approved, checkpoint, *, fetch=az, writer=request,
                     pause=time.sleep):
    current = plan_withdrawal(manifest, registration, registration_sha, approved["side"], fetch)
    if current != approved | {"observed_at": current["observed_at"]}:
        raise ValueError("catalog inventory changed after the withdrawal plan was reviewed")
    if utc() >= timestamp(approved["expires_at"]):
        raise ValueError("catalog withdrawal lease expired after preflight")
    before = current["observed_at"]
    checkpoint(before)
    writer(manifest, "delete", approved["deployment"])
    return observe_withdrawal(manifest, approved, before, fetch=fetch, pause=pause)


def active_binding(directory, run, stage):
    manifest = read(directory / "binding.json")
    if (manifest["run"] != run or (directory / "cleanup.json").exists()
            or not (directory / f"{stage}.applied.json").is_file() or timestamp(manifest["expires_at"]) <= utc()):
        raise ValueError("catalog operation requires a current applied lab run")
    federation_boundary(manifest)
    cloud_preflight(manifest)
    return manifest


def verify_retirement(binding, plan, publication, before, after, side, plan_sha):
    make_plan(binding)
    keys = {f"federation-{name}" for name in GATEWAYS}
    entries = plan["entries"]
    indexed = {row["key"]: row for row in publication["verified"]}
    if (guid(binding["tenant_id"]) != guid(plan["tenant_id"]) or set(entries) != keys
            or set(indexed) != keys or len(publication["verified"]) != len(keys)
            or publication["plan_sha256"] != plan_sha or publication["workspace"] != plan["workspace"]
            or publication["run"] != plan["run"] or publication["pair_sha256"] != plan["pair_sha256"]
            or publication["registration_readback"] is not True):
        raise ValueError("registration receipt differs from the approved federation publication")
    if not (timestamp(publication["utc"]) <= timestamp(before["observed_at"])
            < timestamp(after["observed_at"]) < timestamp(plan["expires_at"])):
        raise ValueError("retirement snapshots must follow registration within the approved lease")
    for name, gateway in binding["gateways"].items():
        key = f"federation-{name}"
        row = entries[key]
        readback = indexed[key]
        source = gateway["resource_id"] + "/apis/hf-lab"
        deployment = f"{plan['workspace']}/apis/{key}/deployments/{row['deployment']}"
        if (row["source_api"].lower() != source.lower() or readback["source_api"].lower() != source.lower()
                or guid(row["subscription_id"]) != guid(gateway["subscription_id"])
                or readback["deployment"].lower() != deployment.lower()
                or any(readback[field] != row[field] for field in ("policy_sha256", "tool_contract_sha256"))
                or readback["source_revision"] != row["apim_revision"]):
            raise ValueError("catalog deployment or source differs from the reviewed gateway")
    retired = f"federation-{side}"
    preserved, = keys - {retired}
    contract = {key: {field: values[field] for field in ("endpoint", "owner", "support")}
                for key, values in entries.items()}
    intent = {"scope": {"service": "federation"}, "retiring_route": {"name": side, "kind": "mcp"},
              "catalog_assets_to_withdraw": {retired: contract[retired]},
              "catalog_assets_to_preserve": {preserved: contract[preserved]}, "deployment_performed": False}
    observed = verify_withdrawal(intent, document_hash(intent), before, after, plan["workspace"])
    if preserved not in observed["visible_controls"]:
        raise ValueError("the other gateway must stay visible in the shared catalog")
    return observed | {"tenant_id": plan["tenant_id"], "retired_side": side, "registration_plan_sha256": plan_sha,
                       "registration_pair_sha256": plan["pair_sha256"],
                       "retired_source_api": entries[retired]["source_api"],
                       "preserved_source_api": entries[preserved]["source_api"],
                       "preserved_endpoint": entries[preserved]["endpoint"], "lease_expires_at": plan["expires_at"],
                       "independent_source_review_required": True}


def retirement_cli(argv):
    parser = argparse.ArgumentParser(description="Verify independent federation catalog retirement offline.")
    for key in ("bindings", "registration-plan", "out"):
        parser.add_argument(f"--{key}", type=Path, required=True)
    registration = parser.add_mutually_exclusive_group(required=True)
    registration.add_argument("--registration-receipt", type=Path)
    registration.add_argument("--registration-observation", type=Path)
    parser.add_argument("--registration-observation-sha256")
    parser.add_argument("--catalog-binding", type=Path)
    for key in ("before", "after", "withdrawal-receipt"):
        parser.add_argument(f"--{key}", type=Path)
    parser.add_argument("--withdrawal-receipt-sha256")
    parser.add_argument("--side", choices=GATEWAYS, required=True)
    parser.add_argument("--plan-sha256", required=True)
    args = parser.parse_args(argv)
    required = ("bindings", "registration_plan")
    if args.registration_observation:
        if not args.catalog_binding or not args.registration_observation_sha256:
            raise ValueError("provide the private catalog binding and reviewed registration observation digest")
        required += ("catalog_binding", "registration_observation")
    elif args.catalog_binding or args.registration_observation_sha256:
        raise ValueError("use catalog binding and observation digest with a registration observation")
    else:
        required += ("registration_receipt",)
    if args.withdrawal_receipt:
        if args.before or args.after or not args.withdrawal_receipt_sha256:
            raise ValueError("supply a pinned withdrawal receipt or two separate snapshots")
        required += ("withdrawal_receipt",)
    elif not (args.before and args.after) or args.withdrawal_receipt_sha256:
        raise ValueError("supply a pinned withdrawal receipt or two separate snapshots")
    else:
        required += ("before", "after")
    payloads = {key: bounded_file(getattr(args, key), MAX_OBSERVATION_BYTES if key == "registration_observation"
                                 else 2 * 1024 * 1024, private=True) for key in required}
    pins = {key: sha256(value).hexdigest() for key, value in payloads.items()}
    if pins["registration_plan"] != args.plan_sha256:
        raise ValueError("registration plan differs from the reviewed digest")
    data = {key: unique_json(value) for key, value in payloads.items()}
    registration_evidence = {}
    if args.registration_observation:
        if pins["registration_observation"] != args.registration_observation_sha256:
            raise ValueError("registration observation differs from the reviewed digest")
        publication = verify_registration_observation(data["catalog_binding"], data["registration_plan"],
                                                       args.plan_sha256, data["registration_observation"])
        registration_evidence = {"registration_observation_replayed": True,
                                 "registration_source_mode": publication["observation_source_mode"],
                                 "registration_control_plane_reads": publication["control_plane_reads_verified"]}
    else:
        publication = data["registration_receipt"]
        if "observation_sha256" in publication:
            raise ValueError("provide the original registration observation and reviewed digest for replay")
    if args.withdrawal_receipt:
        receipt = data["withdrawal_receipt"]
        plan = data["registration_plan"]
        asset = f"federation-{args.side}"
        deployment = f"{plan['workspace']}/apis/{asset}/deployments/{plan['entries'][asset]['deployment']}"
        if (pins["withdrawal_receipt"] != args.withdrawal_receipt_sha256
                or receipt["registration_plan_sha256"] != args.plan_sha256
                or receipt["run"] != plan["run"] or receipt["workspace"] != plan["workspace"]
                or receipt["withdrawn_asset"] != asset or receipt["deployment"].lower() != deployment.lower()
                or receipt["asset_history_preserved"] is not True or receipt["deployment_absent"] is not True):
            raise ValueError("withdrawal receipt differs from the reviewed deployment or digest")
        data["before"], data["after"] = receipt["before"], receipt["after"]
    report = verify_retirement(data["bindings"], data["registration_plan"], publication,
                               data["before"], data["after"], args.side, args.plan_sha256)
    checkpoint_once(args.out, report | registration_evidence | {"source_sha256": pins, "live_collection_performed": False})
    print(args.out)


def registration_observation_cli(argv):
    parser = argparse.ArgumentParser(description="Replay saved federation registration recovery offline.")
    for key in ("binding", "registration-plan", "observation", "out"):
        parser.add_argument(f"--{key}", required=True, type=Path)
    parser.add_argument("--plan-sha256", required=True)
    parser.add_argument("--observation-sha256", required=True)
    args = parser.parse_args(argv)
    plan = bounded_file(args.registration_plan, 2 * 1024 * 1024, private=True)
    observation = bounded_file(args.observation, MAX_OBSERVATION_BYTES, private=True)
    if (sha256(plan).hexdigest() != args.plan_sha256
            or sha256(observation).hexdigest() != args.observation_sha256):
        raise ValueError("registration plan or observation differs from the reviewed digest")
    manifest = unique_json(bounded_file(args.binding, 2 * 1024 * 1024, private=True))
    receipt = verify_registration_observation(manifest, unique_json(plan), args.plan_sha256, unique_json(observation))
    checkpoint_once(args.out, receipt | {"observation_sha256": args.observation_sha256})
    print(args.out)
    return 0 if receipt["registration_readback"] else 2


def main():
    os.umask(0o077)
    if sys.argv[1:2] == ["verify-registration-observation"]:
        try:
            return registration_observation_cli(sys.argv[2:])
        except (KeyError, OSError, ValueError, TypeError, AttributeError) as error:
            raise SystemExit(f"Federation registration review stopped: {error}") from error
    if sys.argv[1:2] == ["verify-retirement"]:
        try:
            return retirement_cli(sys.argv[2:])
        except (KeyError, OSError, ValueError, TypeError, AttributeError) as error:
            raise SystemExit(f"Federation retirement review stopped: {error}") from error
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("plan", "apply", "verify", "resume-registration",
                                           "plan-withdraw", "withdraw", "resume-withdraw"))
    parser.add_argument("--run", required=True, help="Disposable run owning the Free API Center")
    for name in ("pair-dir", "owners", "out"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--reviewed-plan", type=Path)
    parser.add_argument("--plan-sha256")
    parser.add_argument("--observation-out", type=Path)
    parser.add_argument("--side", choices=GATEWAYS)
    parser.add_argument("--withdrawal-plan", type=Path)
    parser.add_argument("--withdrawal-plan-sha256")
    args = parser.parse_args()
    try:
        if provider_override() or not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
            raise ValueError("use the exact disposable run and approved Azure CLI context")
        if args.out.exists() or args.out.is_symlink() or not args.out.parent.is_dir():
            raise ValueError("use a new receipt or plan path in a protected directory")
        if args.observation_out and (args.action != "resume-registration" or args.observation_out.exists()
                                     or args.observation_out.is_symlink() or not args.observation_out.parent.is_dir()
                                     or args.observation_out.resolve() == args.out.resolve()):
            raise ValueError("use a separate new private observation path with resume-registration")
        binding, binding_hash = load_private(args.pair_dir / "bindings.json")
        pair, pair_hash = load_private(args.pair_dir / "pair.json")
        owners, owners_hash = load_private(args.owners)
        if (binding["environment"] != "lab" or pair["environment"] != "lab" or pair["bindings_sha256"] != binding_hash
                or not timestamp(pair["verified_at"]) <= utc() < timestamp(pair["expires_at"])):
            raise ValueError("registration requires a current verified federation handoff")
        make_plan(binding)
        runs = {side: route(binding, pair, side)[0]["run"] for side in GATEWAYS}
        with ExitStack() as locks:
            for run in sorted({args.run, *runs.values()}):
                locks.enter_context(run_lock(RUNS / run))
            manifest = active_binding(RUNS / args.run, args.run, "catalog-free")
            for side, run in runs.items():
                source = active_binding(RUNS / run, run, "federation-publish-gateway")
                observed = pair["routes"][side]
                if (guid(source["subscription_id"]) != guid(observed["subscription_id"])
                        or source["tenant_id"] != manifest["tenant_id"]
                        or timestamp(source["expires_at"]) < timestamp(pair["expires_at"])):
                    raise ValueError("source run scope or lease differs from the reviewed pair")
            contract = json.loads(CONTRACT.read_text())
            plan = registration(manifest, binding, pair, owners, contract) | {
                "pair_sha256": pair_hash, "owners_sha256": owners_hash}
            if args.action == "plan":
                verify_sources(plan)
                plan["inventory_baseline_sha256"] = inventory_fingerprint(inventory(manifest, details=True))
                checkpoint_once(args.out, plan)
                print(sha256(args.out.read_bytes()).hexdigest())
                return
            approved, digest = load_private(args.reviewed_plan) if args.reviewed_plan else (None, None)
            if approved is not None and "inventory_baseline_sha256" in approved:
                baseline_sha = approved["inventory_baseline_sha256"]
                if not HEX_DIGEST.fullmatch(baseline_sha):
                    raise ValueError("reviewed registration plan has an invalid catalog inventory digest")
                plan["inventory_baseline_sha256"] = baseline_sha
            if approved != plan or digest != args.plan_sha256:
                raise ValueError("exact reviewed registration plan and digest are required")
            if args.action == "resume-registration":
                marker = RUNS / args.run / "federation-catalog.started.json"
                started = unique_json(bounded_file(marker, 32_000, private=True))
                if args.observation_out:
                    result, observation = observe_registration(manifest, approved, digest, started)
                    checkpoint_once(args.observation_out, observation)
                    result["observation_sha256"] = sha256(args.observation_out.read_bytes()).hexdigest()
                else:
                    result = recover_registration(manifest, plan, digest, started)
                checkpoint_once(args.out, result | {"pair_sha256": pair_hash})
                print(args.out)
                return 0 if result["registration_readback"] else 2
            if args.action == "plan-withdraw":
                if not args.side:
                    raise ValueError("select an explicit federation side for withdrawal")
                withdrawal = plan_withdrawal(manifest, plan, digest, args.side)
                checkpoint_once(args.out, withdrawal)
                print(sha256(args.out.read_bytes()).hexdigest())
                return
            if args.action in ("withdraw", "resume-withdraw"):
                if not args.withdrawal_plan:
                    raise ValueError("provide a reviewed withdrawal plan")
                withdrawal, withdrawal_sha = load_private(args.withdrawal_plan)
                side = withdrawal["side"]
                if (side not in GATEWAYS or args.withdrawal_plan_sha256 != withdrawal_sha
                        or withdrawal["registration_plan_sha256"] != digest
                        or withdrawal["run"] != manifest["run"] or withdrawal["workspace"] != plan["workspace"]
                        or withdrawal["expires_at"] != plan["expires_at"]):
                    raise ValueError("withdrawal plan or digest differs from the approved registration and lease")
                marker = RUNS / args.run / f"federation-catalog-withdraw-{side}.started.json"
                started = {"withdrawal_plan_sha256": withdrawal_sha, "deployment": withdrawal["deployment"]}

                def checkpoint(observed_at):
                    if marker.exists():
                        raise ValueError("withdrawal was already attempted; use resume-withdraw")
                    checkpoint_once(marker, started | {"utc": utc().isoformat(), "before_observed_at": observed_at})

                if args.action == "withdraw":
                    result = apply_withdrawal(manifest, plan, digest, withdrawal, checkpoint)
                else:
                    recorded = read(marker)
                    if any(recorded[key] != value for key, value in started.items()):
                        raise ValueError("resume does not match the original withdrawal attempt")
                    before = recorded.get("before_observed_at", withdrawal["observed_at"])
                    result = observe_withdrawal(manifest, withdrawal, before)
                    if "before_observed_at" not in recorded:
                        result["before_from_reviewed_plan"] = True
                checkpoint_once(args.out, result | {"withdrawal_plan_sha256": withdrawal_sha,
                                                    "registration_plan_sha256": digest})
                print(args.out)
                return
            if args.action == "apply":
                marker = RUNS / args.run / "federation-catalog.started.json"

                def checkpoint():
                    checkpoint_once(marker, {"plan_sha256": digest, "utc": utc().isoformat()})

                result = publish(manifest, plan, checkpoint)
            else:
                result = catalog_verify(manifest, plan)
            checkpoint_once(args.out, result | {"plan_sha256": digest, "pair_sha256": pair_hash})
            print(args.out)
    except (KeyError, OSError, ValueError, TypeError, AttributeError) as error:
        parser.exit(2, f"Federation registration stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
