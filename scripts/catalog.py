"""Read and compare a disposable API Center inventory against approved MCP endpoints."""
import argparse
from hashlib import sha256
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from lab_cost import timestamp
from receipt_signatures import bounded_file, unique_json
from scenario import RUNS, az, checkpoint_once, read, rg_scope, utc, verify_account, write_once

API = "2024-03-01"
ARM = "https://management.azure.com"


def pages(manifest, resource, fetch=az, *, api=API):
    link = f"{ARM}{resource}?api-version={api}"
    seen = set()
    for _ in range(12):
        target = urlsplit(link)
        if (target.scheme != "https" or target.netloc != "management.azure.com"
                or target.path.lower() != resource.lower() or link in seen):
            raise ValueError("catalog pagination left its bound scope or repeated a page")
        seen.add(link)
        response = fetch(manifest, "rest", "--method", "get", "--url", link)
        rows = response["value"]
        if not isinstance(rows, list):
            raise ValueError("unexpected catalog list response")
        yield from rows
        link = response.get("nextLink")
        if not link:
            return
    raise ValueError("catalog pagination limit exceeded")


def endpoint(url):
    if not isinstance(url, str):
        raise ValueError("catalog runtime URL must be a string")
    parts = urlsplit(url)
    if (parts.scheme != "https" or not parts.hostname or parts.netloc != parts.hostname
            or parts.query or parts.fragment or not re.fullmatch(r"/(?:[a-z0-9_-]+/)*[a-z0-9_-]+", parts.path)):
        raise ValueError("catalog runtime URL must be a plain HTTPS origin and path")
    return url


def expected_routes(plan, *, allow_empty=False):
    service = plan["service"]
    owner = plan["owner"]
    support = plan["support_queue"]
    output = {}
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,62}", service):
        raise ValueError("invalid service key")
    for route in plan["routes"]:
        if route["kind"] != "mcp":
            continue
        key = service + "-" + route["name"]
        if key in output or not re.fullmatch(r"[a-z0-9-]{3,90}", key):
            raise ValueError("duplicate or invalid MCP inventory key")
        output[key] = {"endpoint": endpoint(route["endpoint"]), "owner": owner, "support": support}
    if not output and not allow_empty:
        raise ValueError("promotion plan has no MCP route")
    return output


def compare(expected, assets):
    problems = []
    matching = []
    for key, contract in sorted(expected.items()):
        candidates = [asset for asset in assets if asset["key"] == key]
        if len(candidates) != 1:
            problems.append({"key": key, "issue": "missing" if not candidates else "duplicate"})
            continue
        asset, = candidates
        if (asset["kind"] != "mcp" or asset["owner"] != contract["owner"]
                or asset["support"] != contract["support"]
                or asset["endpoints"] != [contract["endpoint"]]):
            problems.append({"key": key, "issue": "kind_owner_support_or_endpoint_drift"})
            continue
        matching.append(key)
    unexpected = sorted({asset["key"] for asset in assets if asset["key"] not in expected})
    for key in unexpected:
        problems.append({"key": key, "issue": "unexpected_asset"})
    return {"matching": matching, "differences": problems}


def advertised(deployment):
    properties = deployment["properties"]
    state = properties.get("state")
    if isinstance(state, str) and state.lower() in ("active", "inactive"):
        return state.lower() == "active"
    if state is None and type(properties.get("isDefault")) is bool:
        # Azure can project isDefault without state. Treat every such returned
        # deployment as potentially advertised, regardless of its default flag.
        return True
    raise ValueError("unexpected deployment state or projection")


def inventory(manifest, fetch=az, *, details=False):
    root = rg_scope(manifest) + f"/providers/Microsoft.ApiCenter/services/{manifest['run']}-inventory"
    live = fetch(manifest, "rest", "--method", "get", "--url", f"{ARM}{root}?api-version={API}")
    if live["id"].lower() != root.lower() or live.get("sku", {}).get("name") != "Free":
        raise ValueError("inventory readback is outside the run or not Free")
    path = root + "/workspaces/default/apis"
    entries = []
    for asset in pages(manifest, path, fetch):
        key = asset["name"]
        asset_id = f"{path}/{key}"
        if asset["id"].lower() != asset_id.lower() or not re.fullmatch(r"[a-z0-9-]{3,90}", key):
            raise ValueError("invalid asset scope in API Center")
        props = asset["properties"]
        urls = []
        deployments = list(pages(manifest, asset_id + "/deployments", fetch))
        for deployment in deployments:
            if details:
                name = deployment["name"]
                if (not re.fullmatch(r"[A-Za-z0-9-]{3,90}", name)
                        or deployment["id"].lower() != f"{asset_id}/deployments/{name}".lower()):
                    raise ValueError("unexpected deployment identity in scoped catalog")
            if advertised(deployment):
                urls.extend(endpoint(url) for url in deployment["properties"]["server"]["runtimeUri"])
        metadata = props.get("customProperties") or {}
        entries.append({"key": key, "kind": props["kind"].lower(), "owner": metadata.get("owner"),
                        "support": metadata.get("supportQueue"), "endpoints": sorted(urls)})
        if details:
            entries[-1].update(metadata=metadata, deployments=deployments)
    return entries


def retirement_snapshot(assets):
    """Keep deployment identity and routing metadata without transient ARM fields."""
    fields = ("state", "isDefault", "definitionId", "environmentId", "server")
    return [
        {key: asset[key] for key in ("key", "kind", "owner", "support", "endpoints", "metadata")} | {
            "deployments": sorted(
                [{"id": row["id"], **{key: row["properties"][key] for key in fields if key in row["properties"]}}
                 for row in asset["deployments"]], key=lambda row: row["id"].lower()
            ),
        }
        for asset in sorted(assets, key=lambda row: row["key"])
    ]


def indexed_snapshot(snapshot, workspace):
    if snapshot["workspace_id"].lower() != workspace.lower():
        raise ValueError("catalog snapshot is from a different workspace")
    rows = snapshot["assets"]
    assets = {asset["key"]: asset for asset in rows}
    if len(assets) != len(rows):
        raise ValueError("catalog snapshot contains duplicate asset keys")
    return assets


def verify_withdrawal(intent, reviewed_sha, before, after, workspace):
    from catalog_release import document_hash

    if document_hash(intent) != reviewed_sha or intent.get("deployment_performed") is not False:
        raise ValueError("catalog withdrawal requires the reviewed retirement intent")
    requested = intent["catalog_assets_to_withdraw"]
    if len(requested) != 1 or intent["retiring_route"]["kind"] != "mcp":
        raise ValueError("select a retirement intent for one MCP catalog asset")
    key, = requested
    if key != f"{intent['scope']['service']}-{intent['retiring_route']['name']}":
        raise ValueError("retirement asset differs from the selected service and route")
    initial = indexed_snapshot(before, workspace)
    final = indexed_snapshot(after, workspace)
    if timestamp(before["observed_at"]) >= timestamp(after["observed_at"]):
        raise ValueError("catalog withdrawal snapshots are out of order")
    preserved = intent["catalog_assets_to_preserve"]
    expected = requested | preserved
    baseline = compare(expected, [initial[name] for name in expected if name in initial])
    if baseline["differences"]:
        raise ValueError("catalog baseline differs from the reviewed route and surviving assets")

    retired = final.get(key)
    if retired is not None and retired != (initial[key] | {"endpoints": []}):
        raise ValueError("retired catalog asset is still advertised or its metadata changed")
    unrelated_before = {name: asset for name, asset in initial.items() if name != key}
    unrelated_after = {name: asset for name, asset in final.items() if name != key}
    if unrelated_before != unrelated_after:
        raise ValueError("catalog withdrawal changed an unrelated asset")
    visible_controls = sorted(name for name, asset in unrelated_after.items() if asset["endpoints"])
    return {"retirement_intent_sha256": reviewed_sha, "workspace_id": workspace, "withdrawn_asset": key,
            "asset_record_retained": retired is not None, "visible_controls": visible_controls,
            "preserved_assets": sorted(unrelated_after), "before_utc": before["observed_at"],
            "after_utc": after["observed_at"], "apim_runtime_verified": False}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["diff", "plan", "plan-release", "verify", "verify-observation",
                                            "snapshot", "verify-withdrawal", "reconcile"])
    parser.add_argument("--run")
    parser.add_argument("--plan", type=Path)
    parser.add_argument("--intent", type=Path)
    parser.add_argument("--reviewed-sha256")
    parser.add_argument("--before", type=Path)
    parser.add_argument("--after", type=Path)
    parser.add_argument("--workspace-id")
    parser.add_argument("--include-deployments", action="store_true", help="Capture the retirement inventory projection")
    parser.add_argument("--release", type=Path, help="Protected deployment binding for verify")
    for name in ("binding", "handoff", "policy-plan", "policy-publication", "policy-readback", "catalog-target"):
        parser.add_argument(f"--{name}", type=Path)
    parser.add_argument("--reviewed-handoff-sha256")
    parser.add_argument("--reviewed-policy-publication-sha256")
    parser.add_argument("--batch", type=Path)
    parser.add_argument("--observation", type=Path)
    parser.add_argument("--observation-sha256")
    parser.add_argument("--observation-out", type=Path)
    parser.add_argument("--out", type=Path, help="New private verification receipt")
    args = parser.parse_args()
    if args.command in {"snapshot", "diff", "verify"} and not re.fullmatch(r"eg-[0-9a-f]{12}", args.run or ""):
        parser.error("invalid run alias")
    try:
        if args.command in {"diff", "plan", "plan-release", "verify", "verify-observation"} and not args.plan:
            raise ValueError("this catalog command requires --plan")
        if args.command == "reconcile":
            from catalog_reconcile import observe, replay
            from catalog_release import MAX_OBSERVATION_BYTES, document_hash

            if not all((args.binding, args.batch, args.reviewed_sha256, args.out)):
                raise ValueError("reconcile requires the run binding, reviewed batch and receipt output")
            if bool(args.observation) == bool(args.observation_out):
                raise ValueError("supply exactly one observation input or output")
            manifest = unique_json(bounded_file(args.binding, 2 * 1024 * 1024, private=True))
            batch = unique_json(bounded_file(args.batch, 4 * 1024 * 1024, private=True))
            if document_hash(batch) != args.reviewed_sha256:
                raise ValueError("release batch differs from the reviewed digest")
            if args.observation:
                raw = bounded_file(args.observation, MAX_OBSERVATION_BYTES, private=True)
                if sha256(raw).hexdigest() != args.observation_sha256:
                    raise ValueError("observation differs from the reviewed file digest")
                report = replay(manifest, batch, unique_json(raw)) | {"observation_sha256": sha256(raw).hexdigest()}
            else:
                report, observation = observe(manifest, batch)
                checkpoint_once(args.observation_out, observation)
                report |= {"observation_sha256": sha256(args.observation_out.read_bytes()).hexdigest()}
            checkpoint_once(args.out, report)
            print(json.dumps({"receipt": str(args.out), "findings": len(report["findings"]),
                              "catalog_writes_performed": False}))
            return 2 if report["findings"] else 0
        if args.command == "verify-withdrawal":
            if not all((args.intent, args.reviewed_sha256, args.before, args.after, args.workspace_id, args.out)):
                raise ValueError("verify-withdrawal requires intent, reviewed digest, snapshots, workspace and output")
            intent = unique_json(bounded_file(args.intent, 256 * 1024))
            before = bounded_file(args.before, 2 * 1024 * 1024)
            after = bounded_file(args.after, 2 * 1024 * 1024)
            receipt = verify_withdrawal(intent, args.reviewed_sha256, unique_json(before), unique_json(after),
                                        args.workspace_id)
            checkpoint_once(args.out, receipt | {"before_sha256": sha256(before).hexdigest(),
                                                  "after_sha256": sha256(after).hexdigest()})
            print(json.dumps({"receipt": str(args.out), "visible_controls": len(receipt["visible_controls"])}))
            return 0
        if args.command == "plan":
            from catalog_release import promotion_metadata
            if not args.out:
                raise ValueError("catalog planning requires --out")
            result = promotion_metadata(read(args.plan))
            write_once(args.out, result)
            print(json.dumps({"assets": len(result["assets"]), "plan": str(args.out)}))
            return 0
        if args.command == "plan-release":
            from catalog_release import document_hash, draft_team_release

            if not all((args.binding, args.handoff, args.reviewed_handoff_sha256, args.policy_plan, args.policy_publication,
                        args.reviewed_policy_publication_sha256, args.policy_readback, args.catalog_target, args.out)):
                raise ValueError("plan-release requires the binding, approved handoff, policy plan and publication, readback, target and output")
            inputs = {name: bounded_file(getattr(args, name), 2 * 1024 * 1024, private=True) for name in
                      ("binding", "plan", "handoff", "policy_plan", "policy_publication", "policy_readback", "catalog_target")}
            publication_sha = sha256(inputs["policy_publication"]).hexdigest()
            if publication_sha != args.reviewed_policy_publication_sha256:
                raise ValueError("policy publication receipt differs from its approved digest")
            values = {name: unique_json(raw) for name, raw in inputs.items()}
            result = draft_team_release(values["binding"], values["plan"], values["handoff"], args.reviewed_handoff_sha256,
                                        values["policy_plan"], sha256(inputs["policy_plan"]).hexdigest(),
                                        values["policy_publication"], publication_sha, values["policy_readback"], values["catalog_target"])
            checkpoint_once(args.out, result)
            print(json.dumps({"release": str(args.out), "sha256": document_hash(result), "publication_performed": False}))
            return 0
        if args.command == "verify-observation":
            from catalog_release import MAX_OBSERVATION_BYTES, document_hash, verify_observation

            if not all((args.binding, args.release, args.reviewed_sha256, args.observation, args.observation_sha256, args.out)):
                raise ValueError("verify-observation requires the binding, approved release, approved observation and output")
            inputs = {name: unique_json(bounded_file(getattr(args, name), 2 * 1024 * 1024, private=True))
                      for name in ("binding", "plan", "release")}
            if document_hash(inputs["release"]) != args.reviewed_sha256:
                raise ValueError("catalog release differs from its approved digest")
            raw = bounded_file(args.observation, MAX_OBSERVATION_BYTES, private=True)
            if sha256(raw).hexdigest() != args.observation_sha256:
                raise ValueError("catalog observation differs from its approved digest")
            result = verify_observation(inputs["binding"], inputs["plan"], inputs["release"], unique_json(raw))
            checkpoint_once(args.out, result | {"observation_sha256": args.observation_sha256})
            print(json.dumps({"verified": len(result["verified"]), "receipt": str(args.out), "azure_collection_performed": False}))
            return 0
        manifest = read(RUNS / args.run / "binding.json")
        if manifest["run"] != args.run:
            raise ValueError("run binding differs from the requested run")
        if args.command == "snapshot":
            if not args.out:
                raise ValueError("snapshot requires --out")
            verify_account(manifest, az(manifest, "account", "show"))
            assets = inventory(manifest, details=args.include_deployments)
            if args.include_deployments:
                assets = retirement_snapshot(assets)
            workspace = rg_scope(manifest) + (
                f"/providers/Microsoft.ApiCenter/services/{manifest['run']}-inventory/workspaces/default"
            )
            checkpoint_once(args.out, {"workspace_id": workspace, "observed_at": utc().isoformat(), "assets": assets})
            print(json.dumps({"snapshot": str(args.out), "assets": len(assets)}))
            return 0
        if args.command == "verify":
            from catalog_release import document_hash, observe, verify
            if not args.release or not args.out:
                raise ValueError("release verification requires --release and --out")
            release = read(args.release)
            if (args.reviewed_sha256 is not None or "release_evidence" in release) and document_hash(release) != args.reviewed_sha256:
                raise ValueError("catalog release differs from its approved digest")
            if args.observation_out:
                result, observation = observe(manifest, read(args.plan), release)
                checkpoint_once(args.observation_out, observation)
                result["observation_sha256"] = sha256(args.observation_out.read_bytes()).hexdigest()
            else:
                result = verify(manifest, read(args.plan), release)
            write_once(args.out, result)
            print(json.dumps({"verified": len(result["verified"]), "receipt": str(args.out),
                              "unreviewed_assets": len(result["unreviewed_assets"])}))
            return 0
        verify_account(manifest, az(manifest, "account", "show"))
        result = compare(expected_routes(read(args.plan)), inventory(manifest))
        print(json.dumps(result, indent=2))
        return 2 if result["differences"] else 0
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as error:
        parser.exit(2, f"Catalog check stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
