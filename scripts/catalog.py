"""Read and compare a disposable API Center inventory against approved MCP endpoints."""
import argparse
import json
import os
import re
from pathlib import Path
from urllib.parse import urlsplit

from scenario import RUNS, az, read, rg_scope, verify_account, write_once

API = "2024-03-01"
ARM = "https://management.azure.com"


def pages(manifest, resource, fetch=az):
    link = f"{ARM}{resource}?api-version={API}"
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


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["diff", "plan", "verify"])
    parser.add_argument("--run")
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--release", type=Path, help="Protected deployment binding for verify")
    parser.add_argument("--out", type=Path, help="New private verification receipt")
    args = parser.parse_args()
    if args.command != "plan" and not re.fullmatch(r"eg-[0-9a-f]{12}", args.run or ""):
        parser.error("invalid run alias")
    try:
        if args.command == "plan":
            from catalog_release import promotion_metadata
            if not args.out:
                raise ValueError("catalog planning requires --out")
            result = promotion_metadata(read(args.plan))
            write_once(args.out, result)
            print(json.dumps({"assets": len(result["assets"]), "plan": str(args.out)}))
            return 0
        manifest = read(RUNS / args.run / "binding.json")
        if manifest["run"] != args.run:
            raise ValueError("run binding differs from the requested run")
        if args.command == "verify":
            from catalog_release import verify
            if not args.release or not args.out:
                raise ValueError("release verification requires --release and --out")
            result = verify(manifest, read(args.plan), read(args.release))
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
