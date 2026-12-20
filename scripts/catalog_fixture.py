"""Verify create, version and retirement with metadata-only assets in a disposable Free catalog."""
import argparse
import json
import os
import re
import subprocess
import time
from uuid import uuid4

from catalog import API, ARM, pages
from protected_stage import cloud_preflight
from scenario import ROOT, RUNS, az, lab_cost, read, rg_scope, run_lock, utc, write_once

KINDS = {"catalog-lifecycle-fixture": "mcp", "unrelated-control-fixture": "rest"}


def request(manifest, method, resource, body=None):
    args = ["az", "rest", "--method", method, "--subscription", manifest["subscription_id"],
            "--url", f"{ARM}{resource}?api-version={API}", "--only-show-errors", "-o", "json"]
    if body is not None:
        args.extend(["--headers", "Content-Type=application/json", "If-None-Match=*",
                     "--body", json.dumps(body)])
    result = subprocess.run(args, capture_output=True, text=True, check=False)
    if result.returncode:
        # The configured request can include subscription identifiers. Report only the provider's code.
        code = re.search(r'(?:"code"\s*:\s*"|\bCode:\s*)([A-Za-z0-9._-]+)', result.stderr)
        raise ValueError(f"API Center {method} failed ({code[1] if code else 'unknown provider error'})")
    return json.loads(result.stdout) if result.stdout.strip() else {}


def asset_path(manifest):
    root = rg_scope(manifest) + f"/providers/Microsoft.ApiCenter/services/{manifest['run']}-inventory"
    return root, root + "/workspaces/default/apis"


def fixture_body(key, run):
    return {"properties": {
        "title": "Disposable " + key,
        "kind": KINDS[key],
        "description": f"Run {run}. Metadata-only design fixture. No runtime endpoint.",
        "lifecycleStage": "design",
    }}


def inventory(manifest, parent, lister=pages):
    assets = {}
    for row in lister(manifest, parent):
        key = row["name"]
        if (not re.fullmatch(r"[A-Za-z0-9-]{3,90}", key) or key in assets
                or row["id"].lower() != f"{parent}/{key}".lower()):
            raise ValueError("unexpected asset identity in scoped catalog")
        assets[key] = row
    return assets


def assert_fixture(row, key, run):
    wanted = fixture_body(key, run)["properties"]
    actual = row["properties"]
    if any(actual.get(field) != wanted[field] for field in ("kind", "title", "description")):
        raise ValueError("refusing to mutate an asset without the expected run marker and kind")


def assert_versions(manifest, resource, versions, lister=pages):
    items = list(lister(manifest, resource + "/versions"))
    present = {row["name"]: row for row in items}
    if set(present) != set(versions) or len(present) != len(items):
        raise ValueError("unexpected version inventory")
    for key, item in present.items():
        if (item["id"].lower() != f"{resource}/versions/{key}".lower()
                or item["properties"]["lifecycleStage"] != "design"):
            raise ValueError("unexpected version identity or lifecycle")


def retire(manifest, parent, key, *, writer=request, lister=pages):
    resource = parent + "/" + key
    before = inventory(manifest, parent, lister)
    if key not in before:
        return
    assert_fixture(before[key], key, manifest["run"])
    if list(lister(manifest, resource + "/deployments")):
        raise ValueError("refusing to retire a fixture with deployments")
    versions = list(lister(manifest, resource + "/versions"))
    approved = {"v1", "v2"} if KINDS[key] == "mcp" else set()
    if not {row["name"] for row in versions} <= approved:
        raise ValueError("refusing to retire a fixture with an unowned version")
    for row in versions:
        name = row["name"]
        properties = row["properties"]
        if (row["id"].lower() != f"{resource}/versions/{name}".lower()
                or properties.get("title") != name or properties.get("lifecycleStage") != "design"):
            raise ValueError("refusing to retire a changed fixture version")
    for row in versions:
        writer(manifest, "delete", row["id"])
    writer(manifest, "delete", resource)
    for attempt in range(5):
        after = inventory(manifest, parent, lister)
        if key not in after:
            return
        if attempt < 4:
            time.sleep(3)
    raise ValueError("retired fixture is still visible")


def rehearse(manifest, parent, checkpoint, *, writer=request, lister=pages):
    before = inventory(manifest, parent, lister)
    if set(before) - {"swagger-petstore"} or any(
        row["properties"]["kind"] != "rest" for row in before.values()
    ):
        raise ValueError("catalog rehearsal requires a fresh API Center with only its optional sample")
    dry, control = KINDS
    asset = parent + "/" + dry
    try:
        for key in KINDS:
            writer(manifest, "put", parent + "/" + key, fixture_body(key, manifest["run"]))
        after = inventory(manifest, parent, lister)
        if set(after) != set(KINDS) | set(before):
            raise ValueError("asset creation did not preserve the baseline and add two fixtures")
        for key in KINDS:
            assert_fixture(after[key], key, manifest["run"])
        checkpoint("create", {"kind": "mcp", "fixture_count": 2})
        for version, expected in (("v1", {"v1"}), ("v2", {"v1", "v2"})):
            writer(manifest, "put", f"{asset}/versions/{version}",
                   {"properties": {"title": version, "lifecycleStage": "design"}})
            assert_versions(manifest, asset, expected, lister)
            checkpoint(version, {"versions": sorted(expected)})
        if list(lister(manifest, asset + "/deployments")):
            raise ValueError("metadata-only fixture unexpectedly has a deployment")
        retire(manifest, parent, dry, writer=writer, lister=lister)
        final = inventory(manifest, parent, lister)
        if set(final) != {control} | set(before):
            raise ValueError("retirement did not preserve the unrelated control")
        assert_fixture(final[control], control, manifest["run"])
        checkpoint("retire", {"mcp_asset_absent": True, "unrelated_control_present": True})
    finally:
        errors = []
        for key in KINDS:
            try:
                retire(manifest, parent, key, writer=writer, lister=lister)
            except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
                errors.append(key)
        remaining = inventory(manifest, parent, lister)
        checkpoint("cleanup", {"failed_assets": errors, "remaining_fixtures": sorted(set(remaining) - set(before)),
                               "baseline_preserved": remaining == before})
        if errors or remaining != before:
            raise ValueError("fixture cleanup needs review")


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            manifest = read(directory / "binding.json")
            if (manifest["run"] != args.run or (directory / "cleanup.json").exists()
                    or not (directory / "catalog-free.applied.json").is_file()
                    or lab_cost.timestamp(manifest["expires_at"]) <= utc()):
                raise ValueError("rehearsal requires a current, reviewed Free catalog")
            cloud_preflight(manifest)
            root, parent = asset_path(manifest)
            live = az(manifest, "rest", "--method", "get", "--url", f"{ARM}{root}?api-version={API}")
            if live["id"].lower() != root.lower() or live.get("sku", {}).get("name") != "Free":
                raise ValueError("live inventory is outside the run or is not Free")
            evidence = ROOT / "evidence" / args.run / ("catalog-fixture-" + uuid4().hex)
            evidence.mkdir(parents=True, mode=0o700)

            def checkpoint(step, fields):
                write_once(evidence / f"{step}.json", {"run": args.run, "utc": utc().isoformat()} | fields)

            rehearse(manifest, parent, checkpoint)
            print(json.dumps({"evidence": str(evidence.relative_to(ROOT)),
                              "created_versioned_retired": True, "fixtures_removed": True}))
    except (OSError, ValueError, AttributeError, KeyError, TypeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Catalog rehearsal stopped: {error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
