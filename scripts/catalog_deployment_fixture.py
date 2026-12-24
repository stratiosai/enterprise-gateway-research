"""Rehearse a remote MCP deployment lifecycle in the isolated Free API Center lab."""
import argparse
import json
import os
import re
import time
from uuid import uuid4

from catalog import API, ARM, inventory, pages
from catalog_fixture import asset_path, request
from catalog_release import center_ref, document_hash, verify_catalog
from protected_stage import cloud_preflight
from scenario import ROOT, RUNS, az, checkpoint_once, lab_cost, read, run_lock, utc

ASSET = "remote-lab-fixture"
ENVIRONMENT = "fixture-testing"
DEPLOYMENT = "fixture-remote"
DEFINITION = "streamable"
ENDPOINT = "https://remote-mcp.invalid/mcp"
OWNER = "synthetic-team"
SUPPORT = "synthetic-support"
TOOL_DIGEST = document_hash({"transport_probe": "b" * 64})
METADATA = {"owner": OWNER, "supportQueue": SUPPORT, "toolContractSha256": TOOL_DIGEST}
EVIDENCE_SCHEMA = "catalog-deployment-readback-v2"


def read_catalog(manifest, baseline, *, fetch=az):
    assets = inventory(manifest, fetch, details=True)
    target = [row for row in assets if row["key"] == ASSET]
    other = [row for row in assets if row["key"] != ASSET]
    if other != baseline or len(target) != 1:
        raise ValueError("fixture inventory changed unexpectedly or did not preserve its baseline")
    return target[0], document_hash(other)


def rehearsal(manifest, checkpoint, *, fetch=az, writer=request, pause=time.sleep):
    root, parent = asset_path(manifest)
    workspace = parent.removesuffix("/apis")
    asset = parent + "/" + ASSET
    environment = workspace + "/environments/" + ENVIRONMENT
    deployment = asset + "/deployments/" + DEPLOYMENT
    baseline = inventory(manifest, fetch, details=True)
    if len(baseline) > 1 or any(row["key"] != "swagger-petstore" or row["kind"] != "rest" for row in baseline):
        raise ValueError("use a new disposable catalog containing only its optional sample")
    existing_metadata = {row["name"].casefold() for row in pages(manifest, root + "/metadataSchemas", fetch)}
    existing_environments = {row["name"].casefold() for row in pages(manifest, workspace + "/environments", fetch)}
    if existing_metadata.intersection(name.casefold() for name in METADATA) or ENVIRONMENT in existing_environments:
        raise ValueError("fixture metadata or environment already exists")

    def create(resource, properties):
        return writer(manifest, "put", resource, {"properties": properties})

    def verify_version(version):
        reviewed = {"environment": ENVIRONMENT, "deployment": DEPLOYMENT, "version": version,
                    "definition": DEFINITION, "version_lifecycle": "preview", "owner": OWNER,
                    "support": SUPPORT, "endpoint": ENDPOINT, "tool_contract_sha256": TOOL_DIGEST}
        observed, unrelated_sha = read_catalog(manifest, baseline, fetch=fetch)
        found = verify_catalog(manifest, workspace, ASSET, reviewed, observed, fetch)
        if found.lower() != deployment.lower() or len(observed["deployments"]) != 1:
            raise ValueError("deployment binding differs from fixture")
        actual = observed["deployments"][0]
        properties = actual["properties"]
        references = {name: center_ref(workspace, properties[field]).lower().removeprefix(root.lower())
                      for name, field in (("environment_path", "environmentId"), ("definition_path", "definitionId"))}
        try:
            verify_catalog(manifest, workspace, ASSET, reviewed | {"version": "unapproved-version"}, observed, fetch)
        except ValueError as error:
            if "wrong environment or definition" not in str(error):
                raise
        else:
            raise ValueError("catalog verification accepted an unapproved version reference")
        checkpoint("verify-" + version, {"version": version, "definition": DEFINITION,
                                         "wrong_version_refused": True,
                                         "state_present": "state" in properties,
                                         "default_flag_present": "isDefault" in properties,
                                         "environment": ENVIRONMENT, "deployment": DEPLOYMENT,
                                         "observed": references | {"deployment_path": actual["id"].lower().removeprefix(root.lower()),
                                                                   "endpoints": observed["endpoints"],
                                                                   "tool_contract_sha256": observed["metadata"]["toolContractSha256"],
                                                                   "unrelated_sha256": unrelated_sha},
                                         "runtime_endpoint_is_synthetic": True})

    def withdraw(version):
        # Withdrawal is allowed only after the catalog readback matched this exact version and fixture.
        writer(manifest, "delete", deployment)
        for attempt in range(8):
            observed, unrelated_sha = read_catalog(manifest, baseline, fetch=fetch)
            if not observed["deployments"] and not observed["endpoints"]:
                checkpoint("withdraw-" + version, {"deployment_absent": True, "unrelated_assets_preserved": True,
                                                    "observed": {"version": version, "deployment_count": len(observed["deployments"]),
                                                                 "endpoints": observed["endpoints"],
                                                                 "unrelated_sha256": unrelated_sha}})
                return
            if attempt < 7:
                pause(3)
        raise ValueError("withdrawn fixture deployment still visible")

    for field in METADATA:
        create(root + "/metadataSchemas/" + field,
               {"schema": json.dumps({"type": "string", "title": field}),
                "assignedTo": [{"entity": "api", "required": False}]})
    create(environment, {"title": "Disposable fixture environment", "kind": "testing"})
    create(asset, {"title": "Disposable remote deployment fixture", "kind": "mcp", "lifecycleStage": "preview",
                   "description": f"Run {manifest['run']}. Synthetic endpoint under a reserved domain.",
                   "customProperties": METADATA})
    checkpoint("asset", {"schemas": sorted(METADATA), "baseline_count": len(baseline),
                         "unrelated_sha256": document_hash(baseline)})

    # Azure deployment references use API Center-scoped paths, independent of subscription.
    for version in ("fixture-v1", "fixture-v2"):
        version_id = f"{asset}/versions/{version}"
        definition = f"{version_id}/definitions/{DEFINITION}"
        create(version_id, {"title": version, "lifecycleStage": "preview"})
        create(definition, {"title": "Synthetic metadata-only definition"})
        create(deployment, {
            "title": "Disposable synthetic deployment", "state": "active",
            "environmentId": environment.removeprefix(root), "definitionId": definition.removeprefix(root),
            "server": {"runtimeUri": [ENDPOINT]},
        })
        verify_version(version)
        withdraw(version)
    checkpoint("complete", {"versions_verified": 2, "withdrawals_verified": 2,
                            "actual_apim_route": False, "portal_reader_verified": False})


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--attempt", default=uuid4().hex)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run) or not re.fullmatch(r"[a-f0-9]{32}", args.attempt):
        parser.error("invalid run alias or attempt ID")
    directory = RUNS / args.run
    try:
        with run_lock(directory):
            manifest = read(directory / "binding.json")
            if (manifest["run"] != args.run or (directory / "cleanup.json").exists()
                    or not (directory / "catalog-free.applied.json").is_file()
                    or lab_cost.timestamp(manifest["expires_at"]) <= utc()):
                raise ValueError("rehearsal requires a current reviewed Free API Center")
            cloud_preflight(manifest)
            root, _ = asset_path(manifest)
            center = az(manifest, "rest", "--method", "get", "--url", f"{ARM}{root}?api-version={API}")
            if center["id"].lower() != root.lower() or center.get("sku", {}).get("name") != "Free":
                raise ValueError("unexpected scope or SKU")
            marker = directory / "catalog-deployment-fixture.started.json"
            evidence = ROOT / "evidence" / args.run / ("catalog-deployment-" + args.attempt)
            checkpoint_once(marker, {"run": args.run, "utc": utc().isoformat(),
                                     "evidence": str(evidence.relative_to(ROOT)), "schema": EVIDENCE_SCHEMA})
            evidence.mkdir(parents=True, mode=0o700)

            def checkpoint(step, fields):
                checkpoint_once(evidence / f"{step}.json", {"run": args.run, "utc": utc().isoformat()} | fields)

            rehearsal(manifest, checkpoint)
            print(json.dumps({"run": args.run, "evidence": str(evidence.relative_to(ROOT)), "versions_verified": 2}))
    except (OSError, ValueError, AttributeError, KeyError, TypeError) as error:
        parser.exit(2, f"Catalog deployment rehearsal stopped: {error}. Clean up the disposable catalog.\n")


if __name__ == "__main__":
    main()
