"""Deploy, verify and remove the isolated Developer APIM foundation."""
import argparse
from datetime import timedelta
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET

from federation import guid, require
from protected_stage import cloud_preflight, federation_boundary
from scenario import BUDGET_THRESHOLDS, ROOT, RUNS, az, https_status, provider_override, read, rg_scope, run_tags, utc, write_once
from tenant_preflight import ARM, read_list


def execute(script, *arguments, timeout=3700):
    result = subprocess.run([sys.executable, str(ROOT / "scripts" / script), *arguments],
                            capture_output=True, text=True, timeout=timeout, check=False)
    if result.returncode:
        raise ValueError(f"{script} {arguments[0]} stopped with exit {result.returncode}; inspect the private run state")
    return json.loads(result.stdout)


def inspect_live(manifest):
    run = manifest["run"]
    group = rg_scope(manifest).lower()
    gateway = group + f"/providers/microsoft.apimanagement/service/{run}-apim"
    workspace = group + f"/providers/microsoft.operationalinsights/workspaces/{run}-logs"
    component = group + f"/providers/microsoft.insights/components/{run}-insights"
    host = f"{run}-apim.azure-api.net"

    def fetch(url):
        return az(manifest, "rest", "--method", "get", "--headers", "Accept=application/json", "--url", url)

    service = fetch(f"{ARM}{gateway}?api-version=2024-05-01")
    require(service["id"].lower() == gateway and service["tags"] == run_tags(manifest)
            and service["location"].replace(" ", "").lower() == manifest["region"]
            and service["sku"]["name"] == "Developer" and service["sku"]["capacity"] == 1
            and service["properties"]["provisioningState"] == "Succeeded"
            and service["properties"]["gatewayUrl"].rstrip("/") == "https://" + host,
            "live APIM does not match the reviewed single Developer foundation")
    managed = service["identity"]["userAssignedIdentities"]
    expected_identity = group + f"/providers/microsoft.managedidentity/userassignedidentities/{run}-gateway"
    require(service["identity"]["type"] == "UserAssigned"
            and {key.lower() for key in managed} == {expected_identity}, "unexpected gateway workload identity")
    policy = fetch(f"{ARM}{gateway}/policies/policy?format=rawxml&api-version=2024-05-01")
    require(policy["id"].lower() == gateway + "/policies/policy", "unexpected policy readback")
    inbound = ET.fromstring(policy["properties"]["value"]).find("inbound")
    require([item.tag for item in inbound] == ["return-response"]
            and inbound.find("return-response/set-status").get("code") == "403",
            "live inbound foundation does not have the deny policy")
    api_inventory = list(read_list(fetch, f"{ARM}{gateway}/apis?api-version=2025-09-01-preview"))
    require(not any(row["name"] in {"catalog", "hf-lab"} or row["properties"].get("type") == "mcp"
                    for row in api_inventory), "a protected lab route was published prematurely")
    diagnostic = fetch(f"{ARM}{gateway}/providers/microsoft.insights/diagnosticSettings/protected-read?api-version=2021-05-01-preview")
    settings = diagnostic["properties"]
    enabled_categories = {row["category"] for row in settings["logs"] if row.get("enabled")}
    require(diagnostic["id"].lower() == gateway + "/providers/microsoft.insights/diagnosticsettings/protected-read"
            and settings["workspaceId"].lower() == workspace and settings["logAnalyticsDestinationType"] == "Dedicated"
            and enabled_categories == {"GatewayLogs", "GatewayMCPLogs"},
            "APIM diagnostics do not match the run-owned workspace and resource log category")
    insights = fetch(f"{ARM}{component}?api-version=2020-02-02")
    require(insights["id"].lower() == component and insights["properties"]["WorkspaceResourceId"].lower() == workspace,
            "Application Insights points to another workspace")
    code = https_status(f"https://{host}/hf-lab/mcp")
    require(code in {403, 404}, "unpublished MCP path was reachable without authorization")
    return {"scope": "lab", "region": manifest["region"], "sku": "Developer", "units": 1,
            "resource": "azure_api_management", "provisioning": "Succeeded", "workspace_linked": True,
            "default_deny": True, "enabled_resource_log_categories": sorted(enabled_categories),
            "published_mcp_routes": 0, "unpublished_path_status": code}


def run_proof(args):
    manifest = {"run": args.run, "tenant_id": guid(args.tenant), "subscription_id": guid(args.subscription),
                "region": args.region}
    federation_boundary(manifest)
    directory = RUNS / args.run
    require(not directory.exists(), "choose a fresh run alias for this foundation proof")
    evidence = ROOT / "evidence" / args.run
    evidence.mkdir(mode=0o700, parents=True)
    try:
        with TemporaryDirectory(prefix="gateway-foundation-price-") as temporary:
            quote, estimate = [Path(temporary) / f"{name}.json" for name in ("quote", "estimate")]
            execute("quote_developer.py", "--region", args.region, "--duration-hours", "8", "--out", str(quote), timeout=180)
            execute("lab_cost.py", "estimate", "--profile", "apim-developer-mcp", "--region", args.region,
                    "--duration-hours", "8", "--quote", str(quote), "--out", str(estimate), timeout=100)
            write_once(evidence / "estimate.json", read(estimate))
            expiry = (utc() + timedelta(hours=4)).isoformat(timespec="seconds")
            plan = execute("scenario.py", "budget-plan", "--run", args.run, "--subscription", args.subscription,
                           "--tenant", args.tenant, "--region", args.region, "--expires-at", expiry,
                           "--contact-email", args.contact)
            budget = execute("scenario.py", "budget-apply", "--run", args.run, "--plan-sha256", plan["plan_sha256"])
            require(budget["currency"] == "USD", "Azure did not establish USD billing currency")
            write_once(evidence / "budget.json", budget)
            print(json.dumps({"run": args.run, "budget_alerts_usd": BUDGET_THRESHOLDS}), flush=True)
            execute("protected_stage.py", "bind-cost", "--run", args.run, "--estimate", str(estimate),
                    "--ceiling-usd", args.ceiling_usd)
        plan = execute("protected_stage.py", "plan", "--run", args.run, "--stage", "gateway-foundation")
        print(json.dumps({"run": args.run, "stage": "gateway-foundation", "planned_resources": plan["creates"],
                          "estimated_usd": plan["estimated_usd"]}), flush=True)
        applied = execute("protected_stage.py", "apply", "--run", args.run, "--stage", "gateway-foundation",
                          "--plan-sha256", plan["plan_sha256"])
        write_once(evidence / "apply.json", applied)
        manifest = read(directory / "binding.json")
        cloud_preflight(manifest)
        result = inspect_live(manifest)
        write_once(evidence / "foundation.json", result | {"run": args.run, "utc": utc().isoformat()})
        print(json.dumps({"run": args.run, **result}), flush=True)
    finally:
        if (directory / "binding.json").is_file():
            cleanup_receipt = directory / "cleanup.json"
            cleanup = read(cleanup_receipt) if cleanup_receipt.exists() else execute(
                "protected_stage.py", "cleanup", "--run", args.run,
            )
            write_once(evidence / "cleanup.json", cleanup)
            print(json.dumps({"run": args.run, "cleanup": cleanup}), flush=True)


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("run", "tenant", "subscription", "region", "contact"):
        parser.add_argument("--" + arg, required=True)
    parser.add_argument("--ceiling-usd", default="10")
    args = parser.parse_args()
    try:
        require(re.fullmatch(r"eg-[0-9a-f]{12}", args.run) and not provider_override(),
                "use a fresh disposable run and the approved Azure CLI profile")
        run_proof(args)
    except (OSError, ValueError, KeyError, AttributeError, TypeError, ET.ParseError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Gateway foundation proof stopped: {error}\n")


if __name__ == "__main__":
    main()
