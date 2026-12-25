"""Recover a stalled deletion of the empty, run-owned Container Apps VNet."""

import argparse
from pathlib import Path
import re
from subprocess import TimeoutExpired

from protected_stage import EDGE_RUNTIME_STAGE, STAGES, federation_boundary, managed_rows, terraform_json
from scenario import RUNS, az, checkpoint_once, command, rg_scope, run_tags, utc, verify_account
from verify_sse_path import load_private


def teardown_target(manifest, *, fetch=az):
    run = manifest["run"]
    group = f"rg-{run}"
    scope = rg_scope(manifest)
    environment_id = f"{scope}/providers/Microsoft.App/managedEnvironments/{run}-stream-apps"
    vnet_id = f"{scope}/providers/Microsoft.Network/virtualNetworks/{run}-network"
    subnet_id = f"{vnet_id}/subnets/employee-stream-runtime"
    tags = run_tags(manifest)

    if fetch(manifest, "group", "exists", "--name", f"{group}-stream-infra") is not False:
        raise ValueError("Azure is still removing the managed Container Apps infrastructure group")
    resources = fetch(manifest, "resource", "list", "--resource-group", group)
    allowed = {"microsoft.app/managedenvironments", "microsoft.network/virtualnetworks", "microsoft.keyvault/vaults",
               "microsoft.operationalinsights/workspaces", "microsoft.managedidentity/userassignedidentities"}
    if not isinstance(resources, list) or any(item["type"].lower() not in allowed for item in resources):
        raise ValueError("the group still contains an active workload or another network resource")

    environment = fetch(manifest, "resource", "show", "--ids", environment_id, "--api-version", "2025-07-01")
    configuration = environment["properties"]
    if (environment["id"].lower() != environment_id.lower()
            or any(environment["tags"].get(key) != value for key, value in tags.items())
            or configuration["provisioningState"] != "ScheduledForDelete"
            or configuration["vnetConfiguration"]["infrastructureSubnetId"].lower() != subnet_id.lower()):
        raise ValueError("ARM did not confirm the leased environment and its stalled subnet deletion")

    vnet = fetch(manifest, "resource", "show", "--ids", vnet_id, "--api-version", "2024-05-01")
    properties = vnet["properties"]
    subnets = properties["subnets"]
    associations = ("ipConfigurations", "privateEndpoints", "serviceAssociationLinks", "resourceNavigationLinks",
                    "ipConfigurationProfiles", "applicationGatewayIPConfigurations")
    if (vnet["id"].lower() != vnet_id.lower()
            or any(vnet["tags"].get(key) != value for key, value in tags.items())
            or properties.get("virtualNetworkPeerings") or len(subnets) != 1
            or subnets[0]["id"].lower() != subnet_id.lower()
            or any(subnets[0]["properties"].get(key) for key in associations)):
        raise ValueError("the exact lab VNet must be empty and have only the unattached streaming subnet")
    return {"run": run, "environment_id": environment_id, "vnet_id": vnet_id, "observed_utc": utc().isoformat()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--apply", action="store_true", help="Delete the checked empty VNet and retry environment deletion")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("provide the bound lab run alias")
    try:
        directory = RUNS / args.run
        manifest, _ = load_private(directory / "binding.json")
        network = directory / STAGES["network-foundation"]
        if (manifest["run"] != args.run or (directory / "cleanup.json").exists()
                or not (directory / f"{EDGE_RUNTIME_STAGE}.applied.json").is_file()
                or not (network / "cleanup-network.tfplan").is_file()):
            raise ValueError("the private streaming lease must already be in scoped Terraform teardown")
        federation_boundary(manifest)
        verify_account(manifest, az(manifest, "account", "show"))
        record = teardown_target(manifest)
        destroy = terraform_json(network, "show", "-json", "cleanup-network.tfplan")
        planned_ids = {row["change"]["before"]["id"].lower() for row in managed_rows(destroy, "delete")}
        if not {record["vnet_id"].lower(), record["environment_id"].lower()} <= planned_ids:
            raise ValueError("Terraform's scoped destroy plan does not include both recovery targets")
        checkpoint_once(args.out, record | {"recovery_requested": args.apply})
        if args.apply:
            subscription = manifest["subscription_id"]
            command("az", "resource", "delete", "--ids", record["vnet_id"], "--api-version", "2024-05-01",
                    "--subscription", subscription, "--only-show-errors", timeout=120)
            command("az", "rest", "--method", "delete", "--url",
                    f"https://management.azure.com{record['environment_id']}?api-version=2025-07-01",
                    "--subscription", subscription, "--only-show-errors", timeout=45)
        print(args.out)
    except TimeoutExpired:
        parser.exit(2, "Azure did not confirm the recovery request before the deadline. Check the bound ARM resources.\n")
    except (KeyError, AttributeError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Private streaming teardown recovery stopped: {error}.\n")


if __name__ == "__main__":
    main()
