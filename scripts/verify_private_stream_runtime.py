"""Verify the deployed private streaming foundation before attaching a protected route."""

import argparse
from ipaddress import IPv4Address, ip_network
from pathlib import Path
import re

from protected_stage import EDGE_PROFILE, EDGE_RUNTIME_STAGE, cloud_preflight, cost_check, outputs
from scenario import RUNS, az, checkpoint_once, guid, rg_scope, run_lock, run_tags, utc
from verify_sse_path import load_private


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify(manifest, parameters, bootstrap, *, fetch=az):
    scope, run = rg_scope(manifest), manifest["run"]
    app_env = f"{scope}/providers/Microsoft.App/managedEnvironments/{run}-stream-apps"
    vnet = f"{scope}/providers/Microsoft.Network/virtualNetworks/{run}-network"
    subnet = vnet + "/subnets/employee-stream-runtime"
    gateway = f"{scope}/providers/Microsoft.ApiManagement/service/{run}-network-apim"
    registry = f"{scope}/providers/Microsoft.ContainerRegistry/registries/eg{run[3:]}acr"
    workspace = parameters["employee_edge"]["workspace_id"]
    infra_group = f"rg-{run}-stream-infra"
    require(bootstrap["environment_id"].lower() == app_env.lower()
            and bootstrap["gateway_id"].lower() == gateway.lower()
            and bootstrap["registry_id"].lower() == registry.lower()
            and bootstrap["infrastructure_resource_group_name"] == infra_group,
            "Terraform outputs differ from the reviewed lab resources")

    def get(resource_id, version):
        result = fetch(manifest, "rest", "--method", "get", "--url",
                       f"https://management.azure.com{resource_id}?api-version={version}")
        require(result["id"].lower() == resource_id.lower(), "Azure returned a different ARM resource")
        return result

    environment = get(app_env, "2025-07-01")
    props = environment["properties"]
    network = props["vnetConfiguration"]
    addr = IPv4Address(props["staticIp"])
    domain = props["defaultDomain"].lower()
    region = manifest["region"]
    require(re.fullmatch(rf"[a-z0-9-]+\.{re.escape(region)}\.azurecontainerapps\.io", domain)
            and domain == bootstrap["default_domain"].lower()
            and str(addr) == bootstrap["private_ip"]
            and addr in list(ip_network(parameters["address_space"]).subnets(new_prefix=27))[4]
            and props["provisioningState"] == "Succeeded"
            and props["publicNetworkAccess"] == "Disabled" and network["internal"] is True
            and network["infrastructureSubnetId"].lower() == subnet.lower()
            and props["infrastructureResourceGroup"].lower() == infra_group
            and [(item["name"], item["workloadProfileType"]) for item in props["workloadProfiles"]]
            == [("Consumption", "Consumption")]
            and environment["location"].lower().replace(" ", "") == region
            and all(environment["tags"].get(key) == value for key, value in run_tags(manifest).items()),
            "Container Apps did not confirm the reviewed private Consumption environment")

    logs = props["appLogsConfiguration"]
    workspace_id = get(workspace, "2023-09-01")["properties"]["customerId"]
    require(logs["destination"] == "log-analytics"
            and guid(logs["logAnalyticsConfiguration"]["customerId"]) == guid(workspace_id),
            "Container Apps diagnostics point outside the approved workspace")

    zone = f"{scope}/providers/Microsoft.Network/privateDnsZones/{domain}"
    record = get(zone + "/A/*", "2018-09-01")["properties"]
    link = get(zone + f"/virtualNetworkLinks/{run}-stream-runtime", "2018-09-01")["properties"]
    require(record["aRecords"] == [{"ipv4Address": str(addr)}]
            and link["virtualNetwork"]["id"].lower() == vnet.lower() and link["registrationEnabled"] is False
            and link["virtualNetworkLinkState"] == "Completed",
            "private DNS does not map the environment's wildcard to the reviewed private address")

    apim = get(gateway, "2024-05-01")
    apim_props = apim["properties"]
    require(apim["sku"]["name"] == "StandardV2" and apim["sku"]["capacity"] == 1
            and apim_props["provisioningState"] == "Succeeded" and apim_props["publicNetworkAccess"] == "Disabled"
            and apim_props["virtualNetworkConfiguration"]["subnetResourceId"].lower()
            == (vnet + "/subnets/apim-integration").lower(),
            "APIM no longer matches the closed Standard v2 gateway and outbound subnet")
    return {"run": run, "source": "azure-arm", "observed_at": utc().isoformat(), "private_runtime_verified": True,
            "environment_id": app_env, "gateway_id": gateway, "private_ip": str(addr), "default_domain": domain,
            "workspace_id": workspace}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[a-f0-9]{12}", args.run):
        parser.error("invalid lab run alias")
    try:
        directory = RUNS / args.run
        with run_lock(directory):
            manifest, _ = load_private(directory / "binding.json")
            require(manifest["run"] == args.run and not (directory / "cleanup.json").exists(),
                    "the private streaming lab is not active")
            cost_check(directory, manifest, EDGE_PROFILE)
            cloud_preflight(manifest)
            parameters, _ = load_private(directory / f"{EDGE_RUNTIME_STAGE}.inputs.json")
            bootstrap = outputs(directory, EDGE_RUNTIME_STAGE)["employee_stream_runtime"]
            checkpoint_once(args.out, verify(manifest, parameters, bootstrap))
        print(args.out)
    except (KeyError, AttributeError, OSError, TypeError, ValueError) as error:
        parser.exit(2, f"Private runtime verification stopped: {error}.\n")


if __name__ == "__main__":
    main()
