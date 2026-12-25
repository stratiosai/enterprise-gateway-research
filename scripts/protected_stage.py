"""Review and apply a cost-gated stage of a disposable gateway run."""
import argparse
import json
from hashlib import sha256
import os
from pathlib import Path
import re
import shutil
import subprocess
import time
from datetime import timedelta
from decimal import Decimal
from ipaddress import ip_address, ip_network

import lab_cost
from federation import CLIENTS
import sentinel_fixture
from receipt_signatures import bounded_file, unique_json
from scenario import (
    ROOT, RUNS, az, budget_scope, checkpoint_once, command, digest, group_exists, guid, read, rg_scope,
    provider_override, run_lock, run_tags, utc, verify_account, verify_budget, write_once,
)

STAGES = {
    "identity": "infra/identity",
    "catalog-free": "infra/lab/api-center",
    "sentinel-fixture": "infra/lab/sentinel",
    "gateway": "infra/lab/protected",
    "runtime": "infra/lab/runtime",
    "publish-runtime": "infra/lab/runtime",
    "publish-gateway": "infra/lab/protected",
}
ROOT_FIELDS = {
    "identity": {"subjects"},
    "catalog-free": set(),
    "sentinel-fixture": set(),
    "gateway": set(),
    "runtime": {"image_publisher_id", "audit_reviewer_id"},
    "publish-runtime": {"digest", "audit_secret_version", "catalog_secret_version"},
    "publish-gateway": set(),
}
TYPES = {
    "catalog-free": {"azapi_resource"},
    "sentinel-fixture": set(sentinel_fixture.ADDRESS_TYPES.values()),
    "identity": {"azuread_application", "azuread_service_principal", "azuread_application_identifier_uri",
                 "azuread_app_role_assignment", "azuread_service_principal_delegated_permission_grant",
                 "azuread_application_certificate", "random_uuid"},
    "gateway": {"azurerm_user_assigned_identity", "azuread_app_role_assignment", "azurerm_api_management",
                "azurerm_api_management_policy", "azurerm_log_analytics_workspace",
                "azurerm_application_insights", "azurerm_api_management_logger", "azurerm_monitor_diagnostic_setting"},
    "runtime": {"azurerm_container_registry", "azurerm_user_assigned_identity", "azurerm_role_assignment",
                "azurerm_key_vault", "azapi_resource", "azurerm_container_app_environment"},
    "publish-runtime": {"azurerm_container_app", "azurerm_role_assignment"},
    "publish-gateway": {"azurerm_api_management_backend", "azapi_resource", "azurerm_api_management_api_policy",
                        "azurerm_api_management_api_diagnostic"},
}
REQUIRED_TYPES = {
    "catalog-free": TYPES["catalog-free"],
    "sentinel-fixture": TYPES["sentinel-fixture"],
    "identity": {"azuread_application", "azuread_service_principal", "azuread_service_principal_delegated_permission_grant"},
    "gateway": {"azurerm_api_management", "azurerm_api_management_policy", "azuread_app_role_assignment"},
    "runtime": {"azurerm_container_registry", "azurerm_key_vault", "azurerm_container_app_environment", "azapi_resource"},
    "publish-runtime": {"azurerm_container_app", "azurerm_role_assignment"},
    "publish-gateway": TYPES["publish-gateway"],
}
CLOUD_PREREQUISITE = {
    "identity": None, "catalog-free": None, "sentinel-fixture": None, "gateway": "identity", "runtime": "gateway",
    "publish-runtime": "runtime", "publish-gateway": "publish-runtime",
}


FOUNDATION_STAGE = "gateway-foundation"
STAGES[FOUNDATION_STAGE] = STAGES["gateway"]
ROOT_FIELDS[FOUNDATION_STAGE] = set()
CLOUD_PREREQUISITE[FOUNDATION_STAGE] = None
TYPES[FOUNDATION_STAGE] = REQUIRED_TYPES[FOUNDATION_STAGE] = TYPES["gateway"] - {"azuread_app_role_assignment"}
FOUNDATION_CREATES = {
    "azurerm_user_assigned_identity.gateway", "azurerm_api_management.lab", "azurerm_api_management_policy.foundation",
    "azurerm_log_analytics_workspace.lab", "azurerm_application_insights.lab",
    "azurerm_api_management_logger.lab", "azurerm_monitor_diagnostic_setting.gateway",
}
CATALOG_FREE_ADDRESSES = {"azapi_resource.catalog", "module.catalog.azapi_resource.catalog"}
CATALOG_ROUTE_CREATES = {
    "azurerm_api_management_backend.catalog[0]", "azapi_resource.catalog[0]",
    "azurerm_api_management_api_policy.catalog[0]", "azurerm_api_management_api_diagnostic.catalog[0]",
}
AGENT365_ROUTE_CREATES = CATALOG_ROUTE_CREATES | {
    "azapi_resource.agent365_control[0]", "azurerm_api_management_api_policy.agent365_control[0]",
}
TRANSPORT_STAGE = "transport"
TRANSPORT_INSIGHTS_DIAGNOSTIC = "azurerm_api_management_api_diagnostic.transport[0]"
TRANSPORT_CREATES = {
    "azuread_app_role_assignment.gateway", "azurerm_user_assigned_identity.pull",
    "azurerm_role_assignment.pull", "module.transport.azurerm_container_app.service",
    "azurerm_api_management_api.transport", "azurerm_api_management_api_operation.invoke",
    "azurerm_api_management_api_operation.metadata", "azurerm_api_management_api_operation_policy.invoke",
    "azurerm_api_management_api_operation_policy.metadata", TRANSPORT_INSIGHTS_DIAGNOSTIC,
}
STAGES[TRANSPORT_STAGE] = "infra/lab/transport"
CLOUD_PREREQUISITE[TRANSPORT_STAGE] = "runtime"
ROOT_FIELDS[TRANSPORT_STAGE] = set()
TYPES[TRANSPORT_STAGE] = REQUIRED_TYPES[TRANSPORT_STAGE] = {
    address.rsplit(".", 2)[-2] for address in TRANSPORT_CREATES
}
PROTECTED_ROUTE_MOVES = {
    "module.catalog_route[0].azapi_resource.route": "azapi_resource.catalog[0]",
    "module.agent365_control_route[0].azapi_resource.route": "azapi_resource.agent365_control[0]",
}
PROTECTED_PROFILES = ("apim-developer-mcp", lab_cost.BASIC_AGENT_PROFILE)
PROTECTED_WORKLOAD_STAGES = {"identity", "gateway", "runtime", "publish-runtime", "publish-gateway"}
APP_ONLY_RESOURCES = {
    "azuread_application.app_only_control[0]", "azuread_application_certificate.app_only_control[0]",
    "azuread_service_principal.app_only_control[0]", "azuread_app_role_assignment.app_only_control[0]",
    "module.catalog.random_uuid.probe[0]",
}


FEDERATION_STAGES = {
    "federation-identity": ("infra/identity/federation", None, "identity", {"actors", "clients"}),
    "federation-callbacks": ("infra/identity/federation", "federation-identity", "identity", {"callbacks"}),
    "federation-gateway": ("infra/lab/protected", "federation-identity", "gateway", set()),
    "federation-runtime": ("infra/lab/runtime", "federation-gateway", "runtime", ROOT_FIELDS["runtime"]),
    "federation-publish-runtime": ("infra/lab/runtime", "federation-runtime", "publish-runtime", set()),
    "federation-publish-gateway": ("infra/lab/protected", "federation-publish-runtime", "publish-gateway", set()),
}
FEDERATION_RUNTIME_TYPES = TYPES["publish-runtime"] | {"azurerm_user_assigned_identity", "azapi_resource"}
FEDERATION_CREATES = {
    "federation-publish-runtime": {
        "azurerm_user_assigned_identity.federation[0]", "azapi_resource.federation_calls[0]",
        "azurerm_role_assignment.federation_pull[0]", "azurerm_role_assignment.federation_read[0]",
        "azurerm_role_assignment.federation_write[0]", "module.federation[0].azurerm_container_app.service",
    },
    "federation-identity": {
        "module.federation.azuread_application.resource", "module.federation.azuread_application_identifier_uri.resource",
        "module.federation.azuread_service_principal.resource", "module.federation.random_uuid.gateway[0]",
        "module.federation.random_uuid.scope", "module.federation.random_uuid.role",
        'module.federation.random_uuid.additional_role["Mcp.Reader"]',
        *(f'module.federation.azuread_app_role_assignment.caller["{actor}"]' for actor in ("reader", "analyst")),
        *(f'{kind}.client["{client}"]' for client in CLIENTS
          for kind in ("azuread_application", "azuread_service_principal")),
        *(f'{kind}["{client}/{actor}"]' for client in CLIENTS for actor in ("reader", "analyst")
          for kind in ("azuread_app_role_assignment.sign_in", "azuread_service_principal_delegated_permission_grant.invoke")),
    },
    "federation-publish-gateway": {
        "azapi_resource.federation[0]", "azurerm_api_management_api_diagnostic.federation[0]",
        "azurerm_api_management_api_policy.federation[0]", "azurerm_api_management_backend.federation[0]",
    },
}
for name, (source, prior, predecessor, fields) in FEDERATION_STAGES.items():
    STAGES[name] = source
    CLOUD_PREREQUISITE[name] = prior
    ROOT_FIELDS[name] = fields
    TYPES[name] = TYPES[predecessor]
    REQUIRED_TYPES[name] = REQUIRED_TYPES[predecessor]
TYPES["federation-publish-runtime"] = REQUIRED_TYPES["federation-publish-runtime"] = FEDERATION_RUNTIME_TYPES


NETWORK_PROFILE = "apim-standard-v2-network"
EDGE_PROFILE = lab_cost.WAF_PROFILE
EDGE_STAGE = "network-employee-edge"
EDGE_SUPPORT_STAGE = "network-edge-support"
EDGE_CLIENT_STAGE = "network-edge-client"
EDGE_RUNTIME_STAGE = "network-stream-runtime"
EDGE_IDENTITY_STAGE = "network-stream-identity"
EDGE_TRANSPORT_STAGE = "network-stream-publish"
EDGE_FOUNDATION_CREATES = {
    "azurerm_subnet.edge[0]", "azurerm_network_security_group.edge_endpoints[0]",
    "azurerm_subnet_network_security_group_association.edge_endpoints[0]",
}
EDGE_STAGE_CREATES = {
    "module.employee_edge[0].azurerm_application_gateway.employee",
    "module.employee_edge[0].azurerm_web_application_firewall_policy.employee",
    "module.employee_edge[0].azurerm_monitor_diagnostic_setting.employee",
    "azurerm_monitor_diagnostic_setting.employee_apim[0]",
}
DEFAULT_NETWORK_VM = "Standard_B2ats_v2"
ALTERNATE_NETWORK_VM = "Standard_D2ls_v6"
NETWORK_VM_QUOTA_FAMILIES = {
    DEFAULT_NETWORK_VM: "standardbasv2family",
    ALTERNATE_NETWORK_VM: "standarddlsv6family",
}
NETWORK_STAGES = {
    "network-foundation": (None, {"address_space"}, {
        "azurerm_virtual_network.run", "azurerm_subnet.integration", "azurerm_subnet.endpoints", "azurerm_subnet.clients",
        "azurerm_network_security_group.integration", "azurerm_subnet_network_security_group_association.integration",
        "azurerm_user_assigned_identity.gateway", "azapi_resource.gateway", "azurerm_api_management_policy.deny",
        "azapi_resource.storage", "azapi_resource.container", "azurerm_role_assignment.private_origin",
        *(f'{resource}["{role}"]' for role in ("gateway", "storage") for resource in (
            "azurerm_private_endpoint.endpoint", "azurerm_private_dns_zone.endpoint",
            "azurerm_private_dns_zone_virtual_network_link.endpoint",
        )),
    }),
    "network-close-public": ("network-foundation", set(), {"azapi_update_resource.disable_public_gateway[0]"}),
    "network-publish-probe": ("network-close-public", set(), {
        "azurerm_api_management_api.probe[0]", "azurerm_api_management_api_policy.probe[0]",
        "azurerm_api_management_api_operation.probe[0]",
    }),
    "network-client": ("network-publish-probe", {"nonce", "image_version", "ssh_public_key"}, {
        "azurerm_network_interface.runner[0]", "azurerm_linux_virtual_machine.runner[0]",
        "azurerm_network_security_group.runner[0]", "azurerm_network_interface_security_group_association.runner[0]",
    }),
}
for name, (prior, fields, addresses) in NETWORK_STAGES.items():
    STAGES[name] = "infra/lab/network"
    CLOUD_PREREQUISITE[name] = prior
    ROOT_FIELDS[name] = fields
    TYPES[name] = REQUIRED_TYPES[name] = {address.split(".", 1)[0] for address in addresses}
STAGES[EDGE_STAGE] = STAGES["network-foundation"]
CLOUD_PREREQUISITE[EDGE_STAGE] = "network-publish-probe"
ROOT_FIELDS[EDGE_STAGE] = {"hostname", "certificate_secret_id", "identity_id", "workspace_id"}
TYPES[EDGE_STAGE] = REQUIRED_TYPES[EDGE_STAGE] = {address.rsplit(".", 2)[-2] for address in EDGE_STAGE_CREATES}
EDGE_RUNTIME_CREATES = {
    "azurerm_subnet.stream_runtime[0]", "azurerm_container_app_environment.stream_runtime[0]",
    "azurerm_private_dns_zone.stream_runtime[0]", "azurerm_private_dns_zone_virtual_network_link.stream_runtime[0]",
    "azurerm_private_dns_a_record.stream_runtime[0]", "azurerm_container_registry.stream_runtime[0]",
    "azurerm_role_assignment.stream_publisher[0]",
}
STAGES[EDGE_RUNTIME_STAGE] = STAGES[EDGE_STAGE]
CLOUD_PREREQUISITE[EDGE_RUNTIME_STAGE] = EDGE_STAGE
ROOT_FIELDS[EDGE_RUNTIME_STAGE] = {"image_publisher_id"}
TYPES[EDGE_RUNTIME_STAGE] = REQUIRED_TYPES[EDGE_RUNTIME_STAGE] = {address.split(".")[0] for address in EDGE_RUNTIME_CREATES}
EDGE_TRANSPORT_CREATES = TRANSPORT_CREATES - {TRANSPORT_INSIGHTS_DIAGNOSTIC} | {
    "azapi_resource.edge_api_diagnostic[0]",
}
LEGACY_TRANSPORT_LOGS = "azurerm_monitor_diagnostic_setting.edge_transport[0]"
STAGES[EDGE_IDENTITY_STAGE] = STAGES["identity"]
CLOUD_PREREQUISITE[EDGE_IDENTITY_STAGE] = None
ROOT_FIELDS[EDGE_IDENTITY_STAGE] = {"subjects"}
TYPES[EDGE_IDENTITY_STAGE], REQUIRED_TYPES[EDGE_IDENTITY_STAGE] = TYPES["identity"], REQUIRED_TYPES["identity"]
STAGES[EDGE_TRANSPORT_STAGE] = STAGES[TRANSPORT_STAGE]
CLOUD_PREREQUISITE[EDGE_TRANSPORT_STAGE] = EDGE_RUNTIME_STAGE
ROOT_FIELDS[EDGE_TRANSPORT_STAGE] = set()
REQUIRED_TYPES[EDGE_TRANSPORT_STAGE] = {
    address.rsplit(".", 2)[-2] for address in EDGE_TRANSPORT_CREATES
}
TYPES[EDGE_TRANSPORT_STAGE] = REQUIRED_TYPES[EDGE_TRANSPORT_STAGE] | {"azurerm_monitor_diagnostic_setting"}
EDGE_SUPPORT_CREATES = {
    "azurerm_key_vault.edge", "azurerm_user_assigned_identity.edge",
    "azurerm_log_analytics_workspace.edge", "azurerm_role_assignment.issue", "azurerm_role_assignment.read",
}
STAGES[EDGE_SUPPORT_STAGE] = "infra/lab/edge-support"
CLOUD_PREREQUISITE[EDGE_SUPPORT_STAGE] = None
ROOT_FIELDS[EDGE_SUPPORT_STAGE] = {"issuer_ipv4", "issuer_principal_id"}
TYPES[EDGE_SUPPORT_STAGE] = REQUIRED_TYPES[EDGE_SUPPORT_STAGE] = {
    address.split(".")[0] for address in EDGE_SUPPORT_CREATES
}
EDGE_CLIENT_CREATES = {
    "azurerm_subnet.bastion", "azurerm_public_ip.bastion", "azurerm_bastion_host.client",
    'azurerm_network_security_group.isolation["bastion"]', 'azurerm_network_security_group.isolation["client"]',
    "azurerm_subnet_network_security_group_association.bastion", "azurerm_network_interface.client",
    "azurerm_network_interface_security_group_association.client", "azurerm_linux_virtual_machine.client",
    "azurerm_private_dns_zone.listener", "azurerm_private_dns_zone_virtual_network_link.listener",
    "azurerm_private_dns_a_record.listener",
}
STAGES[EDGE_CLIENT_STAGE] = "infra/lab/edge-client"
CLOUD_PREREQUISITE[EDGE_CLIENT_STAGE] = EDGE_STAGE
ROOT_FIELDS[EDGE_CLIENT_STAGE] = {"operator_ipv4", "image_version", "ssh_public_key"}
TYPES[EDGE_CLIENT_STAGE] = REQUIRED_TYPES[EDGE_CLIENT_STAGE] = {
    address.split(".")[0] for address in EDGE_CLIENT_CREATES
}
NETWORK_LAB_STAGES = {
    *NETWORK_STAGES, EDGE_STAGE, EDGE_RUNTIME_STAGE, EDGE_IDENTITY_STAGE, EDGE_TRANSPORT_STAGE, EDGE_SUPPORT_STAGE, EDGE_CLIENT_STAGE,
}



def federation_boundary(manifest):
    lab_tenant = guid(os.environ["LAB_TENANT"])
    subscriptions = {guid(os.environ[key]) for key in ("LAB_PLATFORM_SUBSCRIPTION", "LAB_DOMAIN_SUBSCRIPTION")}
    if manifest["tenant_id"] != lab_tenant or len(subscriptions) != 2 or manifest["subscription_id"] not in subscriptions:
        raise ValueError("run is outside the two approved federation lab subscriptions")


def scoped_federation_stage(directory, manifest, stage):
    if stage == FOUNDATION_STAGE:
        federation_boundary(manifest)
        incompatible = ("identity", "federation-identity")
    elif stage in FEDERATION_STAGES:
        federation_boundary(manifest)
        incompatible = ("identity", FOUNDATION_STAGE)
    elif stage == TRANSPORT_STAGE:
        federation_boundary(manifest)
        incompatible = ("federation-identity", FOUNDATION_STAGE, "catalog-free", "sentinel-fixture")
    elif stage in {"identity", "gateway", "runtime", "publish-runtime", "publish-gateway"}:
        incompatible = ("federation-identity", FOUNDATION_STAGE)
    elif stage in NETWORK_LAB_STAGES:
        federation_boundary(manifest)
        incompatible = ("identity", "federation-identity", FOUNDATION_STAGE, "catalog-free", "sentinel-fixture")
    elif stage in {"catalog-free", "sentinel-fixture"}:
        incompatible = ()
    else:
        return
    if stage not in NETWORK_LAB_STAGES:
        incompatible += ("network-foundation", EDGE_IDENTITY_STAGE, EDGE_SUPPORT_STAGE)
    if any((directory / f"{name}.inputs.json").exists() for name in incompatible):
        raise ValueError("protected-read, foundation, federation and private-network proofs must use separate run state")


def campaign_reservations(root):
    reservations = {}
    for path in sorted(root.glob("eg-*/cost-binding.json")):
        binding = read(path)
        amount = lab_cost.number(binding["reserved_usd"])
        release = path.parent / "unused-cost-release.json"
        released = release.exists()
        if released:
            receipt = read(release)
            if (receipt["run"] != path.parent.name or receipt["cost_binding_sha256"] != digest(path)
                    or receipt["cleanup_sha256"] != digest(path.parent / "cleanup.json")
                    or receipt["released_usd"] != binding["reserved_usd"]):
                raise ValueError("unused reservation release does not match the closed run")
        reservations[path.parent.name] = (amount, Decimal("0") if released else amount)
    return reservations


def release_unused_cost(directory, manifest):
    """Retire a closed budget-only reservation without crediting any workload estimate."""
    cleanup_path = directory / "cleanup.json"
    cost_path = directory / "cost-binding.json"
    bootstrap = directory / "infra/lab/bootstrap"
    if (not cleanup_path.is_file() or not cost_path.is_file() or not (directory / "budget.json").is_file()
            or not (bootstrap / "terraform.tfstate").is_file()
            or list(directory.glob("*.started.json")) or list(directory.glob("*.applied.json"))
            or any((directory / relative).exists() for relative in STAGES.values())):
        raise ValueError("only a closed budget-only run can release its unused estimate")
    cleanup = read(cleanup_path)
    if cleanup["group_absent"] is not True or cleanup["state_empty"] is not True:
        raise ValueError("unused estimate requires a verified teardown receipt")
    verify_account(manifest, az(manifest, "account", "show"))
    if group_exists(manifest) or terraform_state(bootstrap):
        raise ValueError("unused estimate requires an absent group and empty budget Terraform state")
    started = lab_cost.timestamp(read(directory / "apply-started.json")["utc"])
    events = az(manifest, "monitor", "activity-log", "list", "--resource-group", "rg-" + manifest["run"],
                "--start-time", started.isoformat(), "--max-events", "100")
    allowed = {
        rg_scope(manifest).lower(): "microsoft.resources/subscriptions/resourcegroups",
        budget_scope(manifest).lower(): "microsoft.consumption/budgets",
    }
    required = {(resource, operation + "/" + action) for resource, operation in allowed.items()
                for action in ("write", "delete")}
    observed = set()
    for event in events:
        pair = (event["resourceId"].lower(), event["operationName"]["value"].lower())
        if pair not in required:
            raise ValueError("activity log contains an operation outside the budget foundation")
        if event["status"]["value"] == "Succeeded":
            observed.add(pair)
    if len(events) >= 100 or observed != required:
        raise ValueError("activity log lacks a complete budget-only create and delete record")
    receipt = {"run": manifest["run"], "cost_binding_sha256": digest(cost_path),
               "cleanup_sha256": digest(cleanup_path), "released_usd": read(cost_path)["reserved_usd"],
               "activity_events": len(events), "utc": utc().isoformat()}
    with run_lock(directory.parent / ".campaign"):
        write_once(directory / "unused-cost-release.json", receipt)
    return receipt


def protected_profile(directory):
    profile = read(directory / "cost-binding.json").get("profile", PROTECTED_PROFILES[0])
    if profile not in PROTECTED_PROFILES:
        raise ValueError("expected a protected workload cost profile")
    return profile


def cost_check(directory, manifest, profile="apim-developer-mcp"):
    binding = read(directory / "cost-binding.json")
    estimate = directory / "cost-estimate.json"
    if digest(estimate) != binding["estimate_sha256"]:
        raise ValueError("cost estimate changed after binding")
    if binding.get("profile", "apim-developer-mcp") != profile:
        raise ValueError("cost reservation was created for a different infrastructure profile")
    if profile == lab_cost.BASIC_AGENT_PROFILE:
        federation_boundary(manifest)
    spec = read(lab_cost.PROFILES)[profile]
    ceiling = lab_cost.number(binding["ceiling_usd"])
    amount = lab_cost.check(read(estimate), spec, profile, manifest["region"], ceiling,
                            lab_cost.timestamp(manifest["expires_at"]), utc())
    if amount != lab_cost.number(binding["reserved_usd"]):
        raise ValueError("cost estimate differs from its reviewed run binding")
    return amount


def bind_cost(directory, manifest, estimate, ceiling, profile="apim-developer-mcp"):
    limit = lab_cost.number(ceiling)
    if profile not in {*PROTECTED_PROFILES, NETWORK_PROFILE, EDGE_PROFILE}:
        raise ValueError("select a supported deployment estimate")
    if profile == lab_cost.BASIC_AGENT_PROFILE:
        federation_boundary(manifest)
    raw = estimate.read_bytes()
    amount = lab_cost.check(json.loads(raw), read(lab_cost.PROFILES)[profile], profile, manifest["region"], limit,
                            lab_cost.timestamp(manifest["expires_at"]), utc())
    with run_lock(directory.parent / ".campaign"):
        path = directory / "cost-estimate.json"
        with path.open("xb") as output:
            output.write(raw)
        write_once(directory / "cost-binding.json", {
            "estimate_sha256": digest(path), "ceiling_usd": str(limit), "reserved_usd": str(amount), "profile": profile,
        })


def cloud_preflight(manifest):
    verify_account(manifest, az(manifest, "account", "show"))
    group = az(manifest, "group", "show", "--name", "rg-" + manifest["run"])
    if (group["id"].lower() != rg_scope(manifest).lower() or group["location"] != manifest["region"]
            or group["tags"] != run_tags(manifest)):
        raise ValueError("Azure group scope, region or lease differs from the run binding")
    budget = az(manifest, "rest", "--method", "get", "--url",
                "https://management.azure.com" + budget_scope(manifest) + "?api-version=2024-08-01")
    confirmed = verify_budget(budget, manifest)
    if confirmed["currency"] != "USD":
        raise ValueError("live budget must establish USD billing")
    return confirmed


def review_callbacks(plan, manifest, parameters):
    updated = []
    clients = parameters["clients"]
    for row in plan.get("resource_changes", []):
        change = row["change"]
        if change["actions"] == ["no-op"] or (row["mode"] == "data" and change["actions"] == ["read"]):
            continue
        client = row.get("index")
        if (row["mode"] != "managed" or row["type"] != "azuread_application" or client not in clients
                or row["address"] != f'azuread_application.client["{client}"]' or change["actions"] != ["update"]):
            raise ValueError("callback stage attempted a change outside the two hosted client registrations")
        before, after = change["before"], change["after"]
        if (before["display_name"] != f"{manifest['run']}-{client}" or clients[client]["kind"] != "web"
                or {key: value for key, value in before.items() if key != "web"} !=
                {key: value for key, value in after.items() if key != "web"} or len(before["web"]) != 1
                or after["web"] != [before["web"][0] | {"redirect_uris": [clients[client]["redirect_uri"]]}]
                or before["web"][0]["redirect_uris"]):
            raise ValueError("only a previously empty hosted redirect URI can be bound")
        updated.append(row["address"])
    if not updated:
        raise ValueError("callback stage has no new hosted redirects")
    return sorted(updated)


def review_transport_stage(address, attrs, parameters, manifest):
    run = manifest["run"]
    transport = parameters["transport"]
    registry = f"eg{run[3:]}acr"
    private = parameters.get("private_edge")
    gateway_name = f"{run}-network-apim" if private else f"{run}-apim"
    gateway = f"{rg_scope(manifest)}/providers/Microsoft.ApiManagement/service/{gateway_name}".lower()
    if "api_management_name" in attrs and attrs["api_management_name"] != gateway_name:
        raise ValueError("the transport route targets a different APIM service")
    if address == "azuread_app_role_assignment.gateway" and (
        attrs["principal_object_id"] != parameters["gateway_principal_id"]
        or attrs["resource_object_id"] != transport["principal_id"]
        or attrs["app_role_id"] != transport["gateway_role_id"]
    ):
        raise ValueError("transport may only bind the reviewed Gateway.Forward principal and role")
    if address == "azurerm_role_assignment.pull" and (
        attrs["role_definition_name"] != "AcrPull" or attrs["scope"].lower() !=
        rg_scope(manifest).lower() + f"/providers/microsoft.containerregistry/registries/{registry}"
    ):
        raise ValueError("the transport runtime identity may only pull from the run registry")
    if address == "module.transport.azurerm_container_app.service":
        template, = attrs["template"]
        container, = template["container"]
        environment_name = f"{run}-stream-apps" if private else f"{run}-apps"
        environment = rg_scope(manifest).lower() + f"/providers/microsoft.app/managedenvironments/{environment_name}"
        if (attrs["name"] != f"{run}-transport" or attrs["workload_profile_name"] != "Consumption"
                or attrs["container_app_environment_id"].lower() != environment
                or template["min_replicas"] != 0 or template["max_replicas"] != 1
                or container["image"] != f"{registry}.azurecr.io/protected-read@{transport['image_digest']}"
                or container["args"] != ["services.transport_mcp.app:from_environment()"]):
            raise ValueError("use one scale-to-zero synthetic transport app with the reviewed image")
        if private:
            ingress, = attrs["ingress"]
            env_values = {row["name"]: row.get("value") for row in container["env"]}
            if (ingress["external_enabled"] is not True or ingress["allow_insecure_connections"] is not False
                    or ingress["ip_security_restriction"]
                    or env_values.get("TRANSPORT_RESOURCE_METADATA") !=
                    f"https://{private['listener_host']}/transport/oauth-protected-resource/mcp"):
                raise ValueError("bind the app to the internal environment and the employee metadata URL")
    if private and address == LEGACY_TRANSPORT_LOGS:
        review_private_gateway_logs(attrs, gateway, private["workspace_id"])
    if private and address == "azapi_resource.edge_api_diagnostic[0]":
        message = {"headers": [], "body": {"bytes": 0}}
        pipeline = {"request": message, "response": message}
        properties = attrs["body"]["properties"]
        logger = properties.get("loggerId", "")
        expected = {"loggerId": logger, "sampling": {"samplingType": "fixed", "percentage": 100},
                    "alwaysLog": "allErrors", "logClientIp": False, "verbosity": "information",
                    "frontend": pipeline, "backend": pipeline}
        if (attrs["type"] != "Microsoft.ApiManagement/service/apis/diagnostics@2024-05-01"
                or attrs["name"] != "azuremonitor" or attrs["parent_id"].lower() != gateway + "/apis/transport"
                or logger.lower() != gateway + "/loggers/azuremonitor"
                or attrs["body"] != {"properties": expected}):
            raise ValueError("the private transport diagnostic must sample metadata only")
    if address == "azurerm_api_management_api.transport" and (
        attrs["name"] != "transport" or attrs["path"] != "transport" or attrs["revision"] != "1"
        or attrs["protocols"] != ["https"] or attrs["subscription_required"] is not False
    ):
        raise ValueError("transport API must match the reviewed HTTPS route")
    methods = {
        "azurerm_api_management_api_operation.invoke": ("invoke", "POST", "/mcp"),
        "azurerm_api_management_api_operation.metadata": ("metadata", "GET", "/oauth-protected-resource/mcp"),
    }
    if address in methods and (attrs["operation_id"], attrs["method"], attrs["url_template"]) != methods[address]:
        raise ValueError("transport can publish only the exact probe and its metadata")


def review_edge_client(address, attrs, manifest, parameters):
    client = parameters["client"]
    vnet = ip_network(client["address_space"])
    bastion = str(list(vnet.subnets(new_prefix=26))[3])
    run = manifest["run"]
    if address == "azurerm_subnet.bastion":
        approved = attrs["name"] == "AzureBastionSubnet" and attrs["address_prefixes"] == [bastion]
        approved &= attrs["virtual_network_name"] == run + "-network"
    elif address == "azurerm_public_ip.bastion":
        approved = (attrs["name"], attrs["sku"], attrs["allocation_method"]) == (run + "-bastion", "Standard", "Static")
    elif address == "azurerm_bastion_host.client":
        approved = (attrs["name"], attrs["sku"], attrs["scale_units"], attrs["tunneling_enabled"]) == (
            run + "-bastion", "Standard", 2, True,
        )
        approved &= not any(attrs[key] for key in (
            "file_copy_enabled", "copy_paste_enabled", "shareable_link_enabled", "ip_connect_enabled",
        ))
    elif address == "azurerm_network_interface.client":
        interface, = attrs["ip_configuration"]
        approved = (interface["subnet_id"].lower() == (rg_scope(manifest) +
            f"/providers/Microsoft.Network/virtualNetworks/{run}-network/subnets/private-test-clients").lower()
            and not interface["public_ip_address_id"])
    elif address == "azurerm_linux_virtual_machine.client":
        ssh, = attrs["admin_ssh_key"]
        image, = attrs["source_image_reference"]
        disk, = attrs["os_disk"]
        approved = (attrs["name"] == run + "-employee-client" and attrs["size"] == client["vm_size"]
                    and attrs["disable_password_authentication"] is True and attrs["allow_extension_operations"] is False
                    and not attrs["identity"] and len(attrs["boot_diagnostics"]) == 1
                    and ssh["public_key"] == client["ssh_public_key"] and ssh["username"] == attrs["admin_username"] == "labprobe"
                    and (image["publisher"], image["offer"], image["sku"], image["version"]) ==
                    ("Canonical", "ubuntu-24_04-lts", "server", client["image_version"])
                    and disk["storage_account_type"] == "Standard_LRS")
    elif address == "azurerm_private_dns_zone.listener":
        approved = attrs["name"] == client["listener_host"]
    elif address == "azurerm_private_dns_a_record.listener":
        approved = attrs["name"] == "@" and attrs["records"] == [client["listener_ipv4"]] and attrs["ttl"] == 60
    elif address == "azurerm_private_dns_zone_virtual_network_link.listener":
        approved = attrs["registration_enabled"] is False
    elif address.startswith("azurerm_network_security_group.isolation["):
        target = address.rsplit('"', 2)[1]
        approved_rules = {
            "client": {
                "ssh": ("Inbound", 100, bastion, "*", ("22",)),
                "waf": ("Outbound", 100, "*", client["listener_ipv4"], ("443",)),
            },
            "bastion": {
                "operator": ("Inbound", 100, client["operator_ipv4"], "*", ("443",)),
                "management": ("Inbound", 110, "GatewayManager", "*", ("443",)),
                "health": ("Inbound", 120, "AzureLoadBalancer", "*", ("443",)),
                "internal_in": ("Inbound", 130, "VirtualNetwork", "VirtualNetwork", ("5701", "8080")),
                "client": ("Outbound", 100, "*", "VirtualNetwork", ("22", "3389")),
                "arm": ("Outbound", 110, "*", "AzureCloud", ("443",)),
                "internal": ("Outbound", 120, "VirtualNetwork", "VirtualNetwork", ("5701", "8080")),
                "validation": ("Outbound", 130, "*", "Internet", ("80",)),
            },
        }[target]
        rules = attrs["security_rule"]
        allows = {row["name"]: (row["direction"], row["priority"], row["source_address_prefix"],
                  row["destination_address_prefix"], tuple(sorted(row["destination_port_ranges"])))
                  for row in rules if row["access"] == "Allow" and row["source_port_range"] == "*"
                  and row["protocol"] == ("*" if target == "bastion" and row["name"] in
                                          {"internal_in", "internal", "client", "validation"} else "Tcp")}
        denies = {row["direction"] for row in rules if row["access"] == "Deny" and row["priority"] == 400
                  and all(row[key] == "*" for key in ("protocol", "source_port_range", "destination_port_range",
                                                       "source_address_prefix", "destination_address_prefix"))}
        approved = allows == approved_rules and denies == {"Inbound", "Outbound"} and len(rules) == len(allows) + 2
    else:
        approved = address in {"azurerm_subnet_network_security_group_association.bastion",
                               "azurerm_network_interface_security_group_association.client"}
    if not approved or ("tags" in attrs and attrs["tags"] != run_tags(manifest)):
        raise ValueError("employee client resource differs from the approved network and access boundary")


def review_edge_support(address, attrs, manifest, parameters):
    if address == "azurerm_key_vault.edge":
        acl, = attrs["network_acls"]
        require = (attrs["name"] == f"eg{manifest['run'][3:]}edge" and attrs["sku_name"] == "standard"
                   and attrs["rbac_authorization_enabled"] is True and attrs["tenant_id"] == manifest["tenant_id"]
                   and attrs["public_network_access_enabled"] is True and attrs["soft_delete_retention_days"] == 7
                   and attrs["purge_protection_enabled"] is False and acl["bypass"] == "AzureServices"
                   and acl["default_action"] == "Deny" and acl["ip_rules"] == [parameters["issuer_ipv4"]]
                   and not acl["virtual_network_subnet_ids"])
    elif address == "azurerm_log_analytics_workspace.edge":
        require = (attrs["name"] == manifest["run"] + "-edge-logs" and attrs["sku"] == "PerGB2018"
                   and attrs["retention_in_days"] == 30 and attrs["daily_quota_gb"] == 0.5)
    elif address == "azurerm_user_assigned_identity.edge":
        require = attrs["name"] == manifest["run"] + "-edge-certificate"
    elif address == "azurerm_role_assignment.issue":
        require = (attrs["role_definition_name"] == "Key Vault Certificates Officer"
                   and attrs["principal_id"] == parameters["issuer_principal_id"])
    elif address == "azurerm_role_assignment.read":
        require = attrs["role_definition_name"] == "Key Vault Secrets User" and attrs["principal_type"] == "ServicePrincipal"
    else:
        raise ValueError("unexpected edge support resource")
    if not require or ("tags" in attrs and attrs["tags"] != run_tags(manifest)):
        raise ValueError("edge support resource differs from the leased certificate and logging contract")


def review_edge_stream_runtime(address, attrs, manifest, parameters):
    run = manifest["run"]
    scope = rg_scope(manifest)
    vnet = f"{scope}/providers/Microsoft.Network/virtualNetworks/{run}-network"
    subnet = vnet + "/subnets/employee-stream-runtime"
    registry = f"eg{run[3:]}acr"
    if address == "azurerm_subnet.stream_runtime[0]":
        ranges = list(ip_network(parameters["address_space"]).subnets(new_prefix=27))
        delegation, = attrs["delegation"]
        service, = delegation["service_delegation"]
        if (attrs["name"] != "employee-stream-runtime" or attrs["virtual_network_name"] != run + "-network"
                or attrs["address_prefixes"] != [str(ranges[4])] or service["name"] != "Microsoft.App/environments"):
            raise ValueError("streaming runtime requires the dedicated delegated subnet")
    elif address == "azurerm_container_app_environment.stream_runtime[0]":
        profile, = attrs["workload_profile"]
        if (attrs["name"] != run + "-stream-apps" or attrs["infrastructure_subnet_id"].lower() != subnet.lower()
                or attrs["infrastructure_resource_group_name"] != f"rg-{run}-stream-infra"
                or attrs["internal_load_balancer_enabled"] is not True or attrs["public_network_access"] != "Disabled"
                or attrs["logs_destination"] != "log-analytics"
                or attrs["log_analytics_workspace_id"].lower() != parameters["employee_edge"]["workspace_id"].lower()
                or (profile["name"], profile["workload_profile_type"]) != ("Consumption", "Consumption")
                or attrs["tags"] != run_tags(manifest)):
            raise ValueError("streaming runtime must use the internal Consumption environment and approved workspace")
    elif address == "azurerm_private_dns_zone_virtual_network_link.stream_runtime[0]":
        if attrs["virtual_network_id"].lower() != vnet.lower() or attrs["registration_enabled"]:
            raise ValueError("streaming DNS may link only to the lab VNet without registration")
    elif address == "azurerm_private_dns_a_record.stream_runtime[0]":
        if attrs["name"] != "*" or attrs["ttl"] != 30:
            raise ValueError("streaming DNS requires the reviewed environment wildcard record")
    elif address == "azurerm_container_registry.stream_runtime[0]":
        if (attrs["name"] != registry or attrs["sku"] != "Basic" or attrs["admin_enabled"]
                or attrs["anonymous_pull_enabled"] or attrs["role_assignment_mode"] != "LegacyRegistryPermissions"
                or attrs["tags"] != run_tags(manifest)):
            raise ValueError("streaming runtime requires the run-owned Basic registry and authenticated registry-scoped RBAC")
    elif address == "azurerm_role_assignment.stream_publisher[0]":
        if (attrs["scope"].lower() != (f"{scope}/providers/Microsoft.ContainerRegistry/registries/{registry}").lower()
                or attrs["role_definition_name"] != "AcrPush"
                or attrs["principal_id"] != parameters["stream_runtime"]["image_publisher_id"]):
            raise ValueError("grant image publishing only on the run registry to the approved principal")


def review(plan, stage, manifest, parameters):
    if stage == EDGE_IDENTITY_STAGE:
        if not parameters.get("transport_probe") or parameters.get("app_only_control") or parameters.get("hosted_client"):
            raise ValueError("private transport requires the approved per-user transport fixture only")
        return review(plan, "identity", manifest, parameters)
    planned = {name: entry["value"] for name, entry in plan["variables"].items()}
    if planned != parameters:
        raise ValueError("Terraform plan variables differ from the inspected input")
    if stage == "federation-callbacks":
        return review_callbacks(plan, manifest, parameters)
    agent365 = parameters.get("agent365_server_control") is True
    wanted_sku = "BasicV2_1" if agent365 else "Developer_1"
    if agent365 and stage not in {"gateway", "publish-gateway"}:
        raise ValueError("the Agent 365 profile is limited to the protected gateway")
    added = []
    types = set()
    for item in plan.get("resource_changes", []):
        change = item["change"]
        actions = change["actions"]
        if item["mode"] == "managed" and item["type"] == "azurerm_api_management" and (
                actions in (["create"], ["no-op"]) and change["after"]["sku_name"] != wanted_sku):
            raise ValueError("APIM plan differs from the reserved one-unit gateway profile")
        if item["mode"] == "data" and actions in (["read"], ["no-op"]):
            continue
        if item["mode"] == "managed" and actions == ["no-op"]:
            continue
        allowed_types = TYPES[stage]
        if stage == "network-foundation" and parameters.get("edge_perimeter"):
            allowed_types |= {address.split(".", 1)[0] for address in EDGE_FOUNDATION_CREATES}
        if item["mode"] != "managed" or actions != ["create"] or item["type"] not in allowed_types:
            raise ValueError(f"unexpected Terraform change at {item['address']}: {actions}")
        attrs = change["after"]
        if "resource_group_name" in attrs and attrs["resource_group_name"] != "rg-" + manifest["run"]:
            raise ValueError("resource targets a different Azure group")
        regionless_types = {
            "sentinel-fixture": {"Microsoft.SecurityInsights/onboardingStates", "Microsoft.SecurityInsights/alertRules"},
            "runtime": {"Microsoft.Storage/storageAccounts/tableServices/tables"},
            "federation-publish-runtime": {"Microsoft.Storage/storageAccounts/tableServices/tables"},
            "publish-gateway": {"Microsoft.ApiManagement/service/apis"},
            "federation-publish-gateway": {"Microsoft.ApiManagement/service/apis"},
            "network-foundation": {"Microsoft.Storage/storageAccounts/blobServices/containers"},
            EDGE_TRANSPORT_STAGE: {"Microsoft.ApiManagement/service/apis/diagnostics"},
        }
        regionless_extension = (item["type"] == "azapi_resource" and attrs.get("location") is None
                                and attrs.get("type", "").partition("@")[0] in regionless_types.get(stage, set()))
        inherited_transport_region = (stage in {TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE} and item["address"] == "module.transport.azurerm_container_app.service"
                                      and attrs.get("location") is None and change.get("after_unknown", {}).get("location") is True)
        if ("location" in attrs and attrs["location"] != manifest["region"]
                and not regionless_extension and not inherited_transport_region):
            raise ValueError("resource targets a different Azure region")
        if stage in {TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE}:
            review_transport_stage(item["address"], attrs, parameters, manifest)
        route_address = PROTECTED_ROUTE_MOVES.get(item["address"], item["address"])
        if stage == "publish-gateway" and route_address in {
            "azapi_resource.catalog[0]", "azapi_resource.agent365_control[0]",
        }:
            path = "catalog" if route_address == "azapi_resource.catalog[0]" else "agent365-control"
            props = attrs["body"]["properties"]
            mcp = {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}}
            gateway = rg_scope(manifest) + "/providers/Microsoft.ApiManagement/service/" + manifest["run"] + "-apim"
            if (attrs["parent_id"].lower() != gateway.lower()
                    or attrs["name"] != path or props["path"] != path or props["type"] != "mcp"
                    or props["protocols"] != ["https"] or props.get("backendId") != "catalog"
                    or props["subscriptionRequired"] is not False or props["mcpProperties"] != mcp):
                raise ValueError("protected MCP routes must use the reviewed Catalog passthrough origin")
        if stage == "publish-gateway" and item["address"] == "azurerm_api_management_backend.catalog[0]" and (
            attrs["name"] != "catalog" or attrs["api_management_name"] != manifest["run"] + "-apim"
            or attrs["url"] != parameters["catalog_origin"]
        ):
            raise ValueError("Catalog backend must match the run-owned HTTPS origin")
        if stage == "federation-publish-gateway" and item["address"] == "azapi_resource.federation[0]":
            props = attrs["body"]["properties"]
            gateway = rg_scope(manifest) + "/providers/Microsoft.ApiManagement/service/" + manifest["run"] + "-apim"
            if (attrs["parent_id"].lower() != gateway.lower() or attrs["name"] != "hf-lab"
                    or props["path"] != "hf-lab" or props["type"] != "mcp"
                    or props["protocols"] != ["https"] or props.get("backendId") != "hf-lab"
                    or props["subscriptionRequired"] is not False
                    or props["mcpProperties"] != {"endpoints": {"mcp": {"uriTemplate": "/mcp"}}}):
                raise ValueError("federation publication must use the leased MCP endpoint and backend")
        if stage == "federation-publish-gateway" and item["address"] == "azurerm_api_management_backend.federation[0]" and (
            attrs["name"] != "hf-lab" or attrs["api_management_name"] != manifest["run"] + "-apim"
            or attrs["url"] != parameters["federation"]["origin"]
        ):
            raise ValueError("federation backend must match the run-owned HTTPS origin")
        if stage in NETWORK_STAGES:
            scope = rg_scope(manifest).lower()
            if item["address"] == "azapi_resource.gateway" and (
                attrs["parent_id"].lower() != scope or attrs["body"]["sku"] != {"name": "StandardV2", "capacity": 1}
                or attrs["body"]["properties"]["virtualNetworkType"] != "External"
            ):
                raise ValueError("the private lab must deploy one Standard v2 gateway inside the run")
            if item["address"] == "azapi_update_resource.disable_public_gateway[0]" and (
                attrs["resource_id"].lower() != scope + f"/providers/microsoft.apimanagement/service/{manifest['run']}-network-apim"
                or attrs["body"] != {"properties": {"publicNetworkAccess": "Disabled"}}
            ):
                raise ValueError("the only authorized gateway patch disables public access on the run gateway")
        if stage == EDGE_CLIENT_STAGE:
            review_edge_client(item["address"], attrs, manifest, parameters)
        if stage == EDGE_SUPPORT_STAGE:
            review_edge_support(item["address"], attrs, manifest, parameters)
        if stage == EDGE_RUNTIME_STAGE:
            review_edge_stream_runtime(item["address"], attrs, manifest, parameters)
        if stage == EDGE_STAGE:
            if item["address"] == "azurerm_monitor_diagnostic_setting.employee_apim[0]":
                gateway = rg_scope(manifest) + f"/providers/Microsoft.ApiManagement/service/{manifest['run']}-network-apim"
                review_private_gateway_logs(attrs, gateway, parameters["employee_edge"]["workspace_id"])
            else:
                review_employee_edge(item["type"], attrs, parameters, manifest["run"])
        if stage == "network-client":
            runner_size = network_vm_size(parameters["runner"])
            if item["type"] == "azurerm_linux_virtual_machine" and (
                attrs["size"] != runner_size or attrs["disable_password_authentication"] is not True
                or attrs.get("disk_controller_type") != ("NVMe" if runner_size == ALTERNATE_NETWORK_VM else None)
                or attrs["allow_extension_operations"] is not False
                or attrs["source_image_reference"][0]["version"] != parameters["runner"]["image_version"]
                or attrs["os_disk"][0]["storage_account_type"] != "Standard_LRS" or attrs["identity"]
            ):
                raise ValueError("the network runner must use the reviewed size, disk controller and image without a VM identity")
            if item["type"] == "azurerm_network_interface":
                expected_subnet = scope + (
                    f"/providers/microsoft.network/virtualnetworks/{manifest['run']}-network/subnets/private-test-clients"
                )
                configurations = attrs["ip_configuration"]
                if (len(configurations) != 1 or configurations[0]["subnet_id"].lower() != expected_subnet
                        or configurations[0]["public_ip_address_id"]):
                    raise ValueError("the network runner must have one private NIC in the approved client subnet")
        if stage == "catalog-free" and (
            item["address"] not in CATALOG_FREE_ADDRESSES
            or attrs["type"] != "Microsoft.ApiCenter/services@2024-03-01"
            or attrs["name"] != manifest["run"] + "-inventory"
            or attrs["parent_id"].lower() != rg_scope(manifest).lower()
            or attrs.get("location") != manifest["region"]
            or attrs["body"] != {"sku": {"name": "Free"}, "properties": {}}
            or attrs.get("identity") or change.get("after_unknown", {}).get("identity")
            or attrs.get("tags") != (run_tags(manifest) | {"expires_at": f"utc:{manifest['expires_at']}"})
        ):
            raise ValueError("the isolated inventory must be a Free API Center with the original run tags and no identity")
        if stage == "sentinel-fixture":
            sentinel_fixture.validate_create(manifest, item)
        if stage in {"runtime", "federation-runtime"} and item["address"] == "azapi_resource.audit":
            properties = attrs["body"]["properties"]
            if (attrs["type"] != "Microsoft.Storage/storageAccounts@2023-05-01"
                    or attrs["name"] != "eg" + manifest["run"][3:] + "audit"
                    or attrs["parent_id"].lower() != rg_scope(manifest).lower()
                    or attrs["tags"] != run_tags(manifest)
                    or attrs["body"]["kind"] != "StorageV2"
                    or attrs["body"]["sku"]["name"] != "Standard_LRS"
                    or properties["allowSharedKeyAccess"] is not False
                    or properties["allowBlobPublicAccess"] is not False
                    or properties["supportsHttpsTrafficOnly"] is not True
                    or properties["minimumTlsVersion"] != "TLS1_2"):
                raise ValueError("the audit account must be a scoped HTTPS-only, key-disabled storage account")
        if item["type"] == "azuread_service_principal_delegated_permission_grant":
            subjects = parameters["actors"] if stage == "federation-identity" else parameters["subjects"]
            if attrs["user_object_id"] not in subjects.values():
                raise ValueError("delegated grant does not target a named lab user")
            if stage == "federation-identity" and attrs["claim_values"] != ["Mcp.Invoke"]:
                raise ValueError("federation consent may only grant Mcp.Invoke")
            if item["address"].startswith("azuread_service_principal_delegated_permission_grant.public_to_transport[") and (
                stage != "identity" or attrs["claim_values"] != ["Transport.Probe"]
            ):
                raise ValueError("transport consent may only grant Transport.Probe to the named lab users")
        if stage == "identity" and item["type"] == "azuread_application":
            if attrs["display_name"] not in application_names(manifest, federation=False):
                raise ValueError("protected lab app registration name is outside the run")
        if stage == "identity" and item["type"] == "azuread_application_certificate":
            fixture = parameters.get("app_only_control")
            if (not fixture or item["address"] != "azuread_application_certificate.app_only_control[0]"
                    or attrs["type"] != "AsymmetricX509Cert" or attrs["value"] != fixture["certificate_pem"]
                    or attrs["end_date"] != fixture["expires_at"]):
                raise ValueError("unexpected app-only control certificate")
        if stage == "federation-identity" and item["type"] == "azuread_application":
            if attrs["display_name"] not in application_names(manifest, federation=True):
                raise ValueError("federation app registration name is outside the run")
        if stage == "federation-identity" and item["type"] == "azuread_app_role_assignment":
            if attrs["principal_object_id"] not in parameters["actors"].values():
                raise ValueError("federation app assignment targets a different user")
        types.add(item["type"])
        added.append(item["address"])
    if not REQUIRED_TYPES[stage] <= types:
        raise ValueError("stage did not plan all required resources")
    if stage in NETWORK_STAGES:
        expected = NETWORK_STAGES[stage][2]
        if stage == "network-foundation" and parameters.get("edge_perimeter"):
            expected |= EDGE_FOUNDATION_CREATES
        if set(added) != expected:
            raise ValueError("network stage differs from the reviewed isolated resources")
    if stage == EDGE_CLIENT_STAGE and set(added) != EDGE_CLIENT_CREATES:
        raise ValueError("employee test client differs from the approved VM, Bastion, DNS and network controls")
    if stage == EDGE_SUPPORT_STAGE:
        if set(added) != EDGE_SUPPORT_CREATES:
            raise ValueError("edge support differs from the leased vault, workspace, identity and roles")
        config = {row["address"]: row["expressions"] for row in plan["configuration"]["root_module"]["resources"]
                  if row["address"].startswith("azurerm_role_assignment.")}
        for role in ("issue", "read"):
            require_role = config[f"azurerm_role_assignment.{role}"]
            if set(require_role["scope"]["references"]) != {"azurerm_key_vault.edge.id", "azurerm_key_vault.edge"}:
                raise ValueError("edge role scope must come from the run vault")
        if set(config["azurerm_role_assignment.read"]["principal_id"]["references"]) != {
            "azurerm_user_assigned_identity.edge.principal_id", "azurerm_user_assigned_identity.edge",
        }:
            raise ValueError("secret retrieval must bind the new edge identity")
    if stage == EDGE_STAGE:
        early_logs = "azurerm_monitor_diagnostic_setting.employee_apim"
        configured = plan.get("configuration", {}).get("root_module", {}).get("resources", [])
        expected = EDGE_STAGE_CREATES
        if not any(row["address"] == early_logs for row in configured):
            expected = expected - {early_logs + "[0]"}
        if set(added) != expected:
            raise ValueError("employee edge stage differs from the approved edge and gateway diagnostic resources")
    if stage == EDGE_RUNTIME_STAGE and set(added) != EDGE_RUNTIME_CREATES:
        raise ValueError("streaming runtime stage differs from the approved private foundation")
    if stage in {TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE}:
        private = stage == EDGE_TRANSPORT_STAGE
        expected = EDGE_TRANSPORT_CREATES if private else TRANSPORT_CREATES
        if private and LEGACY_TRANSPORT_LOGS in added:
            expected |= {LEGACY_TRANSPORT_LOGS}
        if set(added) != expected or bool(parameters.get("private_edge")) != private:
            raise ValueError("transport stage differs from the approved one-app route and identity resources")
    if stage == FOUNDATION_STAGE and set(added) != FOUNDATION_CREATES:
        raise ValueError("gateway foundation must contain only the reviewed APIM and diagnostic resources")
    protected_creates = {PROTECTED_ROUTE_MOVES.get(address, address) for address in added}
    if stage == "publish-gateway" and len(protected_creates) != len(added):
        raise ValueError("protected publication cannot create both addresses for the same route")
    if agent365:
        expected = FOUNDATION_CREATES | {"azuread_app_role_assignment.forward[0]"} if stage == "gateway" else AGENT365_ROUTE_CREATES
        if protected_creates != expected:
            raise ValueError("Agent 365 stage differs from the reviewed isolated resources")
    if stage == "publish-gateway" and not agent365 and protected_creates != CATALOG_ROUTE_CREATES:
        raise ValueError("protected publication must contain only the reviewed Catalog route resources")
    if stage in {"runtime", "federation-runtime"} and not {"azapi_resource.audit", "azapi_resource.decisions"} <= set(added):
        raise ValueError("the runtime needs the reviewed ARM audit account and decisions table")
    if stage == "identity":
        transport_resources = {address for address in added if address.startswith(
            ("module.transport[", "azuread_service_principal_delegated_permission_grant.public_to_transport[")
        )}
        transport_grants = {f'azuread_service_principal_delegated_permission_grant.public_to_transport["{actor}"]'
                            for actor in ("A", "B")}
        if (parameters.get("transport_probe") is True) != bool(transport_resources) or (
            transport_resources and not transport_grants <= transport_resources
        ):
            raise ValueError("transport identity resources differ from the reviewed per-user probe grants")
        expected_controls = APP_ONLY_RESOURCES if parameters.get("app_only_control") else set()
        if APP_ONLY_RESOURCES.intersection(added) != expected_controls:
            raise ValueError("app-only fixture differs from the approved identity plan")
    if stage in FEDERATION_CREATES and set(added) != FEDERATION_CREATES[stage]:
        raise ValueError("federation stage differs from the approved isolated resources")
    if stage == "sentinel-fixture" and set(added) != set(sentinel_fixture.ADDRESS_TYPES):
        raise ValueError("Sentinel fixture must contain precisely the approved workspace and children")
    return sorted(added)


def terraform_json(work, *arguments):
    return json.loads(command("terraform", *arguments, cwd=work))


def outputs(directory, stage):
    if not (directory / f"{stage}.applied.json").exists():
        raise ValueError(f"stage {stage} has no successful apply receipt")
    entries = terraform_json(directory / STAGES[stage], "output", "-json")
    return {key: row["value"] for key, row in entries.items()}


def network_profile_for_stage(directory, stage):
    profile = read(directory / "cost-binding.json").get("profile")
    if stage in {EDGE_STAGE, EDGE_RUNTIME_STAGE, EDGE_IDENTITY_STAGE, EDGE_TRANSPORT_STAGE, EDGE_SUPPORT_STAGE, EDGE_CLIENT_STAGE, "network-client"}:
        expected = NETWORK_PROFILE if stage == "network-client" else EDGE_PROFILE
        if profile != expected:
            raise ValueError(f"{stage} requires its own {expected} cost reservation")
    if profile not in {NETWORK_PROFILE, EDGE_PROFILE}:
        raise ValueError("network stages require an approved network cost reservation")
    return profile


def review_private_gateway_logs(attrs, gateway, workspace):
    if (attrs["target_resource_id"].lower() != gateway.lower()
            or attrs["log_analytics_workspace_id"].lower() != workspace.lower()
            or attrs["log_analytics_destination_type"] != "Dedicated"
            or attrs.get("enabled_metric")
            or {item["category"] for item in attrs["enabled_log"]} != {"GatewayLogs"}):
        raise ValueError("streaming gateway logs must use the approved resource-specific workspace")


def review_employee_edge(kind, attrs, parameters, run):
    approved = parameters["employee_edge"]
    if kind == "azurerm_application_gateway":
        frontend, = attrs["frontend_ip_configuration"]
        listener, = attrs["http_listener"]
        certificate, = attrs["ssl_certificate"]
        backend, = attrs["backend_http_settings"]
        pool, = attrs["backend_address_pool"]
        port, = attrs["frontend_port"]
        buffers, = attrs["global"]
        identity, = attrs["identity"]
        origin = f"{run}-network-apim.azure-api.net"
        edge_network = list(ip_network(parameters["address_space"]).subnets(prefixlen_diff=3))[3]
        edge_ip = str(edge_network[-2])
        if (frontend.get("public_ip_address_id") or frontend["private_ip_address_allocation"] != "Static"
                or frontend["private_ip_address"] != edge_ip or port["port"] != 443
                or listener["host_name"] != approved["hostname"] or listener["protocol"] != "Https"
                or not listener["require_sni"] or certificate["key_vault_secret_id"] != approved["certificate_secret_id"]
                or identity["identity_ids"] != [approved["identity_id"]]
                or pool["fqdns"] != [origin] or pool.get("ip_addresses")
                or backend["host_name"] != origin or backend["sni_name"] != origin
                or backend["protocol"] != "Https" or not backend["sni_validation_enabled"]
                or not backend["certificate_chain_validation_enabled"]
                or not buffers["request_buffering_enabled"] or buffers["response_buffering_enabled"]
                or attrs["sku"] != [{"capacity": 1, "name": "WAF_v2", "tier": "WAF_v2"}]):
            raise ValueError("employee edge must match the approved private WAF listener and APIM origin")
    elif kind == "azurerm_web_application_firewall_policy":
        settings, = attrs["policy_settings"]
        if not settings["enabled"] or settings["mode"] != "Prevention" or not settings["request_body_check"]:
            raise ValueError("the edge policy must enforce request inspection")
        rule, = attrs["custom_rules"]
        condition, = rule["match_conditions"]
        match, = condition["match_variables"]
        if (rule["name"] != "DenySyntheticEdgeProbe" or rule["rule_type"] != "MatchRule"
                or rule["action"] != "Block" or not rule["enabled"] or condition["operator"] != "Equal"
                or condition["negation_condition"] or condition["match_values"] != ["deny-synthetic"]
                or match["variable_name"] != "RequestHeaders" or match["selector"] != "x-enterprise-edge-proof"):
            raise ValueError("the lab WAF policy must contain the exact synthetic block control")
    elif kind == "azurerm_monitor_diagnostic_setting":
        if (attrs["log_analytics_workspace_id"] != approved["workspace_id"]
                or {log["category"] for log in attrs["enabled_log"]} != {
                    "ApplicationGatewayAccessLog", "ApplicationGatewayFirewallLog",
                }):
            raise ValueError("send the two edge diagnostic categories to the approved workspace")


def edge_feature_preflight(manifest):
    feature = az(manifest, "feature", "show", "--namespace", "Microsoft.Network",
                 "--name", "EnableApplicationGatewayNetworkIsolation")
    if feature["properties"]["state"] != "Registered":
        raise ValueError("private Application Gateway network isolation must already be registered")


def stage_inputs(directory, manifest, stage, supplied):
    fields = ROOT_FIELDS[stage]
    optional = ({"security_operator_id"} if stage in {"runtime", "federation-runtime"}
                else {"vm_size"} if stage in {"network-client", EDGE_CLIENT_STAGE}
                else {"app_only_certificate_pem", "hosted_client", "transport_probe"} if stage == "identity" else set())
    if not fields <= set(supplied) <= fields | optional:
        raise ValueError(f"{stage} accepts exactly {sorted(ROOT_FIELDS[stage])}")
    common = {"run": manifest["run"], "tenant_id": manifest["tenant_id"]}
    if stage == EDGE_CLIENT_STAGE:
        from verify_edge_lab import edge_binding

        client_ip = ip_address(supplied["operator_ipv4"])
        verify_edge_client_cost(directory, supplied)
        if client_ip.version != 4 or not client_ip.is_global:
            raise ValueError("use one public operator IPv4 address for Bastion")
        if not re.fullmatch(r"ssh-rsa [A-Za-z0-9+/]+={0,2}", supplied["ssh_public_key"]):
            raise ValueError("use the approved ephemeral runner SSH public key")
        if not re.fullmatch(r"[0-9.]{3,40}", supplied["image_version"]):
            raise ValueError("pin the Ubuntu Marketplace image version")
        edge = outputs(directory, EDGE_STAGE)
        endpoint = edge_binding(manifest, {"edge": edge["employee_edge_proof"], "network": edge["network_proof"]})
        address = read(directory / "network-foundation.inputs.json")["address_space"]
        client = supplied | {"operator_ipv4": str(client_ip), "address_space": address,
                             "listener_host": endpoint["listener_host"], "listener_ipv4": endpoint["listener_ip"],
                             "vm_size": network_vm_size(supplied)}
        return common | {"subscription_id": manifest["subscription_id"], "region": manifest["region"],
                         "expires_at": manifest["expires_at"], "client": client}
    if stage == EDGE_SUPPORT_STAGE:
        issuer = ip_address(supplied["issuer_ipv4"])
        if issuer.version != 4 or not issuer.is_global:
            raise ValueError("the temporary issuer rule requires one public IPv4 address")
        return common | {"subscription_id": manifest["subscription_id"], "region": manifest["region"],
                         "expires_at": manifest["expires_at"], "issuer_ipv4": str(issuer),
                         "issuer_principal_id": guid(supplied["issuer_principal_id"])}
    if stage in {TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE}:
        private = stage == EDGE_TRANSPORT_STAGE
        identity_stage = EDGE_IDENTITY_STAGE if private else "identity"
        transport = outputs(directory, identity_stage)["transport"]
        image = read(directory / "transport-image.json")
        private_edge = None
        if private:
            from verify_private_stream_runtime import verify as verify_private_runtime

            runtime = outputs(directory, EDGE_RUNTIME_STAGE)["employee_stream_runtime"]
            runtime_inputs = read(directory / f"{EDGE_RUNTIME_STAGE}.inputs.json")
            live = verify_private_runtime(manifest, runtime_inputs, runtime)
            edge = runtime_inputs["employee_edge"]
            require_workspace = edge["workspace_id"]
            if live["workspace_id"].lower() != require_workspace.lower() or runtime["listener_host"] != edge["hostname"]:
                raise ValueError("the private runtime and employee edge must share the reviewed listener and workspace")
            registry = runtime["registry"]
            gateway = runtime
            private_edge = {"listener_host": edge["hostname"], "workspace_id": require_workspace,
                            "environment_id": live["environment_id"], "environment_domain": live["default_domain"],
                            "integration_id": f"{rg_scope(manifest)}/providers/Microsoft.Network/virtualNetworks/"
                                              f"{manifest['run']}-network/subnets/apim-integration"}
        else:
            registry = outputs(directory, "runtime")["bootstrap"]["registry"]
            gateway = outputs(directory, "gateway")["catalog"]
        names = {"app_id", "principal_id", "gateway_role_id", "public_client"}
        if (set(transport) != names or image["run"] != manifest["run"]
                or image["subscription_id"] != manifest["subscription_id"] or image["registry"] != registry
                or not re.fullmatch(r"sha256:[a-f0-9]{64}", image["digest"])):
            raise ValueError("transport needs its original Entra and immutable image receipts")
        params = common | {"subscription_id": manifest["subscription_id"], "expires_at": manifest["expires_at"],
                           "gateway_principal_id": guid(gateway["gateway_principal_id"]),
                           "transport": {"image_digest": image["digest"],
                                         **{name: guid(transport[name]) for name in names}}}
        if private or (directory / STAGES[stage] / "private-edge.tf").is_file():
            params["private_edge"] = private_edge
        return params
    if stage == "federation-identity":
        actors = {key: guid(value) for key, value in supplied["actors"].items()}
        clients = supplied["clients"]
        if set(actors) != {"reader", "analyst"} or len(set(actors.values())) != 2 or set(clients) != set(CLIENTS):
            raise ValueError("supply two approved actors and the three named client configurations")
        return common | {"actors": actors, "clients": clients}
    if stage == "federation-callbacks":
        identity = read(directory / "federation-identity.inputs.json")
        clients = identity["clients"]
        missing = {name for name, config in clients.items() if config["kind"] == "web" and not config.get("redirect_uri")}
        if not missing or set(supplied["callbacks"]) != missing:
            raise ValueError("supply each previously missing hosted callback exactly once")
        return identity | {"clients": {
            name: config | {"redirect_uri": supplied["callbacks"][name]} if name in missing else config
            for name, config in clients.items()
        }}
    if stage in {"identity", EDGE_IDENTITY_STAGE}:
        subjects = supplied["subjects"]
        if set(subjects) != {"A", "B"} or len({guid(value) for value in subjects.values()}) != 2:
            raise ValueError("supply distinct approved subject IDs for A and B")
        parameters = common | {"subjects": {key: guid(value) for key, value in subjects.items()}}
        if "transport_probe" in supplied and supplied["transport_probe"] is not True:
            raise ValueError("request the transport fixture with transport_probe set to true")
        if (directory / STAGES[stage] / "transport.tf").is_file():
            parameters["transport_probe"] = stage == EDGE_IDENTITY_STAGE or supplied.get("transport_probe", False)
        if (directory / STAGES[stage] / "app-only-control.tf").is_file():
            certificate = supplied.get("app_only_certificate_pem")
            if "app_only_certificate_pem" in supplied and (
                not isinstance(certificate, str) or not 64 < len(certificate) <= 8192
                or not re.fullmatch(r"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----\n?", certificate)
            ):
                raise ValueError("provide one public PEM certificate, with no key material")
            parameters["app_only_control"] = None if certificate is None else {
                "certificate_pem": certificate, "expires_at": manifest["expires_at"],
            }
        elif "app_only_certificate_pem" in supplied:
            raise ValueError("app-only control requires a fresh identity root")
        if (directory / STAGES[stage] / "hosted.tf").is_file():
            hosted = supplied.get("hosted_client", False)
            if type(hosted) is not bool:
                raise ValueError("hosted_client must be a boolean")
            parameters["hosted_client"] = hosted
        elif "hosted_client" in supplied:
            raise ValueError("hosted_client requires a fresh identity root")
        return parameters
    common |= {"subscription_id": manifest["subscription_id"], "expires_at": manifest["expires_at"]}
    if stage in {"catalog-free", "sentinel-fixture"}:
        return common
    if stage in NETWORK_LAB_STAGES:
        address = supplied["address_space"] if stage == "network-foundation" else read(
            directory / "network-foundation.inputs.json"
        )["address_space"]
        if stage == "network-client":
            verify_network_client_cost(directory, supplied)
        params = common | {
            "region": manifest["region"], "publisher_email": manifest["contact_email"], "address_space": address,
            "private_only": stage != "network-foundation",
            "publish_probe": stage in {"network-publish-probe", "network-client", EDGE_STAGE, EDGE_RUNTIME_STAGE},
            "runner": supplied | {"vm_size": network_vm_size(supplied)} if stage == "network-client" else None,
        }
        if (directory / STAGES[stage] / "edge.tf").is_file():
            profile = network_profile_for_stage(directory, stage)
            employee_edge = supplied if stage == EDGE_STAGE else None
            has_stream_runtime = (directory / STAGES[stage] / "stream-runtime.tf").is_file()
            if has_stream_runtime:
                params["stream_runtime"] = None
            if stage == EDGE_RUNTIME_STAGE:
                if not has_stream_runtime:
                    raise ValueError("use a network root prepared with the private streaming Terraform")
                employee_edge = read(directory / f"{EDGE_STAGE}.inputs.json")["employee_edge"]
                params["stream_runtime"] = {"image_publisher_id": guid(supplied["image_publisher_id"])}
            params |= {"edge_perimeter": profile == EDGE_PROFILE, "employee_edge": employee_edge}
        if stage == EDGE_STAGE:
            if not params.get("edge_perimeter"):
                raise ValueError("start the edge lifecycle in a fresh edge-specific network root")
            if (directory / f"{EDGE_SUPPORT_STAGE}.applied.json").is_file():
                if supplied != outputs(directory, EDGE_SUPPORT_STAGE)["employee_edge"]:
                    raise ValueError("the employee edge inputs differ from the leased certificate and workspace")
            subscription = manifest["subscription_id"]
            for field, suffix in (("identity_id", "microsoft.managedidentity/userassignedidentities"),
                                  ("workspace_id", "microsoft.operationalinsights/workspaces")):
                if not re.fullmatch(rf"/subscriptions/{subscription}/resourcegroups/[^/]+/providers/{suffix}/[^/]+",
                                    supplied[field].lower()):
                    raise ValueError("edge identity and workspace references must be in the bound subscription")
        return params
    if stage == FOUNDATION_STAGE:
        params = common | {"publisher_email": manifest["contact_email"], "catalog_app_id": None,
                         "catalog_principal_id": None, "catalog_gateway_role_id": None,
                         "public_client_id": None, "hosted_client_id": None, "catalog_origin": None, "federation": None}
        if (directory / STAGES[stage] / "agent365.tf").is_file():
            params["agent365_server_control"] = False
        return params
    if stage in ("runtime", "federation-runtime"):
        normalized = {key: guid(value) for key, value in supplied.items()}
        operator = normalized.get("security_operator_id")
        if operator is not None and operator in (normalized["image_publisher_id"], normalized["audit_reviewer_id"]):
            raise ValueError("security operator must be distinct from the publisher and evidence reviewer")
        result = common | normalized | {"security_operator_id": operator, "workload": None}
        if (directory / STAGES[stage] / "federation.tf").is_file():
            result["federation"] = None
        return result
    if stage in FEDERATION_STAGES:
        identity = outputs(directory, "federation-identity")["federation_identity"]
        client_ids = sorted(guid(row["client_id"]) for row in identity["clients"].values())
        if identity["tenant_id"] != manifest["tenant_id"] or len(set(client_ids)) != 3:
            raise ValueError("federation identity state does not match the run tenant and approved clients")
        if stage in ("federation-gateway", "federation-publish-gateway"):
            federation = None
            if stage == "federation-publish-gateway":
                backend = outputs(directory, "federation-publish-runtime")["federation_backend"]
                federation = {"origin": backend["origin"], "client_ids": client_ids}
            params = common | {key: identity[key] for key in (
                "catalog_app_id", "catalog_principal_id", "catalog_gateway_role_id",
            )} | {
                "publisher_email": manifest["contact_email"], "catalog_origin": None, "federation": federation,
                "public_client_id": identity["clients"]["codex-desktop"]["client_id"], "hosted_client_id": None,
            }
            if (directory / STAGES[stage] / "agent365.tf").is_file():
                params["agent365_server_control"] = False
            return params
        runtime = read(directory / "federation-runtime.inputs.json")
        if runtime.get("security_operator_id"):
            checkpoint = directory / "suspension-initialized.json"
            initialized = read(checkpoint) if checkpoint.is_file() else {}
            if (initialized.get("run"), initialized.get("runtime_stage")) != (
                manifest["run"], "federation-runtime"
            ):
                raise ValueError("the security operator must initialize federation suspension state before publishing")
        artifact = read(directory / "federation-image.json")
        if (artifact["run"] != manifest["run"] or artifact["subscription_id"] != manifest["subscription_id"]
                or artifact["registry"] != outputs(directory, "federation-runtime")["bootstrap"]["registry"]
                or not re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["digest"])):
            raise ValueError("federation image receipt is outside the approved registry or run")
        gateway = outputs(directory, "federation-gateway")["catalog"]
        return runtime | {"federation": {
            "digest": artifact["digest"], "audience": identity["catalog_app_id"], "clients": client_ids,
            **{key: gateway[key] for key in ("gateway_client_id", "gateway_principal_id")},
        }}
    identity_outputs = outputs(directory, "identity")
    identity = identity_outputs["protected_route"]
    hosted = identity_outputs.get("hosted_client")
    if stage in ("gateway", "publish-gateway"):
        origin = outputs(directory, "publish-runtime")["catalog_origin"] if stage == "publish-gateway" else None
        params = common | {"publisher_email": manifest["contact_email"], "catalog_origin": origin} | {
            key: identity[key] for key in ("catalog_app_id", "catalog_principal_id",
                                          "catalog_gateway_role_id", "public_client_id")
        }
        params["hosted_client_id"] = guid(hosted["client_id"]) if hosted else None
        if (directory / STAGES[stage] / "federation.tf").is_file():
            params["federation"] = None
        if (directory / STAGES[stage] / "agent365.tf").is_file():
            params["agent365_server_control"] = protected_profile(directory) == lab_cost.BASIC_AGENT_PROFILE
        elif protected_profile(directory) == lab_cost.BASIC_AGENT_PROFILE:
            raise ValueError("Basic v2 needs a fresh protected Terraform root")
        return params
    runtime = read(directory / "runtime.inputs.json")
    if runtime.get("security_operator_id") and not (directory / "suspension-initialized.json").is_file():
        raise ValueError("the security operator must initialize suspension state before publishing")
    subjects = read(directory / "identity.inputs.json")["subjects"]
    gateway = outputs(directory, "gateway")["catalog"]
    hosted_config = {"hosted_client_id": guid(hosted["client_id"]) if hosted else None}
    return runtime | {"workload": supplied | hosted_config | {
        "subject_a": subjects["A"], "subject_b": subjects["B"],
        **{key: identity[key] for key in ("catalog_app_id", "records_app_id", "public_client_id")},
        **{key: gateway[key] for key in ("gateway_client_id", "gateway_principal_id")},
    }}


def network_vm_size(runner):
    size = runner.get("vm_size", DEFAULT_NETWORK_VM)
    if size not in NETWORK_VM_QUOTA_FAMILIES:
        raise ValueError("unsupported private-client VM size")
    return size


def verify_network_client_cost(directory, runner):
    size = network_vm_size(runner)
    estimate = read(directory / "cost-estimate.json")
    line = estimate["components"]["runner"]
    reserved = lab_cost.number(line["usd"])
    if not reserved:
        raise ValueError("reserve paid VM and disk time in the runner component before adding compute")
    if size == DEFAULT_NETWORK_VM and "vm_size" not in line:
        return
    hourly = lab_cost.number(line.get("vm_hourly_usd", 0))
    disk = lab_cost.number(line.get("os_disk_usd", 0))
    if (line.get("vm_size") != size or not hourly or not disk
            or reserved < hourly * lab_cost.number(estimate["duration_hours"]) + disk):
        raise ValueError("bind the runner estimate to the exact VM size, full priced duration and OS disk")


def verify_edge_client_cost(directory, runner):
    verify_network_client_cost(directory, runner)
    estimate = read(directory / "cost-estimate.json")
    line = estimate["components"]["runner"]
    hours = lab_cost.number(estimate["duration_hours"])
    auxiliary = [lab_cost.number(line.get(key, 0)) for key in ("bastion_hourly_usd", "bastion_public_ip_hourly_usd")]
    compute = lab_cost.number(line.get("vm_hourly_usd", 0))
    disk = lab_cost.number(line.get("os_disk_usd", 0))
    if not all((*auxiliary, compute, disk)) or lab_cost.number(line["usd"]) < (sum(auxiliary) + compute) * hours + disk:
        raise ValueError("reserve the VM, disk, Standard Bastion and its management IP for the full lease")


def verify_network_client_image(manifest, runner):
    version = runner["image_version"]
    if not isinstance(version, str) or not re.fullmatch(r"24\.04\.[0-9]+", version):
        raise ValueError("provide an exact Ubuntu 24.04 Marketplace image version")
    verify_account(manifest, az(manifest, "account", "show"))
    try:
        image = az(manifest, "vm", "image", "show", "--location", manifest["region"],
                   "--urn", f"Canonical:ubuntu-24_04-lts:server:{version}")
    except ValueError as error:
        raise ValueError(f"Azure could not read Ubuntu image {version} in the bound region and subscription") from error
    if image.get("name") != version or image.get("architecture") != "x64" or image.get("hyperVGeneration") != "V2":
        raise ValueError("Azure did not confirm the exact x64 Gen2 Ubuntu image")
    if network_vm_size(runner) == ALTERNATE_NETWORK_VM:
        features = {entry["name"]: entry["value"] for entry in image.get("features", [])}
        controllers = features.get("DiskControllerTypes", "").upper().split(",")
        if not any(value.strip() == "NVME" for value in controllers):
            raise ValueError("Azure did not confirm NVMe support for the pinned Ubuntu image")


def verify_network_client_quota(manifest, size=DEFAULT_NETWORK_VM):
    required = {"cores": 2, NETWORK_VM_QUOTA_FAMILIES[size]: 2, "virtualmachines": 1}
    rows = az(manifest, "vm", "list-usage", "--location", manifest["region"])
    remaining = {}
    for row in rows:
        name = row["name"]["value"].lower()
        if name not in required:
            continue
        limit = int(row["limit"])
        used = int(row["currentValue"])
        if name in remaining or limit < 0 or used < 0:
            raise ValueError("Azure returned an invalid private-client quota")
        remaining[name] = limit - used
    for name, minimum in required.items():
        if name not in remaining:
            raise ValueError(f"Azure did not report private-client quota {name} in {manifest['region']}")
        if remaining[name] < minimum:
            raise ValueError(f"private-client quota {name} in {manifest['region']} has {remaining[name]} available, needs {minimum}")


def verify_network_client(manifest, runner):
    verify_network_client_image(manifest, runner)
    verify_network_client_quota(manifest, network_vm_size(runner))


def plan_stage(directory, manifest, stage, supplied):
    scoped_federation_stage(directory, manifest, stage)
    previous = CLOUD_PREREQUISITE[stage]
    if previous and not (directory / f"{previous}.applied.json").exists():
        raise ValueError(f"finish {previous} before planning {stage}")
    if (directory / f"{stage}.started.json").exists():
        raise ValueError("stage already attempted; inspect state before any recovery")
    work = directory / STAGES[stage]
    if not work.exists():
        source = STAGES["identity"] if stage == "federation-identity" else STAGES[stage]
        ignored = shutil.ignore_patterns(
            ".terraform", "*.tfstate*", "*.tfplan", "*.tfvars*", "*override.tf*",
        )
        source_modules = {
            STAGES["network-foundation"]: "infra/modules/edge",
            STAGES["catalog-free"]: "infra/modules/api-center",
            STAGES["gateway"]: "infra/modules/mcp",
        }
        module = source_modules.get(source)
        if module and not (directory / module).exists():
            shutil.copytree(ROOT / module, directory / module, ignore=ignored)
        if stage == EDGE_TRANSPORT_STAGE:
            service = "infra/lab/runtime/service"
            if not (directory / service).exists():
                shutil.copytree(ROOT / service, directory / service, ignore=ignored)
        shutil.copytree(ROOT / source, directory / source, ignore=ignored)
    params_file = directory / f"{stage}.inputs.json"
    params = stage_inputs(directory, manifest, stage, supplied)
    if stage in {"network-client", EDGE_CLIENT_STAGE}:
        verify_network_client(manifest, params["runner"] if stage == "network-client" else params["client"])
    if params_file.exists():
        if read(params_file) != params:
            raise ValueError("stage inputs changed; retain the original reviewed binding")
    else:
        write_once(params_file, params)
    saved = work / f"{stage}.tfplan"
    command("terraform", "init", "-input=false", "-lockfile=readonly", cwd=work)
    command("terraform", "plan", "-input=false", f"-var-file={params_file}", f"-out={saved.name}", cwd=work)
    addresses = review(terraform_json(work, "show", "-json", saved.name), stage, manifest, params)
    action = "updates" if stage == "federation-callbacks" else "creates"
    return {"stage": stage, "plan_sha256": digest(saved), action: addresses}


def apply_stage(directory, manifest, stage, reviewed_digest):
    scoped_federation_stage(directory, manifest, stage)
    previous = CLOUD_PREREQUISITE[stage]
    if previous and not (directory / f"{previous}.applied.json").exists():
        raise ValueError(f"finish {previous} before applying {stage}")
    work = directory / STAGES[stage]
    params = read(directory / f"{stage}.inputs.json")
    if stage in {"gateway", "publish-gateway"} and (
        params.get("agent365_server_control", False) != (protected_profile(directory) == lab_cost.BASIC_AGENT_PROFILE)
    ):
        raise ValueError("saved gateway plan differs from the reserved APIM profile")
    saved = work / f"{stage}.tfplan"
    if digest(saved) != reviewed_digest:
        raise ValueError("plan digest differs from the reviewed digest")
    addresses = review(terraform_json(work, "show", "-json", saved.name), stage, manifest, params)
    if stage == EDGE_TRANSPORT_STAGE and stage_inputs(directory, manifest, stage, {}) != params:
        raise ValueError("private streaming bindings changed after plan review")
    if stage == EDGE_CLIENT_STAGE:
        supplied = {key: params["client"][key] for key in ROOT_FIELDS[stage] | {"vm_size"}}
        if stage_inputs(directory, manifest, stage, supplied) != params:
            raise ValueError("employee client bindings changed after plan review")
        verify_network_client(manifest, params["client"])
    if stage == "network-client":
        verify_network_client_cost(directory, params["runner"])
        verify_network_client(manifest, params["runner"])
    now = utc()
    lease = lab_cost.timestamp(manifest["expires_at"]) - now
    if lease < timedelta(minutes=5):
        raise ValueError("insufficient time remains in the run lease")
    write_once(directory / f"{stage}.started.json", {"utc": now.isoformat(), "sha256": reviewed_digest})
    command("terraform", "apply", "-input=false", saved.name, cwd=work,
            timeout=min(int(lease.total_seconds()) - 120, 3600))
    action = "updates" if stage == "federation-callbacks" else "creates"
    receipt = {"stage": stage, "utc": utc().isoformat(), "sha256": reviewed_digest, action: addresses}
    write_once(directory / f"{stage}.applied.json", receipt)
    return receipt



def managed_rows(plan, expected_action):
    result = []
    for row in plan.get("resource_changes", []):
        change = row["change"]
        if row["mode"] == "data" or change["actions"] == ["no-op"]:
            continue
        if row["mode"] != "managed" or change["actions"] != [expected_action]:
            raise ValueError(f"cleanup refuses the change at {row['address']}")
        result.append(row)
    return result


def terraform_state(work):
    if not (work / "terraform.tfstate").exists():
        return {}
    state = terraform_json(work, "show", "-json").get("values", {}).get("root_module", {})
    def flatten(module):
        yield from module.get("resources", ())
        for child in module.get("child_modules", ()):
            yield from flatten(child)
    return {resource["address"]: resource for resource in flatten(state) if resource["mode"] == "managed"}


def application_names(manifest, *, federation):
    suffixes = ("federation-api", *CLIENTS) if federation else ("catalog", "records", "public", "app-only", "hosted", "transport")
    return {manifest["run"] + "-" + suffix for suffix in suffixes}


def review_removal(plan, manifest, stage, identity_ids, *, federation=False, transport=None):
    rows = managed_rows(plan, "delete")
    publish_runtime = "federation-publish-runtime" if federation else "publish-runtime"
    publish_gateway = "federation-publish-gateway" if federation else "publish-gateway"
    allowed = {"runtime": TYPES["runtime"] | TYPES[publish_runtime], "identity": TYPES["identity"],
               "gateway": TYPES["gateway"], "detach": TYPES[publish_gateway],
               "catalog-free": TYPES["catalog-free"], "sentinel-fixture": TYPES["sentinel-fixture"],
               TRANSPORT_STAGE: TYPES[TRANSPORT_STAGE], EDGE_TRANSPORT_STAGE: TYPES[EDGE_TRANSPORT_STAGE]}[stage]
    applications = {
        resource["change"]["before"]["display_name"]
        for resource in rows if resource["type"] == "azuread_application"
    }
    if stage == "identity" and not applications <= application_names(manifest, federation=federation):
        raise ValueError("identity cleanup would remove a non-lab application")
    if stage in {TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE}:
        transport_addresses = (EDGE_TRANSPORT_CREATES | {LEGACY_TRANSPORT_LOGS} if stage == EDGE_TRANSPORT_STAGE else
                               TRANSPORT_CREATES | {"azurerm_api_management_api_diagnostic.transport"})
        if not {row["address"] for row in rows} <= transport_addresses:
            raise ValueError("transport cleanup refuses a resource outside the reviewed stage")
    if federation and stage == "detach" and not {row["address"] for row in rows} <= FEDERATION_CREATES[publish_gateway]:
        raise ValueError("detach refuses a resource outside the federation route")
    for row in rows:
        kind = row["type"]
        before = row["change"]["before"]
        legacy_audit = (
            stage == "runtime" and kind == "azurerm_storage_account"
            and row["address"] == "azurerm_storage_account.audit"
            and before["id"].lower() == rg_scope(manifest).lower() + "/providers/microsoft.storage/storageaccounts/eg"
            + manifest["run"][3:] + "audit"
        )
        if kind not in allowed and not legacy_audit:
            raise ValueError(f"cleanup refuses unexpected resource type {kind}")
        if kind == "random_uuid":
            continue
        if kind.startswith("azuread_"):
            if (stage in {TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE} and kind == "azuread_app_role_assignment" and transport is not None
                    and before["principal_object_id"] in identity_ids["gateway"]
                    and before["principal_object_id"] == transport["gateway_principal_id"]
                    and before["resource_object_id"] == transport["transport"]["principal_id"]
                    and before["app_role_id"] == transport["transport"]["gateway_role_id"]):
                continue
            if kind == "azuread_application" and before["client_id"] in identity_ids["apps"]:
                continue
            if kind == "azuread_service_principal" and before["client_id"] in identity_ids["apps"]:
                continue
            if (kind == "azuread_application_certificate" and stage == "identity" and not federation
                    and row["address"] == "azuread_application_certificate.app_only_control[0]"
                    and before["application_id"] in identity_ids.get("app_only_objects", set())):
                continue
            if kind == "azuread_application_identifier_uri" and before["application_id"] in identity_ids["objects"]:
                continue
            if kind == "azuread_service_principal_delegated_permission_grant" and {
                before["service_principal_object_id"], before["resource_service_principal_object_id"]
            } <= identity_ids["principals"] and before["user_object_id"] and (
                not federation or before["user_object_id"] in identity_ids["actors"]
            ):
                continue
            if kind == "azuread_app_role_assignment" and before["resource_object_id"] in identity_ids["principals"]:
                actor_owned = stage == "identity" and (not federation or before["principal_object_id"] in identity_ids["actors"])
                gateway_owned = stage == "gateway" and before["principal_object_id"] in identity_ids["gateway"]
                if actor_owned or gateway_owned:
                    continue
            raise ValueError("cleanup refuses an unowned Entra resource")
        scope = rg_scope(manifest).lower()
        if not before["id"].lower().startswith(scope + "/"):
            raise ValueError("cleanup refuses an Azure resource outside the run group")
        if stage == "sentinel-fixture" and (
            sentinel_fixture.ADDRESS_TYPES.get(row["address"]) != kind
            or before["id"].lower() != sentinel_fixture.resource_ids(manifest)[row["address"]].lower()
        ):
            raise ValueError("cleanup refuses an Azure resource outside the isolated Sentinel workspace")
    return rows


def cleanup_generated_action_group(directory, manifest, stage):
    started_file = directory / f"{stage}.started.json"
    if not started_file.is_file():
        return set()
    group = "rg-" + manifest["run"]
    action_group = rg_scope(manifest).lower() + "/providers/microsoft.insights/actiongroups/application insights smart detection"
    receipt = directory / "generated-action-group-cleanup.json"
    if receipt.is_file() and read(receipt)["verified_scope"] is True:
        return {action_group}
    matches = [row for row in az(manifest, "resource", "list", "-g", group) if row["id"].lower() == action_group]
    if not matches:
        return set()
    identity = matches[0]["id"]
    live_group = az(manifest, "group", "show", "--name", group)
    record = az(manifest, "resource", "show", "--ids", identity)
    props = record["properties"]
    history = az(manifest, "monitor", "activity-log", "list", "--resource-id", identity, "--offset", "12h")
    started = lab_cost.timestamp(read(started_file)["utc"])
    generated = any(
        event["operationName"]["value"].lower() == "microsoft.insights/actiongroups/write"
        and event["status"]["value"] == "Succeeded" and event["resourceId"].lower() == action_group
        and lab_cost.timestamp(event["eventTimestamp"]) >= started
        for event in history
    )
    receiver_types = {key for key, value in props.items() if key.endswith("Receivers") and value}
    if (live_group["id"].lower() != rg_scope(manifest).lower() or live_group["tags"] != run_tags(manifest)
            or record["id"].lower() != action_group or record["type"].lower() != "microsoft.insights/actiongroups"
            or record["location"].lower() != "global" or props["groupShortName"] != "SmartDetect"
            or receiver_types != {"armRoleReceivers"} or len(props["armRoleReceivers"]) != 2 or not generated):
        raise ValueError("cleanup cannot establish ownership of the generated Application Insights action group")
    command("az", "resource", "delete", "--ids", identity, "--subscription", manifest["subscription_id"],
            "--only-show-errors", timeout=120)
    write_once(receipt, {"utc": utc().isoformat(), "verified_scope": True})
    return {action_group}


def check_stream_managed_group_absent(manifest, *, attempts=1, pause=time.sleep):
    for attempt in range(attempts):
        if az(manifest, "group", "exists", "--name", f"rg-{manifest['run']}-stream-infra") is False:
            return
        if attempt + 1 < attempts:
            pause(5)
    raise ValueError("the Azure-managed streaming infrastructure group still exists")


def verify_stream_runtime_reservation(directory):
    components = read(directory / "cost-estimate.json")["components"]
    if any(not lab_cost.number(components[name]["usd"]) for name in
           ("runtime", "registry", "private_dns", "diagnostics")):
        raise ValueError("reserve private runtime, registry, DNS and diagnostics costs before applying the streaming stage")


def cleanup_network_auxiliary(directory, manifest, stage, allowed, settling):
    work = directory / STAGES[stage]
    if not terraform_state(work):
        return False
    filename = f"cleanup-{stage}.tfplan"
    variables = directory / f"{stage}.inputs.json"
    command("terraform", "plan", "-input=false", f"-var-file={variables}", "-destroy",
            f"-out={filename}", cwd=work)
    plan = terraform_json(work, "show", "-json", filename)
    for row in managed_rows(plan, "delete"):
        resource_id = row["change"]["before"]["id"].lower()
        if row["address"] not in allowed or not resource_id.startswith(rg_scope(manifest).lower() + "/providers/"):
            raise ValueError("auxiliary network cleanup refuses resources outside the leased scope")
        settling.add(resource_id)
    command("terraform", "apply", "-input=false", filename, cwd=work, timeout=1800)
    if terraform_state(work):
        raise ValueError(f"managed resources remain after teardown of {stage}")
    return True


def recover_unrecorded_employee_gateway(directory, manifest, state, *, pause=time.sleep, attempts=45):
    """Clean an interrupted private WAF create whose resource never entered Terraform state."""
    address = "module.employee_edge[0].azurerm_application_gateway.employee"
    started = directory / f"{EDGE_STAGE}.started.json"
    if address in state or not started.is_file() or not group_exists(manifest):
        return
    if (directory / f"{EDGE_STAGE}.applied.json").exists():
        return
    run = manifest["run"]
    name, group = run + "-employee", "rg-" + run
    scope = rg_scope(manifest)
    expected = (scope + "/providers/Microsoft.Network/applicationGateways/" + name).lower()
    gateways = az(manifest, "network", "application-gateway", "list", "--resource-group", group)
    if not gateways:
        return
    work = directory / STAGES[EDGE_STAGE]
    saved = work / f"{EDGE_STAGE}.tfplan"
    if digest(saved) != read(started)["sha256"]:
        raise ValueError("orphan WAF recovery refuses an unreviewed plan")
    plan = terraform_json(work, "show", "-json", saved.name)
    review(plan, EDGE_STAGE, manifest, read(directory / f"{EDGE_STAGE}.inputs.json"))
    group_row = az(manifest, "group", "show", "--name", group)
    if group_row["id"].lower() != scope.lower() or group_row["tags"] != run_tags(manifest):
        raise ValueError("orphan WAF recovery refuses a different resource group")
    subnet_id = (scope + f"/providers/Microsoft.Network/virtualNetworks/{run}-network/subnets/employee-edge").lower()
    requested = False
    for attempt in range(attempts):
        if not gateways:
            return
        if len(gateways) != 1:
            raise ValueError("orphan WAF recovery refuses multiple gateways")
        row, = gateways
        frontend, = row["frontendIPConfigurations"]
        gateway_ip, = row["gatewayIPConfigurations"]
        if (row["id"].lower() != expected or row["tags"] != run_tags(manifest)
                or row["sku"]["tier"] != "WAF_v2" or row["sku"].get("capacity") != 1
                or frontend.get("publicIPAddress") or gateway_ip["subnet"]["id"].lower() != subnet_id):
            raise ValueError("orphan WAF recovery refuses a gateway outside the private lab binding")
        if not requested and row["provisioningState"] in {"Succeeded", "Failed", "Canceled"}:
            command("az", "network", "application-gateway", "delete", "--subscription", manifest["subscription_id"],
                    "--resource-group", group, "--name", name, "--no-wait", "--only-show-errors", "--output", "none")
            requested = True
        if attempt + 1 < attempts:
            pause(20)
            gateways = az(manifest, "network", "application-gateway", "list", "--resource-group", group)
    raise ValueError("the unrecorded WAF did not finish deleting in the scoped recovery window")


def absent_subject_bindings(state, identity_ids, subjects, graph):
    if any(graph("GET", f"/users/{subject}", absent_ok=True) is not None for subject in sorted(subjects)):
        raise ValueError("early-retirement recovery requires both disposable users to be absent")
    grants_by_client = {}
    absent = []
    for address, resource in state.items():
        values = resource["values"]
        if resource["type"] == "azuread_service_principal_delegated_permission_grant":
            client = guid(values["service_principal_object_id"])
            destination = guid(values["resource_service_principal_object_id"])
            grant_id = values["id"].removeprefix("/oauth2PermissionGrants/")
            if (guid(values["user_object_id"]) not in subjects
                    or not {client, destination} <= identity_ids["principals"]
                    or values["id"] == grant_id or not re.fullmatch(r"[A-Za-z0-9_-]{20,180}", grant_id)):
                raise ValueError("early-retirement recovery refuses an unbound delegated grant")
            if client not in grants_by_client:
                inventory = graph("GET", f"/servicePrincipals/{client}/oauth2PermissionGrants")
                if inventory.get("@odata.nextLink") or not isinstance(inventory.get("value"), list):
                    raise ValueError("early-retirement recovery requires complete grant inventory")
                grants_by_client[client] = {row["id"] for row in inventory["value"]}
            if grant_id not in grants_by_client[client]:
                absent.append(address)
        elif resource["type"] == "azuread_app_role_assignment":
            principal = guid(values["principal_object_id"])
            destination = guid(values["resource_object_id"])
            assignment_path = values["id"]
            if (principal not in subjects or destination not in identity_ids["principals"]
                    or not re.fullmatch(rf"/servicePrincipals/{destination}/appRoleAssignedTo/[A-Za-z0-9_-]{{20,180}}",
                                        assignment_path, re.I)):
                raise ValueError("early-retirement recovery refuses an unbound app role assignment")
            if graph("GET", assignment_path, absent_ok=True) is None:
                absent.append(address)
    return sorted(absent)


def prune_absent_subject_bindings(directory, manifest, work, variables, identity_ids):
    from azure.identity import AzureCliCredential
    from protected_subjects import graph_request

    fixture = read(variables)["subjects"]
    recorded = read(directory / "subjects/identity-inputs.json")["subjects"]
    if set(fixture) != {"A", "B"} or fixture != recorded or len(set(fixture.values())) != 2:
        raise ValueError("early-retirement recovery requires the original two run subjects")
    with AzureCliCredential(tenant_id=manifest["tenant_id"], process_timeout=15) as credential:
        def graph(method, path, *, absent_ok=False):
            return graph_request(credential, method, path, absent_ok=absent_ok)
        addresses = absent_subject_bindings(terraform_state(work), identity_ids, {guid(value) for value in fixture.values()}, graph)
    if addresses:
        command("terraform", "state", "rm", *addresses, cwd=work)


def cleanup_network(directory, manifest):
    work = directory / STAGES["network-foundation"]
    active = terraform_state(work)
    recover_unrecorded_employee_gateway(directory, manifest, active)
    identity = terraform_state(directory / STAGES[EDGE_IDENTITY_STAGE])
    identity_ids = cleanup_identity_scope(manifest, identity, active, gateway_suffix="-network-gateway")
    completed = []
    for root, stage in ((EDGE_TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE), (EDGE_IDENTITY_STAGE, "identity")):
        applied_root = directory / STAGES[root]
        if not terraform_state(applied_root):
            continue
        variables = directory / f"{root}.inputs.json"
        filename = f"cleanup-{root}.tfplan"
        subject_retirement = directory / "subjects/cleanup.json"
        destroy_flags = ("-destroy",)
        if stage == "identity" and subject_retirement.is_file():
            receipt = read(subject_retirement)
            if (receipt.get("run") != manifest["run"] or receipt.get("active_subjects_remaining") != 0
                    or receipt.get("local_credential_files_removed") is not True):
                raise ValueError("identity cleanup refuses a mismatched or incomplete subject retirement")
            prune_absent_subject_bindings(directory, manifest, applied_root, variables, identity_ids)
            destroy_flags += ("-refresh=false",)
        command("terraform", "plan", "-input=false", f"-var-file={variables}", *destroy_flags,
                f"-out={filename}", cwd=applied_root)
        options = {"transport": read(variables)} if stage == EDGE_TRANSPORT_STAGE else {}
        rows = review_removal(terraform_json(applied_root, "show", "-json", filename),
                              manifest, stage, identity_ids, **options)
        if rows:
            command("terraform", "apply", "-input=false", filename, cwd=applied_root, timeout=1800)
        if terraform_state(applied_root):
            raise ValueError(f"managed {root} resources remain after teardown")
        completed.append(stage)
    settling = set()
    if cleanup_network_auxiliary(directory, manifest, EDGE_CLIENT_STAGE, EDGE_CLIENT_CREATES, settling):
        completed.append(EDGE_CLIENT_STAGE)
    destroy_plan = work / "cleanup-network.tfplan"
    if active:
        stages = [stage for stage in (*NETWORK_STAGES, EDGE_STAGE, EDGE_RUNTIME_STAGE)
                  if (directory / f"{stage}.inputs.json").exists()]
        variables = directory / f"{stages[-1]}.inputs.json"
        command("terraform", "plan", "-input=false", f"-var-file={variables}", "-destroy",
                f"-out={destroy_plan.name}", cwd=work)

    if destroy_plan.is_file():
        plan = terraform_json(work, "show", "-json", destroy_plan.name)
        allowed = set().union(*(addresses for _, _, addresses in NETWORK_STAGES.values()))
        allowed |= EDGE_FOUNDATION_CREATES | EDGE_STAGE_CREATES | EDGE_RUNTIME_CREATES
        scope = rg_scope(manifest).lower() + "/providers/"
        for item in managed_rows(plan, "delete"):
            resource_id = item["change"]["before"]["id"].lower()
            if item["address"] not in allowed or not resource_id.startswith(scope):
                raise ValueError("network cleanup refuses a resource outside the reviewed lab scope")
            settling.add(resource_id)

    if active:
        command("terraform", "apply", "-input=false", destroy_plan.name, cwd=work, timeout=1800)
        if terraform_state(work):
            raise ValueError("managed network resources remain after teardown")

    if (directory / f"{EDGE_RUNTIME_STAGE}.started.json").is_file():
        check_stream_managed_group_absent(manifest, attempts=36)
    if cleanup_network_auxiliary(directory, manifest, EDGE_SUPPORT_STAGE, EDGE_SUPPORT_CREATES, settling):
        completed.append(EDGE_SUPPORT_STAGE)
    from scenario import cleanup as budget_cleanup
    result = budget_cleanup(directory / "infra/lab/bootstrap", directory, manifest,
                            settling_ids=settling, settling_attempts=36)
    result["workload_stages_deleted"] = completed + (["network"] if active else [])
    return result


def recover_unrecorded_developer(directory, manifest, stage, state, *, pause=time.sleep, attempts=105):
    """Remove an empty Developer service created during an interrupted apply."""
    started = directory / f"{stage}.started.json"
    published = directory / "publish-gateway.started.json"
    if (stage not in {"gateway", FOUNDATION_STAGE} or not started.exists() or published.exists()
            or (directory / f"{stage}.applied.json").exists()
            or "azurerm_api_management.lab" in state or not group_exists(manifest)):
        return False

    group = "rg-" + manifest["run"]
    name = manifest["run"] + "-apim"
    expected_id = f"{rg_scope(manifest)}/providers/Microsoft.ApiManagement/service/{name}".lower()
    services = az(manifest, "apim", "list", "--resource-group", group)
    if not services:
        return False
    work = directory / STAGES[stage]
    planfile = work / f"{stage}.tfplan"
    if digest(planfile) != read(started)["sha256"]:
        raise ValueError("orphan gateway recovery refuses an unreviewed saved plan")
    parameters = read(directory / f"{stage}.inputs.json")
    reviewed = terraform_json(work, "show", "-json", planfile.name)
    review(reviewed, stage, manifest, parameters)
    rows = [row for row in reviewed["resource_changes"] if row["address"] == "azurerm_api_management.lab"]
    if len(rows) != 1 or rows[0]["change"]["actions"] != ["create"]:
        raise ValueError("orphan gateway was not created by the saved plan")
    footprint = rows[0]["change"]["after"]
    if footprint["sku_name"] != "Developer_1" or footprint["name"] != name:
        raise ValueError("orphan recovery only handles the reviewed single-unit Developer gateway")
    group_scope = az(manifest, "group", "show", "--name", group)
    if group_scope["id"].lower() != rg_scope(manifest).lower() or group_scope["tags"] != run_tags(manifest):
        raise ValueError("orphan recovery refuses a resource group outside the run")

    deletion_requested = False
    for attempt in range(attempts):
        if not services:
            return True
        if (len(services) != 1 or services[0]["id"].lower() != expected_id
                or services[0]["tags"] != run_tags(manifest)
                or services[0]["sku"] != {"name": "Developer", "capacity": 1}):
            raise ValueError("orphan recovery refuses a gateway outside the reviewed run")
        state_name = services[0]["provisioningState"]
        if not deletion_requested and state_name in {"Succeeded", "Failed", "Canceled"}:
            if az(manifest, "apim", "api", "list", "--resource-group", group, "--service-name", name):
                raise ValueError("orphan gateway recovery refuses a published API")
            command("az", "apim", "delete", "--subscription", manifest["subscription_id"],
                    "--resource-group", group, "--name", name, "--yes", "--no-wait",
                    "--only-show-errors", "--output", "none")
            deletion_requested = True
        if attempt + 1 < attempts:
            pause(20)
            services = az(manifest, "apim", "list", "--resource-group", group)
    raise ValueError("unrecorded Developer gateway did not finish deleting within the recovery window")


def cleanup_identity_scope(manifest, identity, gateway, *, federation=False, actors=(), gateway_suffix="-gateway"):
    identity_ids = {"apps": set(), "objects": set(), "principals": set(), "gateway": set(), "actors": set(),
                    "app_only_objects": set()}
    identity_ids["actors"] = set(actors)
    for item in identity.values():
        if item["type"] == "azuread_application":
            values = item["values"]
            if values["display_name"] not in application_names(manifest, federation=federation):
                raise ValueError("identity state contains an application outside this run")
            identity_ids["apps"].add(values["client_id"])
            identity_ids["objects"].add(values["id"])
            if not federation and values["display_name"] == manifest["run"] + "-app-only":
                identity_ids["app_only_objects"].add(values["id"])
    for item in identity.values():
        if item["type"] == "azuread_service_principal" and item["values"]["client_id"] in identity_ids["apps"]:
            identity_ids["principals"].add(item["values"]["object_id"])
    for item in gateway.values():
        if item["type"] == "azurerm_user_assigned_identity":
            if item["values"]["id"].lower() != (rg_scope(manifest) + "/providers/Microsoft.ManagedIdentity/userAssignedIdentities/" + manifest["run"] + gateway_suffix).lower():
                raise ValueError("gateway identity state refers to a different resource")
            identity_ids["gateway"].add(item["values"]["principal_id"])

    return identity_ids


def cleanup_stages(directory, manifest):
    verify_account(manifest, az(manifest, "account", "show"))
    if any((directory / f"{stage}.inputs.json").is_file() for stage in ("network-foundation", EDGE_IDENTITY_STAGE, EDGE_SUPPORT_STAGE)):
        return cleanup_network(directory, manifest)
    federation = (directory / "federation-identity.inputs.json").is_file()
    prefix = "federation-" if federation else ""
    identity_stage, gateway_stage, runtime_stage = [prefix + stage for stage in ("identity", "gateway", "runtime")]
    if (directory / f"{FOUNDATION_STAGE}.inputs.json").is_file():
        gateway_stage = FOUNDATION_STAGE
    identity = terraform_state(directory / STAGES[identity_stage])
    gateway = terraform_state(directory / STAGES[gateway_stage])
    if recover_unrecorded_developer(directory, manifest, gateway_stage, gateway):
        gateway = terraform_state(directory / STAGES[gateway_stage])
    actors = read(directory / "federation-identity.inputs.json")["actors"].values() if federation else ()
    identity_ids = cleanup_identity_scope(manifest, identity, gateway, federation=federation, actors=actors)

    stages = [(TRANSPORT_STAGE, TRANSPORT_STAGE), ("catalog-free", "catalog-free"), ("sentinel-fixture", "sentinel-fixture"),
              (gateway_stage, "detach"), (runtime_stage, "runtime"), (gateway_stage, "gateway"),
              (identity_stage, "identity")]
    completed = []
    for root, stage in stages:
        work = directory / STAGES[root]
        active = terraform_state(work)
        if not active:
            continue
        if stage == "detach" and not any(item["type"] == "azapi_resource" for item in active.values()):
            continue
        variables = directory / f"{root}.inputs.json"
        if stage == "runtime" and (directory / f"{prefix}publish-runtime.inputs.json").exists():
            variables = directory / f"{prefix}publish-runtime.inputs.json"
        if stage == "identity" and federation and (directory / "federation-callbacks.inputs.json").exists():
            variables = directory / "federation-callbacks.inputs.json"
        flags = () if stage == "detach" else ("-destroy",)
        filename = f"cleanup-{stage}.tfplan"
        command("terraform", "plan", "-input=false", f"-var-file={variables}",
                f"-out={filename}", *flags, cwd=work)
        cleanup_options = {"transport": read(variables)} if stage == TRANSPORT_STAGE else {}
        rows = review_removal(terraform_json(work, "show", "-json", filename), manifest, stage, identity_ids,
                              federation=federation, **cleanup_options)
        if rows:
            command("terraform", "apply", "-input=false", filename, cwd=work, timeout=1800)
        if stage != "detach" and terraform_state(work):
            raise ValueError(f"managed {stage} resources remain after teardown")
        completed.append(stage)

    from scenario import cleanup as budget_cleanup
    settling_ids = {sentinel_fixture.scope(manifest).lower()} if (directory / "sentinel-fixture.started.json").exists() else set()
    if group_exists(manifest):
        settling_ids.update(cleanup_generated_action_group(directory, manifest, gateway_stage))
    result = budget_cleanup(directory / "infra/lab/bootstrap", directory, manifest,
                            settling_ids=settling_ids, settling_attempts=36)
    result["workload_stages_deleted"] = completed
    return result

def stage_cleanup_receipt(directory, result=None):
    """Pin scoped cleanup before the stage subprocess hands its result to the caller."""
    marker = directory / "stage-cleanup.json"
    binding = bounded_file(directory / "binding.json", 2 * 1024 * 1024, private=True)
    foundation = bounded_file(directory / "cleanup.json", 2 * 1024 * 1024, private=True)
    scope = {"run": directory.name, "binding_sha256": sha256(binding).hexdigest(),
             "foundation_sha256": sha256(foundation).hexdigest()}
    saved_foundation = unique_json(foundation)
    if any(saved_foundation.get(key) is not True for key in ("group_absent", "state_empty")):
        raise ValueError("foundation cleanup did not verify group absence and empty state")
    create = result is not None and not (marker.exists() or marker.is_symlink())
    if create:
        if any(result.get(key) is not True for key in ("group_absent", "state_empty")):
            raise ValueError("scoped cleanup did not verify group absence and empty state")
        saved = scope | {"verified_utc": result["utc"], "workload_stages_deleted": result["workload_stages_deleted"]}
    else:
        saved = unique_json(bounded_file(marker, 2 * 1024 * 1024, private=True))
    stages = saved["workload_stages_deleted"]
    allowed = {"catalog-free", "sentinel-fixture", "detach", "runtime", "gateway", "identity", "network", TRANSPORT_STAGE, EDGE_TRANSPORT_STAGE, EDGE_SUPPORT_STAGE, EDGE_CLIENT_STAGE}
    if (any(saved[key] != value for key, value in scope.items())
            or not lab_cost.timestamp(saved_foundation["utc"]) <= lab_cost.timestamp(saved["verified_utc"]) <= utc()
            or not isinstance(stages, list) or len(stages) != len(set(stages)) or bool(set(stages) - allowed)):
        raise ValueError("scoped teardown receipt differs from the bound run or foundation")
    if create:
        checkpoint_once(marker, saved)
    return {"group_absent": True, "state_empty": True, "utc": saved_foundation["utc"],
            "workload_stages_deleted": stages, "scoped_verified_utc": saved["verified_utc"],
            "scoped_receipt_sha256": digest(marker)}


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["bind-cost", "release-unused-cost", "plan", "apply", "cleanup"])
    parser.add_argument("--run", required=True)
    parser.add_argument("--stage", choices=STAGES)
    parser.add_argument("--estimate", type=Path)
    parser.add_argument("--profile", choices=[*PROTECTED_PROFILES, NETWORK_PROFILE, EDGE_PROFILE],
                        default="apim-developer-mcp")
    parser.add_argument("--ceiling-usd", help="reviewed estimate limit for this individual deployment")
    parser.add_argument("--inputs", type=Path)
    parser.add_argument("--plan-sha256")
    args = parser.parse_args()
    if not re.fullmatch(r"eg-[0-9a-f]{12}", args.run):
        parser.error("invalid run alias")
    if provider_override():
        parser.error("unset alternate Terraform and Azure provider configuration")
    directory = RUNS / args.run
    try:
        if args.action == "bind-cost" and (args.estimate is None or args.ceiling_usd is None):
            raise ValueError("--estimate and a reviewed per-run --ceiling-usd are required")
        if args.action in ("plan", "apply") and not args.stage:
            raise ValueError("--stage is required")
        if args.action == "apply" and not args.plan_sha256:
            raise ValueError("--plan-sha256 is required")
        with run_lock(directory):
            manifest = read(directory / "binding.json")
            if (manifest["run"] != args.run
                    or (args.action not in {"cleanup", "release-unused-cost"} and (directory / "cleanup.json").exists())):
                raise ValueError("missing active budget foundation")
            if args.action == "bind-cost":
                bind_cost(directory, manifest, args.estimate, args.ceiling_usd, args.profile)
                result = {"cost_binding_created": True}
            elif args.action == "cleanup":
                result = stage_cleanup_receipt(directory, cleanup_stages(directory, manifest))
            elif args.action == "release-unused-cost":
                federation_boundary(manifest)
                result = release_unused_cost(directory, manifest)
            else:
                profile = None
                if args.stage == "catalog-free" or (
                    args.stage == EDGE_IDENTITY_STAGE and not (directory / "cost-binding.json").exists()
                ):
                    amount = 0
                elif args.stage == "sentinel-fixture":
                    amount = sentinel_fixture.cost_check(directory, manifest)
                else:
                    profile = "apim-developer-mcp"
                    if args.stage in NETWORK_LAB_STAGES:
                        profile = network_profile_for_stage(directory, args.stage)
                    elif args.stage in PROTECTED_WORKLOAD_STAGES:
                        profile = protected_profile(directory)
                    amount = cost_check(directory, manifest, profile)
                cloud_preflight(manifest)
                if (args.stage in NETWORK_LAB_STAGES) and profile == EDGE_PROFILE:
                    federation_boundary(manifest)
                    edge_feature_preflight(manifest)
                if args.stage in {EDGE_RUNTIME_STAGE, EDGE_TRANSPORT_STAGE}:
                    verify_stream_runtime_reservation(directory)
                if args.stage == EDGE_RUNTIME_STAGE:
                    check_stream_managed_group_absent(manifest)
                if args.action == "plan":
                    result = plan_stage(directory, manifest, args.stage, read(args.inputs) if args.inputs else {})
                else:
                    result = apply_stage(directory, manifest, args.stage, args.plan_sha256)
                result["estimated_usd"] = str(amount)
            print(json.dumps(result))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, ArithmeticError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Protected stage stopped: {error}. Inspect the private run state before retrying.\n")


if __name__ == "__main__":
    main()
