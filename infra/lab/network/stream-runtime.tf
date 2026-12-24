variable "stream_runtime" {
  description = "Opt-in image publisher for the employee streaming runtime."
  type        = object({ image_publisher_id = string })
  default     = null
  validation {
    condition     = var.stream_runtime == null ? true : can(regex("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", var.stream_runtime.image_publisher_id))
    error_message = "Supply the object ID of the approved image publisher."
  }
}

locals {
  stream_runtime_enabled = var.stream_runtime != null
  stream_infra_group     = "rg-${var.run}-stream-infra"
}

resource "azurerm_subnet" "stream_runtime" {
  count                = local.stream_runtime_enabled ? 1 : 0
  name                 = "employee-stream-runtime"
  resource_group_name  = local.group.name
  virtual_network_name = azurerm_virtual_network.run.name
  address_prefixes     = [cidrsubnet(var.address_space, 3, 4)]

  delegation {
    name = "container-apps-workload-profiles"
    service_delegation {
      name    = "Microsoft.App/environments"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_container_app_environment" "stream_runtime" {
  count                              = local.stream_runtime_enabled ? 1 : 0
  name                               = "${var.run}-stream-apps"
  location                           = local.group.location
  resource_group_name                = local.group.name
  infrastructure_subnet_id           = "${azurerm_virtual_network.run.id}/subnets/${azurerm_subnet.stream_runtime[0].name}"
  infrastructure_resource_group_name = local.stream_infra_group
  internal_load_balancer_enabled     = true
  public_network_access              = "Disabled"
  logs_destination                   = "log-analytics"
  log_analytics_workspace_id         = try(var.employee_edge.workspace_id, null)
  tags                               = local.tags

  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }

  lifecycle {
    precondition {
      condition     = var.edge_perimeter && var.private_only && var.publish_probe && var.employee_edge != null && var.runner == null
      error_message = "Deploy the internal streaming runtime only after the private employee path is enabled."
    }
  }
}

resource "azurerm_private_dns_zone" "stream_runtime" {
  count               = local.stream_runtime_enabled ? 1 : 0
  name                = azurerm_container_app_environment.stream_runtime[0].default_domain
  resource_group_name = local.group.name
  tags                = local.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "stream_runtime" {
  count                 = local.stream_runtime_enabled ? 1 : 0
  name                  = "${var.run}-stream-runtime"
  resource_group_name   = local.group.name
  private_dns_zone_name = azurerm_private_dns_zone.stream_runtime[0].name
  virtual_network_id    = azurerm_virtual_network.run.id
  registration_enabled  = false
  tags                  = local.tags
}

resource "azurerm_private_dns_a_record" "stream_runtime" {
  count               = local.stream_runtime_enabled ? 1 : 0
  name                = "*"
  zone_name           = azurerm_private_dns_zone.stream_runtime[0].name
  resource_group_name = local.group.name
  ttl                 = 30
  records             = [azurerm_container_app_environment.stream_runtime[0].static_ip_address]
  tags                = local.tags
}

resource "azurerm_container_registry" "stream_runtime" {
  count                  = local.stream_runtime_enabled ? 1 : 0
  name                   = "eg${trimprefix(var.run, "eg-")}acr"
  resource_group_name    = local.group.name
  location               = local.group.location
  sku                    = "Basic"
  admin_enabled          = false
  anonymous_pull_enabled = false
  role_assignment_mode   = "LegacyRegistryPermissions"
  tags                   = local.tags
}

resource "azurerm_role_assignment" "stream_publisher" {
  count                = local.stream_runtime_enabled ? 1 : 0
  scope                = "${local.group.id}/providers/Microsoft.ContainerRegistry/registries/${azurerm_container_registry.stream_runtime[0].name}"
  role_definition_name = "AcrPush"
  principal_id         = try(var.stream_runtime.image_publisher_id, null)
}

output "employee_stream_runtime" {
  value = local.stream_runtime_enabled ? {
    environment_id                     = azurerm_container_app_environment.stream_runtime[0].id
    default_domain                     = azurerm_private_dns_zone.stream_runtime[0].name
    private_ip                         = azurerm_container_app_environment.stream_runtime[0].static_ip_address
    registry_id                        = azurerm_container_registry.stream_runtime[0].id
    registry                           = azurerm_container_registry.stream_runtime[0].login_server
    infrastructure_resource_group_name = local.stream_infra_group
    gateway_id                         = azapi_resource.gateway.id
    gateway_principal_id               = azurerm_user_assigned_identity.gateway.principal_id
    listener_host                      = try(var.employee_edge.hostname, null)
  } : null
}
