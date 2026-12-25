variable "edge_perimeter" {
  description = "Reserve the edge subnet and restrict both endpoint resources in the independently quoted edge profile."
  type        = bool
  default     = false
}

variable "employee_edge" {
  description = "References approved certificate and log resources without creating or changing those resources."
  type = object({
    hostname              = string
    certificate_secret_id = string
    identity_id           = string
    workspace_id          = string
  })
  default = null
}

locals {
  edge_cidr = cidrsubnet(var.address_space, 3, 3)
  edge_ip   = cidrhost(local.edge_cidr, -2)
}

resource "azurerm_monitor_diagnostic_setting" "employee_apim" {
  count                          = var.employee_edge == null ? 0 : 1
  name                           = "employee-stream-gateway"
  target_resource_id             = azapi_resource.gateway.id
  log_analytics_workspace_id     = try(var.employee_edge.workspace_id, null)
  log_analytics_destination_type = "Dedicated"

  enabled_log {
    category = "GatewayLogs"
  }
}

resource "azurerm_subnet" "edge" {
  count                = var.edge_perimeter ? 1 : 0
  name                 = "employee-edge"
  resource_group_name  = local.group.name
  virtual_network_name = azurerm_virtual_network.run.name
  address_prefixes     = [local.edge_cidr]
  service_endpoints    = ["Microsoft.KeyVault"]

  delegation {
    name = "application-gateway-network-isolation"
    service_delegation {
      name    = "Microsoft.Network/applicationGateways"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_network_security_group" "edge_endpoints" {
  count               = var.edge_perimeter ? 1 : 0
  name                = "${var.run}-edge-endpoints"
  location            = local.group.location
  resource_group_name = local.group.name
  tags                = local.tags

  security_rule {
    name                       = "allow-edge-and-apim-integration"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefixes    = [local.edge_cidr, one(azurerm_subnet.integration.address_prefixes)]
    destination_address_prefix = one(azurerm_subnet.endpoints.address_prefixes)
  }

  security_rule {
    name                       = "deny-other-endpoint-ingress"
    priority                   = 400
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = one(azurerm_subnet.endpoints.address_prefixes)
  }
}

resource "azurerm_subnet_network_security_group_association" "edge_endpoints" {
  count                     = var.edge_perimeter ? 1 : 0
  subnet_id                 = azurerm_subnet.endpoints.id
  network_security_group_id = azurerm_network_security_group.edge_endpoints[0].id
}

module "employee_edge" {
  source = "../../modules/edge"
  count  = var.employee_edge == null ? 0 : 1

  deployment = {
    name                = "${var.run}-employee"
    region              = local.group.location
    resource_group_name = local.group.name
    subnet_id           = one(azurerm_subnet.edge[*].id)
    frontend_ip         = local.edge_ip
    workspace_id        = var.employee_edge.workspace_id
    tags                = local.tags
  }

  listener = {
    hostname              = var.employee_edge.hostname
    identity_id           = var.employee_edge.identity_id
    certificate_secret_id = var.employee_edge.certificate_secret_id
  }

  apim            = { hostname = local.gateway_host }
  synthetic_block = true

  depends_on = [
    azurerm_subnet_network_security_group_association.edge_endpoints,
    data.azapi_resource.closed_gateway,
    data.azapi_resource.approved_endpoint,
  ]
}

output "employee_edge_proof" {
  value = var.employee_edge == null ? null : {
    application_gateway_id = module.employee_edge[0].application_gateway_id
    listener_host          = var.employee_edge.hostname
    listener_ip            = local.edge_ip
    gateway_host           = local.gateway_host
  }

  precondition {
    condition = var.employee_edge == null || (
      var.edge_perimeter && var.private_only && var.publish_probe && var.runner == null
    )
    error_message = "The employee edge requires a protected endpoint subnet, closed APIM, isolated probe and no direct-network client."
  }
}
