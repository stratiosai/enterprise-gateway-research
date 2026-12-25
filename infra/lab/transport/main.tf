terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
    }
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.0"
    }
  }
}

variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[a-f0-9]{12}$", var.run))
    error_message = "Use the reviewed disposable lab run alias."
  }
}
variable "tenant_id" { type = string }
variable "subscription_id" { type = string }
variable "expires_at" { type = string }
variable "gateway_principal_id" { type = string }
variable "transport" {
  description = "Immutable image and approved single-tenant Transport.Probe resource, client and workload role."
  type = object({
    image_digest    = string
    app_id          = string
    principal_id    = string
    gateway_role_id = string
    public_client   = string
  })
  validation {
    condition = can(regex("^sha256:[a-f0-9]{64}$", var.transport.image_digest)) && alltrue([
      for id in [var.transport.app_id, var.transport.principal_id, var.transport.gateway_role_id, var.transport.public_client] :
      can(regex("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", id))
    ]) && var.transport.app_id != var.transport.public_client
    error_message = "Bind an immutable image, a dedicated resource, a distinct public client and Gateway.Forward."
  }
}

provider "azurerm" {
  tenant_id                       = var.tenant_id
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  features {}
}
provider "azapi" {
  tenant_id                  = var.tenant_id
  subscription_id            = var.subscription_id
  skip_provider_registration = true
}
provider "azuread" {
  tenant_id = var.tenant_id
}

locals {
  private               = var.private_edge != null
  gateway_name          = local.private ? "${var.run}-network-apim" : "${var.run}-apim"
  gateway_identity_name = local.private ? "${var.run}-network-gateway" : "${var.run}-gateway"
  app_name              = "${var.run}-transport"
  tags                  = { purpose = "enterprise-gateway-disposable-lab", run = var.run, expires_at = var.expires_at }
  gateway_url           = "https://${local.gateway_name}.azure-api.net"
  consumer_url          = local.private ? "https://${var.private_edge.listener_host}" : local.gateway_url
  probe_url             = "${local.consumer_url}/transport/mcp"
  metadata_url          = "${local.consumer_url}/transport/oauth-protected-resource/mcp"
}

data "azurerm_resource_group" "run" {
  name = "rg-${var.run}"
  lifecycle {
    postcondition {
      condition     = alltrue([for key, expected in local.tags : lookup(self.tags, key, "") == expected])
      error_message = "Use the original budgeted resource group and lease."
    }
  }
}

data "azurerm_user_assigned_identity" "gateway" {
  name                = local.gateway_identity_name
  resource_group_name = data.azurerm_resource_group.run.name

  lifecycle {
    postcondition {
      condition     = self.principal_id == var.gateway_principal_id
      error_message = "The verified gateway principal must match the reviewed foundation output."
    }
  }
}

data "azapi_resource" "gateway" {
  type      = "Microsoft.ApiManagement/service@2024-05-01"
  name      = local.gateway_name
  parent_id = data.azurerm_resource_group.run.id
  response_export_values = [
    "tags", "sku.name", "properties.gatewayUrl", "properties.publicIPAddresses", "properties.virtualNetworkType",
    "properties.virtualNetworkConfiguration.subnetResourceId", "properties.publicNetworkAccess",
    "identity.userAssignedIdentities",
  ]

  lifecycle {
    postcondition {
      condition = try(
        alltrue([for key, expected in local.tags : lookup(self.output.tags, key, "") == expected]) &&
        trimsuffix(lower(self.output.properties.gatewayUrl), "/") == local.gateway_url &&
        (local.private ? (
          self.output.sku.name == "StandardV2" &&
          self.output.properties.publicNetworkAccess == "Disabled" &&
          self.output.properties.virtualNetworkType == "External" &&
          lower(self.output.properties.virtualNetworkConfiguration.subnetResourceId) == lower(var.private_edge.integration_id)
          ) : (
          self.output.sku.name == "Developer" && self.output.properties.virtualNetworkType == "None" &&
          length(self.output.properties.publicIPAddresses) > 0 &&
          alltrue([for ip in self.output.properties.publicIPAddresses : can(cidrnetmask("${ip}/32"))])
        )) &&
        contains([for id in keys(self.output.identity.userAssignedIdentities) : lower(id)],
        lower(data.azurerm_user_assigned_identity.gateway.id)), false
      )
      error_message = "Use the reviewed private Standard v2 gateway or the isolated Developer gateway and its run-owned identity."
    }
  }
}

data "azurerm_container_registry" "run" {
  name                = "eg${substr(var.run, 3, 12)}acr"
  resource_group_name = data.azurerm_resource_group.run.name
  lifecycle {
    postcondition {
      condition = self.sku == "Basic" && self.admin_enabled == false && alltrue([
        for key, expected in local.tags : lookup(self.tags, key, "") == expected
      ])
      error_message = "Use the lease-owned Basic registry with administrator access disabled."
    }
  }
}

data "azurerm_container_app_environment" "run" {
  name                = local.private ? "${var.run}-stream-apps" : "${var.run}-apps"
  resource_group_name = data.azurerm_resource_group.run.name
  lifecycle {
    postcondition {
      condition = self.location == data.azurerm_resource_group.run.location && alltrue([
        for key, expected in local.tags : lookup(self.tags, key, "") == expected
        ]) && (local.private ? (
        lower(self.id) == lower(var.private_edge.environment_id) &&
        self.default_domain == var.private_edge.environment_domain &&
        self.internal_load_balancer_enabled && self.public_network_access == "Disabled"
      ) : true)
      error_message = "Use the lease-owned Container Apps environment."
    }
  }
}

data "azuread_service_principal" "transport" {
  client_id = var.transport.app_id
  lifecycle {
    postcondition {
      condition = (
        self.object_id == var.transport.principal_id &&
        self.display_name == "${var.run}-transport" &&
        lookup(self.app_role_ids, "Gateway.Forward", "") == var.transport.gateway_role_id &&
        lookup(self.oauth2_permission_scope_ids, "Transport.Probe", "") != ""
      )
      error_message = "Use the run-owned transport service principal with Transport.Probe and the reviewed Gateway.Forward role."
    }
  }
}

resource "azuread_app_role_assignment" "gateway" {
  app_role_id         = var.transport.gateway_role_id
  principal_object_id = data.azurerm_user_assigned_identity.gateway.principal_id
  resource_object_id  = data.azuread_service_principal.transport.object_id
}

resource "azurerm_user_assigned_identity" "pull" {
  name                = local.app_name
  location            = data.azurerm_resource_group.run.location
  resource_group_name = data.azurerm_resource_group.run.name
  tags                = local.tags
}

resource "azurerm_role_assignment" "pull" {
  scope                            = data.azurerm_container_registry.run.id
  role_definition_name             = "AcrPull"
  principal_id                     = azurerm_user_assigned_identity.pull.principal_id
  skip_service_principal_aad_check = true
}

module "transport" {
  source             = "../runtime/service"
  name               = local.app_name
  group              = data.azurerm_resource_group.run.name
  environment_id     = data.azurerm_container_app_environment.run.id
  registry           = data.azurerm_container_registry.run.login_server
  identity           = azurerm_user_assigned_identity.pull.id
  digest             = var.transport.image_digest
  external_ingress   = true
  ingress_ipv4_allow = local.private ? [] : [for address in data.azapi_resource.gateway.output.properties.publicIPAddresses : "${address}/32"]
  factory            = "services.transport_mcp.app:from_environment()"
  tags               = local.tags
  environment = {
    LAB_TENANT_ID               = var.tenant_id
    TRANSPORT_APP_ID            = var.transport.app_id
    PUBLIC_CLIENT_ID            = var.transport.public_client
    GATEWAY_CLIENT_ID           = data.azurerm_user_assigned_identity.gateway.client_id
    GATEWAY_PRINCIPAL_ID        = data.azurerm_user_assigned_identity.gateway.principal_id
    TRANSPORT_RESOURCE_METADATA = local.metadata_url
  }
  depends_on = [azurerm_role_assignment.pull]
}

resource "azurerm_api_management_api" "transport" {
  name                  = "transport"
  resource_group_name   = data.azurerm_resource_group.run.name
  api_management_name   = local.gateway_name
  revision              = "1"
  display_name          = "Disposable MCP transport proof"
  path                  = "transport"
  protocols             = ["https"]
  subscription_required = false
  depends_on            = [data.azapi_resource.gateway]
}

resource "azurerm_api_management_api_operation" "invoke" {
  operation_id        = "invoke"
  api_name            = azurerm_api_management_api.transport.name
  api_management_name = local.gateway_name
  resource_group_name = data.azurerm_resource_group.run.name
  display_name        = "Invoke the synthetic MCP operation"
  method              = "POST"
  url_template        = "/mcp"
}

resource "azurerm_api_management_api_operation" "metadata" {
  operation_id        = "metadata"
  api_name            = azurerm_api_management_api.transport.name
  api_management_name = local.gateway_name
  resource_group_name = data.azurerm_resource_group.run.name
  display_name        = "Read protected resource metadata"
  method              = "GET"
  url_template        = "/oauth-protected-resource/mcp"
}

resource "azurerm_api_management_api_operation_policy" "invoke" {
  operation_id        = azurerm_api_management_api_operation.invoke.operation_id
  api_name            = azurerm_api_management_api.transport.name
  api_management_name = local.gateway_name
  resource_group_name = data.azurerm_resource_group.run.name
  xml_content = templatefile("${path.module}/invoke.xml.tftpl", {
    tenant_id         = var.tenant_id
    transport_app_id  = var.transport.app_id
    public_client     = var.transport.public_client
    gateway_client_id = data.azurerm_user_assigned_identity.gateway.client_id
    metadata_url      = local.metadata_url
    backend_url       = "https://${module.transport.fqdn}"
    caller_preflight  = local.private ? file("${path.module}/caller-preflight.xml") : ""
    origin_preflight = local.private ? templatefile("${path.module}/origin-preflight.xml.tftpl", {
      origin_health_url = "https://${module.transport.fqdn}/healthz"
    }) : ""
  })
  depends_on = [azuread_app_role_assignment.gateway]
}

resource "azurerm_api_management_api_operation_policy" "metadata" {
  operation_id        = azurerm_api_management_api_operation.metadata.operation_id
  api_name            = azurerm_api_management_api.transport.name
  api_management_name = local.gateway_name
  resource_group_name = data.azurerm_resource_group.run.name
  xml_content         = <<-XML
    <policies>
      <inbound>
        <return-response>
          <set-status code="200" reason="OK" />
          <set-header name="Content-Type" exists-action="override"><value>application/json</value></set-header>
          <set-body>${jsonencode({ resource = local.probe_url, authorization_servers = ["https://login.microsoftonline.com/${var.tenant_id}/v2.0"], scopes_supported = ["api://${var.transport.app_id}/Transport.Probe"], bearer_methods_supported = ["header"] })}</set-body>
        </return-response>
      </inbound>
      <backend /><outbound /><on-error />
    </policies>
  XML
}

output "transport" {
  value = {
    gateway_id = data.azapi_resource.gateway.id
    api_id     = azurerm_api_management_api.transport.id
    operation  = azurerm_api_management_api_operation.invoke.operation_id
    url        = local.probe_url
    metadata   = local.metadata_url
    runtime_id = module.transport.id
    origin     = "https://${module.transport.fqdn}"
  }
  precondition {
    condition     = local.private ? module.transport.fqdn == "${local.app_name}.${var.private_edge.environment_domain}" : true
    error_message = "The private transport app must use the verified internal environment's DNS name."
  }
}
