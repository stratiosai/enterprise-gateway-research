terraform {
  required_version = ">= 1.6.0"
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

data "azurerm_resource_group" "run" {
  name = "rg-${var.run}"
  lifecycle {
    postcondition {
      condition = (
        self.tags["purpose"] == "enterprise-gateway-disposable-lab" &&
        self.tags["run"] == var.run && self.tags["expires_at"] == var.expires_at
      )
      error_message = "Use the disposable group for this run and lease."
    }
  }
}

locals {
  name = var.run
  tags = { purpose = "enterprise-gateway-disposable-lab", run = var.run, expires_at = var.expires_at }
}

resource "azurerm_user_assigned_identity" "gateway" {
  name                = "${local.name}-gateway"
  location            = data.azurerm_resource_group.run.location
  resource_group_name = data.azurerm_resource_group.run.name
  tags                = local.tags
}

data "azuread_service_principal" "catalog" {
  count     = var.catalog_app_id == null ? 0 : 1
  client_id = var.catalog_app_id

  lifecycle {
    postcondition {
      condition = (
        self.object_id == var.catalog_principal_id &&
        lookup(self.app_role_ids, "Gateway.Forward", "") == var.catalog_gateway_role_id
      )
      error_message = "Managed identity may only be granted the verified Catalog Gateway.Forward role."
    }
  }
}

resource "azuread_app_role_assignment" "forward" {
  count               = var.catalog_app_id == null ? 0 : 1
  app_role_id         = data.azuread_service_principal.catalog[0].app_role_ids["Gateway.Forward"]
  principal_object_id = azurerm_user_assigned_identity.gateway.principal_id
  resource_object_id  = data.azuread_service_principal.catalog[0].object_id
}

moved {
  from = azuread_app_role_assignment.forward
  to   = azuread_app_role_assignment.forward[0]
}

resource "azurerm_api_management" "lab" {
  name                = "${local.name}-apim"
  location            = data.azurerm_resource_group.run.location
  resource_group_name = data.azurerm_resource_group.run.name
  publisher_name      = "Disposable enterprise gateway lab"
  publisher_email     = var.publisher_email
  sku_name            = var.agent365_server_control ? "BasicV2_1" : "Developer_1"
  tags                = local.tags

  lifecycle {
    precondition {
      condition     = !var.agent365_server_control || (var.catalog_app_id != null && var.federation == null)
      error_message = "Basic v2 is reserved for the isolated protected Catalog and Agent 365 control routes."
    }
    precondition {
      condition = var.catalog_app_id == null ? alltrue([
        var.catalog_principal_id == null, var.catalog_gateway_role_id == null,
        var.public_client_id == null, var.catalog_origin == null, var.federation == null,
      ]) : alltrue([var.catalog_principal_id != null, var.catalog_gateway_role_id != null, var.public_client_id != null])
      error_message = "A route requires the complete Entra resource and client binding. An unbound foundation cannot publish a route."
    }
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.gateway.id]
  }
}

resource "azurerm_api_management_policy" "foundation" {
  api_management_id = azurerm_api_management.lab.id
  xml_content       = <<-XML
    <policies>
      <inbound><return-response><set-status code="403" reason="Forbidden" /></return-response></inbound>
      <backend><forward-request /></backend>
      <outbound />
      <on-error />
    </policies>
  XML
}

data "azapi_resource" "catalog" {
  count                  = var.catalog_origin == null ? 0 : 1
  type                   = "Microsoft.App/containerApps@2025-01-01"
  name                   = "${local.name}-catalog"
  parent_id              = data.azurerm_resource_group.run.id
  response_export_values = ["properties.configuration.ingress.fqdn", "tags"]
}

resource "azurerm_api_management_backend" "catalog" {
  count               = var.catalog_origin == null ? 0 : 1
  name                = "catalog"
  resource_group_name = data.azurerm_resource_group.run.name
  api_management_name = azurerm_api_management.lab.name
  protocol            = "http"
  url                 = var.catalog_origin
  lifecycle {
    precondition {
      condition = (
        var.catalog_origin == "https://${data.azapi_resource.catalog[0].output.properties.configuration.ingress.fqdn}" &&
        data.azapi_resource.catalog[0].output.tags.run == var.run
      )
      error_message = "Catalog origin must match the run-owned container app's ingress readback."
    }
  }
}

resource "azapi_resource" "catalog" {
  count                     = var.catalog_origin == null ? 0 : 1
  type                      = "Microsoft.ApiManagement/service/apis@2025-09-01-preview"
  name                      = "catalog"
  parent_id                 = azurerm_api_management.lab.id
  schema_validation_enabled = false
  body = {
    properties = {
      type                 = "mcp"
      path                 = "catalog"
      displayName          = "Disposable protected catalog"
      protocols            = ["https"]
      backendId            = azurerm_api_management_backend.catalog[0].name
      subscriptionRequired = false
      # The deployed ARM contract deserializes endpoints as a dictionary.
      mcpProperties = { endpoints = { mcp = { uriTemplate = "/mcp" } } }
    }
  }
  depends_on = [azurerm_api_management_policy.foundation]
}

locals {
  catalog_policy_revision = substr(sha256(jsonencode([
    filesha256("${path.module}/catalog-policy.xml.tftpl"),
    filesha256(local.mcp_lifecycle_template),
    local.mcp_lifecycle_events,
    var.hosted_client_id,
  ])), 0, 16)
}

resource "azurerm_api_management_api_policy" "catalog" {
  count               = var.catalog_origin == null ? 0 : 1
  api_name            = azapi_resource.catalog[0].name
  api_management_name = azurerm_api_management.lab.name
  resource_group_name = data.azurerm_resource_group.run.name
  xml_content = templatefile("${path.module}/catalog-policy.xml.tftpl", {
    tenant_id         = var.tenant_id
    catalog_app_id    = var.catalog_app_id
    public_client_id  = var.public_client_id
    hosted_client_id  = var.hosted_client_id
    gateway_client_id = azurerm_user_assigned_identity.gateway.client_id
    gateway_name      = azurerm_api_management.lab.name
    policy_revision   = local.catalog_policy_revision
    lifecycle         = local.mcp_lifecycle.catalog
  })
  depends_on = [azuread_app_role_assignment.forward]
}

output "catalog" {
  value = {
    endpoint             = var.catalog_origin == null ? null : "${trimsuffix(azurerm_api_management.lab.gateway_url, "/")}/catalog/mcp"
    gateway_id           = azurerm_api_management.lab.id
    gateway_client_id    = azurerm_user_assigned_identity.gateway.client_id
    gateway_principal_id = azurerm_user_assigned_identity.gateway.principal_id
    policy_revision      = var.catalog_origin == null ? null : local.catalog_policy_revision
  }
}
