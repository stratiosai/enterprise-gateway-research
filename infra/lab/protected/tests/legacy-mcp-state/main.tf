
terraform {
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}
locals {
  gateway = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiManagement/service/eg-123456789abc-apim"
  properties = {
    type                 = "mcp"
    protocols            = ["https"]
    backendId            = "catalog"
    subscriptionRequired = false
    mcpProperties        = { endpoints = { mcp = { uriTemplate = "/mcp" } } }
  }
}
resource "azapi_resource" "catalog" {
  count                     = 1
  type                      = "Microsoft.ApiManagement/service/apis@2025-09-01-preview"
  parent_id                 = local.gateway
  name                      = "catalog"
  schema_validation_enabled = false
  body                      = { properties = merge(local.properties, { path = "catalog", displayName = "Disposable protected catalog" }) }
}
resource "azapi_resource" "agent365_control" {
  count                     = 1
  type                      = "Microsoft.ApiManagement/service/apis@2025-09-01-preview"
  parent_id                 = local.gateway
  name                      = "agent365-control"
  schema_validation_enabled = false
  body                      = { properties = merge(local.properties, { path = "agent365-control", displayName = "Disposable Agent 365 unrelated-route control" }) }
}

output "catalog_id" {
  value = azapi_resource.catalog[0].id
}

output "agent365_control_id" {
  value = azapi_resource.agent365_control[0].id
}
