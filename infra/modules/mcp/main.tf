terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "gateway_id" {
  type = string
}

variable "route" {
  type = object({
    name         = string
    path         = string
    display_name = string
    backend      = string
  })

  validation {
    condition = (
      can(regex("^[a-z][a-z0-9-]{0,62}$", var.route.name)) &&
      can(regex("^[a-z0-9_-]+(/[a-z0-9_-]+)*$", var.route.path)) &&
      trimspace(var.route.display_name) != "" &&
      can(regex("^[A-Za-z0-9_-]{1,80}$", var.route.backend))
    )
    error_message = "Use a named route, gateway-relative path, display name and existing APIM backend name."
  }
}

resource "azapi_resource" "route" {
  type                      = "Microsoft.ApiManagement/service/apis@2025-09-01-preview"
  name                      = var.route.name
  parent_id                 = var.gateway_id
  schema_validation_enabled = false

  body = {
    properties = {
      type                 = "mcp"
      path                 = var.route.path
      displayName          = var.route.display_name
      protocols            = ["https"]
      backendId            = var.route.backend
      subscriptionRequired = false
      # The preview ARM contract expects a dictionary of endpoints.
      mcpProperties = { endpoints = { mcp = { uriTemplate = "/mcp" } } }
    }
  }
}

output "name" {
  value = azapi_resource.route.name
}

output "properties" {
  value = azapi_resource.route.body.properties
}

output "id" {
  value = azapi_resource.route.id
}
