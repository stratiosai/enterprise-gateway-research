terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "service_id" {
  type = string

  validation {
    condition     = can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[a-z0-9_.()-]+/providers/Microsoft\\.ApiManagement/service/[a-z0-9-]+$", var.service_id))
    error_message = "Supply the full ARM ID of the existing APIM service."
  }
}

variable "workspaces" {
  description = "Exactly two approved, empty team workspace names and display names."
  type        = map(string)

  validation {
    condition = length(var.workspaces) == 2 && alltrue([
      for name, display in var.workspaces :
      can(regex("^[a-z][a-z0-9-]{1,58}[a-z0-9]$", name)) &&
      can(regex("^[A-Za-z0-9][A-Za-z0-9 -]{1,59}$", display))
    ])
    error_message = "Supply two distinct lower-case workspace names and plain display names."
  }
}

data "azapi_resource" "service" {
  type                   = "Microsoft.ApiManagement/service@2024-05-01"
  resource_id            = var.service_id
  response_export_values = ["sku.name"]
}

resource "azapi_resource" "workspace" {
  for_each  = var.workspaces
  type      = "Microsoft.ApiManagement/service/workspaces@2024-05-01"
  name      = each.key
  parent_id = var.service_id

  body = {
    properties = {
      displayName = each.value
      description = "Platform-owned isolation pilot"
    }
  }

  lifecycle {
    precondition {
      condition     = try(data.azapi_resource.service.output.sku.name == "PremiumV2", false)
      error_message = "This pilot requires an existing Premium v2 APIM service. The module cannot upgrade a service."
    }
  }
}

output "workspace_ids" {
  value = { for name, workspace in azapi_resource.workspace : name => workspace.id }
}
