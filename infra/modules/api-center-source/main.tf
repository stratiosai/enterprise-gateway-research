terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "link" {
  type = object({
    catalog_id  = string
    apim_id     = string
    name        = string
    environment = string
    lifecycle   = string
  })

  validation {
    condition = (
      can(regex("(?i)^/subscriptions/[a-f0-9-]{36}/resourceGroups/[a-z0-9_.()-]{1,90}/providers/Microsoft\\.ApiCenter/services/[a-z0-9-]{3,90}$", var.link.catalog_id)) &&
      can(regex("(?i)^/subscriptions/[a-f0-9-]{36}/resourceGroups/[a-z0-9_.()-]{1,90}/providers/Microsoft\\.ApiManagement/service/[a-z0-9-]{1,50}$", var.link.apim_id)) &&
      can(regex("^[a-z][a-z0-9-]{2,62}$", var.link.name)) &&
      can(regex("^[a-z][a-z0-9-]{2,62}$", var.link.environment)) &&
      contains(["design", "development", "testing", "preview", "production"], var.link.lifecycle)
    )
    error_message = "Supply the exact existing API Center, APIM service and dedicated source environment."
  }
}

locals {
  workspace_id = "${var.link.catalog_id}/workspaces/default"
}

resource "azapi_resource" "source" {
  type      = "Microsoft.ApiCenter/services/workspaces/apiSources@2024-06-01-preview"
  parent_id = local.workspace_id
  name      = var.link.name

  create_headers = { "If-None-Match" = "*" }

  body = {
    properties = {
      azureApiManagementSource = { resourceId = var.link.apim_id }
      importSpecification      = "never"
      targetEnvironmentId      = "${local.workspace_id}/environments/${var.link.environment}"
      targetLifecycleStage     = var.link.lifecycle
    }
  }
}

output "source_id" {
  value = azapi_resource.source.id
}
