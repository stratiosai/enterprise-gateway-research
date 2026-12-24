terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "publication" {
  type = object({
    asset_id    = string
    name        = string
    endpoint    = string
    environment = string
    version     = string
    definition  = string
  })

  validation {
    condition = (
      can(regex("(?i)^/subscriptions/[a-f0-9-]{36}/resourceGroups/[a-z0-9_.()-]{1,90}/providers/Microsoft\\.ApiCenter/services/[a-z0-9-]{3,90}/workspaces/default/apis/[a-z0-9-]{3,90}$", var.publication.asset_id)) &&
      can(regex("^https://[a-z0-9.-]+(/[a-z0-9_-]+)+$", var.publication.endpoint)) &&
      !can(regex("(^https://|\\.)privatelink(\\.|/)|\\.(azure-api\\.net|azurecontainerapps\\.io)/", var.publication.endpoint)) &&
      alltrue([for id in [var.publication.name, var.publication.environment, var.publication.version, var.publication.definition] :
        can(regex("^[a-zA-Z0-9-]{3,90}$", id))
      ])
    )
    error_message = "Supply one reviewed consumer HTTPS URL and scoped API Center deployment identifiers."
  }
}

locals {
  asset_name = element(reverse(split("/", var.publication.asset_id)), 0)
}

resource "azapi_resource" "deployment" {
  type      = "Microsoft.ApiCenter/services/workspaces/apis/deployments@2024-03-01"
  name      = var.publication.name
  parent_id = var.publication.asset_id

  create_headers = { "If-None-Match" = "*" }

  body = {
    properties = {
      title         = substr(var.publication.name, 0, 50)
      state         = "active"
      environmentId = "/workspaces/default/environments/${var.publication.environment}"
      definitionId  = "/workspaces/default/apis/${local.asset_name}/versions/${var.publication.version}/definitions/${var.publication.definition}"
      server        = { runtimeUri = [var.publication.endpoint] }
    }
  }
}
