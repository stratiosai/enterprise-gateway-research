terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
    azuread = {
      source  = "hashicorp/azuread"
      version = "3.10.0"
    }
  }
}

variable "tenant_id" {
  type = string

  validation {
    condition     = can(regex("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", var.tenant_id))
    error_message = "Supply the approved Entra tenant ID."
  }
}

variable "center_id" {
  type = string

  validation {
    condition     = can(regex("(?i)^/subscriptions/[a-f0-9-]{36}/resourceGroups/[a-z0-9_.()-]{1,90}/providers/Microsoft\\.ApiCenter/services/[a-z0-9-]{3,90}$", var.center_id))
    error_message = "Supply the exact existing Azure API Center ARM ID."
  }
}

variable "owner_ids" {
  type = set(string)

  validation {
    condition = length(var.owner_ids) > 0 && alltrue([
      for value in var.owner_ids :
      can(regex("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", value)) &&
      value != "00000000-0000-0000-0000-000000000000"
    ])
    error_message = "Supply at least one approved app owner object ID."
  }
}

data "azapi_client_config" "current" {}

data "azuread_client_config" "current" {}

data "azapi_resource" "center" {
  type                   = "Microsoft.ApiCenter/services@2024-03-01"
  resource_id            = var.center_id
  response_export_values = ["location"]
}

locals {
  center_name   = split("/", lower(var.center_id))[8]
  location      = lower(replace(try(coalesce(data.azapi_resource.center.output.location, ""), ""), " ", ""))
  portal_origin = "https://${local.center_name}.portal.${local.location}.azure-apicenter.ms"
}

resource "azuread_application" "portal" {
  display_name     = "${local.center_name}-portal"
  sign_in_audience = "AzureADMyOrg"
  owners           = var.owner_ids

  single_page_application {
    redirect_uris = ["${local.portal_origin}/"]
  }

  lifecycle {
    precondition {
      condition = (
        lower(data.azuread_client_config.current.tenant_id) == lower(var.tenant_id) &&
        lower(data.azapi_client_config.current.tenant_id) == lower(var.tenant_id)
      )
      error_message = "The Azure and Entra provider contexts must use the approved tenant."
    }
    precondition {
      condition     = can(regex("^[a-z0-9]+$", local.location))
      error_message = "The API Center must return a valid Azure location for its exact portal origin."
    }
  }
}

resource "azuread_service_principal" "portal" {
  client_id = azuread_application.portal.client_id
  owners    = var.owner_ids
}

output "portal_origin" {
  value = local.portal_origin
}

output "portal_client_id" {
  value = azuread_application.portal.client_id
}
