terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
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

variable "catalog_id" {
  type = string

  validation {
    condition     = can(regex("(?i)^/subscriptions/[a-f0-9-]{36}/resourceGroups/[a-z0-9_.()-]{1,90}/providers/Microsoft\\.ApiCenter/services/[a-z0-9-]{3,90}$", var.catalog_id))
    error_message = "Supply the full ARM ID of an existing API Center."
  }
}

variable "apim_service_id" {
  type = string

  validation {
    condition     = can(regex("(?i)^/subscriptions/[a-f0-9-]{36}/resourceGroups/[a-z0-9_.()-]{1,90}/providers/Microsoft\\.ApiManagement/service/[a-z0-9-]{1,50}$", var.apim_service_id))
    error_message = "Grant the role at the exact APIM service scope."
  }
}

variable "existing_assignment_name" {
  description = "The Azure role assignment GUID when importing an existing grant."
  type        = string
  default     = null

  validation {
    condition     = var.existing_assignment_name == null ? true : can(regex("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", var.existing_assignment_name))
    error_message = "An existing assignment name must be its GUID."
  }
}

data "azurerm_client_config" "source" {}

data "azapi_resource" "catalog" {
  type                   = "Microsoft.ApiCenter/services@2024-03-01"
  resource_id            = var.catalog_id
  response_export_values = ["identity.type", "identity.principalId", "identity.tenantId"]
}

locals {
  source_subscription = split("/", lower(var.apim_service_id))[2]
  role_definition_id  = "/subscriptions/${local.source_subscription}/providers/Microsoft.Authorization/roleDefinitions/71522526-b88f-4d52-b57f-d31fc3546d0d"
  identity            = try(data.azapi_resource.catalog.output.identity, {})
  principal_id        = try(local.identity.principalId, "")
}

resource "azurerm_role_assignment" "catalog_reader" {
  scope              = var.apim_service_id
  role_definition_id = local.role_definition_id
  principal_id       = local.principal_id
  principal_type     = "ServicePrincipal"
  name               = coalesce(var.existing_assignment_name, uuidv5("url", "${lower(var.apim_service_id)}/${lower(local.principal_id)}/${lower(local.role_definition_id)}"))

  lifecycle {
    precondition {
      condition = (
        lower(data.azurerm_client_config.source.subscription_id) == local.source_subscription &&
        lower(data.azurerm_client_config.source.tenant_id) == lower(var.tenant_id)
      )
      error_message = "The grant provider must use the APIM source subscription and approved Entra tenant."
    }
    precondition {
      condition = try(
        lower(local.identity.tenantId) == lower(var.tenant_id) &&
        contains([for item in split(",", local.identity.type) : trimspace(item)], "SystemAssigned") &&
        can(regex("(?i)^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", local.principal_id)) &&
        local.principal_id != "00000000-0000-0000-0000-000000000000",
        false,
      )
      error_message = "The API Center needs its own system-assigned identity in the approved Entra tenant."
    }
  }
}

output "assignment_id" {
  value = azurerm_role_assignment.catalog_reader.id
}
