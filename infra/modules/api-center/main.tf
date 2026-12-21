terraform {
  required_version = ">= 1.6.0"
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

variable "name" { type = string }
variable "location" { type = string }
variable "resource_group_id" {
  type = string
  validation {
    condition     = can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+$", var.resource_group_id))
    error_message = "Provide the exact approved resource group ARM ID."
  }
}
variable "tags" {
  type    = map(string)
  default = {}
}
variable "sku" {
  type    = string
  default = "Free"
  validation {
    condition     = contains(["Free", "Standard"], var.sku)
    error_message = "API Center must use the Free or explicitly selected Standard plan."
  }
}
variable "managed_identity" {
  type    = bool
  default = false
}
variable "metadata_schemas" {
  type = map(object({
    title  = string
    entity = optional(string, "api")
  }))
  default = {}
  validation {
    condition     = alltrue([for schema in var.metadata_schemas : contains(["api", "deployment", "environment"], schema.entity)])
    error_message = "Assign each metadata schema to an API, deployment or environment."
  }
}
variable "environments" {
  type = map(object({
    title       = string
    kind        = string
    description = optional(string, "")
  }))
  default = {}
  validation {
    condition     = alltrue([for environment in var.environments : contains(["development", "testing", "staging", "production"], environment.kind)])
    error_message = "Choose a supported API Center environment kind."
  }
}
variable "discovery_groups" {
  type        = map(string)
  description = "Approved Entra group object IDs keyed by stable team alias."
  default     = {}
  validation {
    condition = (
      length(distinct(values(var.discovery_groups))) == length(var.discovery_groups) &&
      alltrue([for id in var.discovery_groups : can(regex("(?i)^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", id))])
    )
    error_message = "Provide distinct Entra group object IDs."
  }
}

resource "azapi_resource" "catalog" {
  type                      = "Microsoft.ApiCenter/services@2024-03-01"
  parent_id                 = var.resource_group_id
  name                      = var.name
  location                  = var.location
  tags                      = var.tags
  schema_validation_enabled = false
  dynamic "identity" {
    for_each = var.managed_identity ? [true] : []
    content {
      type = "SystemAssigned"
    }
  }
  body = {
    sku        = { name = var.sku }
    properties = {}
  }
  response_export_values = ["sku.name"]

  lifecycle {
    postcondition {
      condition     = try(self.output.sku.name, "") == var.sku
      error_message = "The actual API Center plan differs from the reviewed plan."
    }
  }
}

locals {
  default_workspace = "${azapi_resource.catalog.id}/workspaces/default"
}

resource "azapi_resource" "metadata" {
  for_each  = var.metadata_schemas
  type      = "Microsoft.ApiCenter/services/metadataSchemas@2024-03-01"
  parent_id = azapi_resource.catalog.id
  name      = each.key
  body = {
    properties = {
      assignedTo = [{ entity = each.value.entity, required = false, deprecated = false }]
      schema     = jsonencode({ type = "string", title = each.value.title })
    }
  }
}

resource "azapi_resource" "environment" {
  for_each  = var.environments
  type      = "Microsoft.ApiCenter/services/workspaces/environments@2024-03-01"
  parent_id = local.default_workspace
  name      = each.key
  body = {
    properties = {
      title       = each.value.title
      kind        = each.value.kind
      description = each.value.description
    }
  }
}

resource "azurerm_role_assignment" "discovery" {
  for_each             = var.discovery_groups
  scope                = azapi_resource.catalog.id
  role_definition_name = "Azure API Center Data Reader"
  principal_id         = each.value
  principal_type       = "Group"
}

output "catalog" {
  value = {
    id   = azapi_resource.catalog.id
    plan = azapi_resource.catalog.output.sku.name
  }
}

output "workspace_id" {
  value = local.default_workspace
}

output "managed_identity_principal_id" {
  value     = one(azapi_resource.catalog.identity[*].principal_id)
  sensitive = true
}
