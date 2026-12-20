terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = ">= 2.0.1, < 3.0.0"
    }
  }
}

variable "workspace_id" {
  description = "Existing regional workspace owned by the state applying the retention change."
  type        = string

  validation {
    condition = can(regex(
      "^/subscriptions/[a-f0-9-]{36}/resourcegroups/[^/]+/providers/microsoft\\.operationalinsights/workspaces/[^/]+$",
      lower(var.workspace_id),
    ))
    error_message = "Provide an existing Log Analytics workspace ARM ID."
  }
}

variable "tables" {
  description = "Owner-approved retention for existing tables. Basic and Auxiliary accept total days only."
  type = map(object({
    plan           = string
    analytics_days = optional(number)
    total_days     = number
  }))

  validation {
    condition = alltrue([
      for name, table in var.tables :
      can(regex("^[A-Za-z][A-Za-z0-9_]{0,99}$", name)) &&
      contains(["Analytics", "Basic", "Auxiliary"], table.plan) &&
      floor(table.total_days) == table.total_days && table.total_days >= (table.plan == "Analytics" ? 4 : 30) &&
      table.total_days <= 4383 &&
      (table.plan == "Analytics" ? try(
        floor(table.analytics_days) == table.analytics_days && table.analytics_days >= 4 &&
        table.analytics_days <= 730 && table.analytics_days <= table.total_days, false
      ) : table.analytics_days == null)
    ])
    error_message = "Specify valid table names, the current table plan and approved retention. Use only total retention for Basic or Auxiliary."
  }
}

data "azapi_resource" "table" {
  for_each               = var.tables
  type                   = "Microsoft.OperationalInsights/workspaces/tables@2023-09-01"
  resource_id            = "${var.workspace_id}/tables/${each.key}"
  response_export_values = ["properties.plan", "properties.provisioningState"]
}

resource "azapi_update_resource" "retention" {
  for_each    = var.tables
  type        = "Microsoft.OperationalInsights/workspaces/tables@2023-09-01"
  resource_id = "${var.workspace_id}/tables/${each.key}"
  body = {
    properties = merge(
      { totalRetentionInDays = each.value.total_days },
      each.value.plan == "Analytics" ? { retentionInDays = each.value.analytics_days } : {},
    )
  }

  lifecycle {
    precondition {
      condition = (
        data.azapi_resource.table[each.key].output.properties.plan == each.value.plan &&
        data.azapi_resource.table[each.key].output.properties.provisioningState == "Succeeded"
      )
      error_message = "The existing table must be provisioned and use its approved table plan."
    }
  }
}
