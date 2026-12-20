terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.53.0, < 5.0.0"
    }
  }
}

variable "workspace_id" {
  description = "Existing approved regional Log Analytics workspace ARM ID."
  type        = string
}

variable "targets" {
  description = "Owner-reviewed missing categories for distinct existing Azure resources."
  type = map(object({
    resource_id = string
    name        = string
    mode        = string
    categories  = set(string)
  }))

  validation {
    condition = (
      length(distinct([for target in var.targets : lower(target.resource_id)])) == length(var.targets) &&
      alltrue([for target in var.targets :
        contains(["Dedicated", "AzureDiagnostics"], target.mode) &&
        length(target.categories) > 0
      ])
    )
    error_message = "Each existing target may appear once, with an explicit destination mode and categories."
  }
}

locals {
  approved_categories = toset([
    "GatewayLogs",
    "ApplicationGatewayAccessLog", "ApplicationGatewayFirewallLog",
    "AZFWApplicationRule", "AZFWNetworkRule", "AZFWDnsQuery",
    "ContainerAppConsoleLogs", "ContainerAppSystemLogs",
    "AuditEvent", "Audit", "AzureOpenAIRequestUsage", "StorageRead", "StorageWrite", "StorageDelete",
  ])
}

data "azurerm_monitor_diagnostic_categories" "target" {
  for_each    = var.targets
  resource_id = each.value.resource_id
}

resource "azurerm_monitor_diagnostic_setting" "regional" {
  for_each = var.targets

  name                           = each.value.name
  target_resource_id             = each.value.resource_id
  log_analytics_workspace_id     = var.workspace_id
  log_analytics_destination_type = each.value.mode

  dynamic "enabled_log" {
    for_each = each.value.categories
    content {
      category = enabled_log.value
    }
  }

  lifecycle {
    precondition {
      condition = length(setsubtract(
        each.value.categories,
        setintersection(local.approved_categories, toset(data.azurerm_monitor_diagnostic_categories.target[each.key].log_category_types)),
      )) == 0
      error_message = "Every log category must be both reviewed for this module and advertised by the target."
    }
  }
}
