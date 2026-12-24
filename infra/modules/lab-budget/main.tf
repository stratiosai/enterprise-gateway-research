terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.57.0, < 5.0.0"
    }
  }
}

variable "resource_group_id" {
  type = string
  validation {
    condition     = can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/rg-eg-[0-9a-f]{12}$", var.resource_group_id))
    error_message = "Provide the ARM resource ID of the disposable gateway run group."
  }
}

variable "contact_email" {
  type      = string
  sensitive = true
  validation {
    condition     = can(regex("^[^@[:space:]]+@[^@[:space:]]+\\.[^@[:space:]]+$", var.contact_email)) && !endswith(lower(var.contact_email), ".invalid")
    error_message = "Provide a deliverable email address for Azure budget alerts."
  }
}

variable "month_start_utc" {
  type        = string
  description = "Persist the first day of the budget month in the run manifest."
  validation {
    condition     = can(regex("^[0-9]{4}-(0[1-9]|1[0-2])-01T00:00:00Z$", var.month_start_utc))
    error_message = "Use the first day of the current month at midnight UTC."
  }
}

variable "notification_thresholds_percent" {
  type    = list(number)
  default = [50, 75, 100, 125, 150]
  validation {
    condition     = var.notification_thresholds_percent == tolist([50, 75, 100, 125, 150])
    error_message = "Use the approved USD 50, 75, 100, 125 and 150 actual-spend levels."
  }
}

resource "azurerm_consumption_budget_resource_group" "run" {
  name              = "gateway-lab-100"
  resource_group_id = var.resource_group_id
  amount            = 100
  time_grain        = "Monthly"

  time_period {
    start_date = var.month_start_utc
    end_date   = timeadd(var.month_start_utc, "744h")
  }

  dynamic "notification" {
    for_each = toset(var.notification_thresholds_percent)
    content {
      enabled        = true
      threshold      = notification.value
      threshold_type = "Actual"
      operator       = "GreaterThanOrEqualTo"
      contact_emails = [var.contact_email]
    }
  }
}

output "budget_id" {
  value = azurerm_consumption_budget_resource_group.run.id
}
