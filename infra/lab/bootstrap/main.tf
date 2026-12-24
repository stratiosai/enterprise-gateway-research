terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
    }
  }
}

variable "subscription_id" { type = string }
variable "tenant_id" { type = string }
variable "region" { type = string }
variable "expires_at" { type = string }
variable "month_start_utc" { type = string }

variable "notification_amount_usd" {
  type = number
  validation {
    condition     = var.notification_amount_usd == 100
    error_message = "The disposable budget uses a USD 100 notification base."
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

variable "contact_email" {
  type      = string
  sensitive = true
}

variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Use a unique run alias beginning eg- followed by 12 lowercase hex digits."
  }
}

provider "azurerm" {
  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  resource_provider_registrations = "none"

  features {
    resource_group {
      prevent_deletion_if_contains_resources = true
    }
  }
}

resource "azurerm_resource_group" "run" {
  name     = "rg-${var.run}"
  location = var.region
  tags = {
    purpose    = "enterprise-gateway-disposable-lab"
    run        = var.run
    expires_at = var.expires_at
  }
}

module "budget" {
  source                          = "../../modules/lab-budget"
  resource_group_id               = azurerm_resource_group.run.id
  contact_email                   = var.contact_email
  month_start_utc                 = var.month_start_utc
  notification_thresholds_percent = var.notification_thresholds_percent
}

output "budget_id" {
  value = module.budget.budget_id
}
