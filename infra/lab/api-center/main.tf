terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
    }
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "tenant_id" { type = string }
variable "subscription_id" { type = string }
variable "expires_at" { type = string }
variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Use the disposable run alias."
  }
}

provider "azurerm" {
  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  resource_provider_registrations = "none"
  features {}
}

provider "azapi" {
  subscription_id            = var.subscription_id
  tenant_id                  = var.tenant_id
  skip_provider_registration = true
}

data "azurerm_resource_group" "run" {
  name = "rg-${var.run}"
  lifecycle {
    postcondition {
      condition = (
        self.tags["purpose"] == "enterprise-gateway-disposable-lab" &&
        self.tags["run"] == var.run && self.tags["expires_at"] == var.expires_at
      )
      error_message = "API Center requires the budgeted resource group for this run."
    }
  }
}

resource "azapi_resource" "catalog" {
  type                      = "Microsoft.ApiCenter/services@2024-03-01"
  parent_id                 = data.azurerm_resource_group.run.id
  name                      = "${var.run}-inventory"
  location                  = data.azurerm_resource_group.run.location
  tags                      = data.azurerm_resource_group.run.tags
  schema_validation_enabled = false
  body = {
    sku        = { name = "Free" }
    properties = {}
  }
  response_export_values = ["sku.name"]
  lifecycle {
    postcondition {
      condition     = try(self.output.sku.name, "") == "Free"
      error_message = "API Center failed to report the expected Free SKU. Remove this disposable catalog."
    }
  }
}

output "catalog" {
  value = { id = azapi_resource.catalog.id, plan = azapi_resource.catalog.output.sku.name }
}
