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
    error_message = "Use the bound disposable run alias."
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
        self.location == "eastus" &&
        self.tags["purpose"] == "enterprise-gateway-disposable-lab" &&
        self.tags["run"] == var.run && self.tags["expires_at"] == var.expires_at
      )
      error_message = "The Sentinel fixture requires a budgeted East US run group."
    }
  }
}

resource "azurerm_log_analytics_workspace" "fixture" {
  name                         = "${var.run}-sentinel"
  resource_group_name          = data.azurerm_resource_group.run.name
  location                     = data.azurerm_resource_group.run.location
  sku                          = "PerGB2018"
  retention_in_days            = 30
  daily_quota_gb               = 0.1
  local_authentication_enabled = false
  internet_ingestion_enabled   = false
  tags                         = data.azurerm_resource_group.run.tags
}

resource "azapi_resource" "onboarding" {
  type      = "Microsoft.SecurityInsights/onboardingStates@2025-09-01"
  name      = "default"
  parent_id = azurerm_log_analytics_workspace.fixture.id
  body      = { properties = { customerManagedKey = false } }
}

resource "azapi_resource" "disabled_rule" {
  type      = "Microsoft.SecurityInsights/alertRules@2025-09-01"
  name      = uuidv5("url", "${var.run}/sentinel-disabled-fixture")
  parent_id = azurerm_log_analytics_workspace.fixture.id
  body = {
    kind = "Scheduled"
    properties = {
      displayName           = "Disposable configuration proof | ${var.run}"
      description           = "Disabled, no-ingestion ARM fixture."
      severity              = "Informational"
      enabled               = false
      query                 = "print TimeGenerated=now(), LabRun='${var.run}' | where false"
      queryFrequency        = "PT5M"
      queryPeriod           = "PT5M"
      triggerOperator       = "GreaterThan"
      triggerThreshold      = 0
      suppressionDuration   = "PT5M"
      suppressionEnabled    = false
      incidentConfiguration = { createIncident = false }
    }
  }
  depends_on = [azapi_resource.onboarding]
}

output "fixture" {
  value = {
    workspace  = azurerm_log_analytics_workspace.fixture.id
    onboarding = azapi_resource.onboarding.id
    rule       = azapi_resource.disabled_rule.id
  }
}
