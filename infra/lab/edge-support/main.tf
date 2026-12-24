terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
    }
  }
}

variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Use a disposable run alias."
  }
}
variable "subscription_id" { type = string }
variable "tenant_id" { type = string }
variable "region" { type = string }
variable "expires_at" { type = string }
variable "issuer_principal_id" { type = string }
variable "issuer_ipv4" { type = string }

provider "azurerm" {
  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  resource_provider_registrations = "none"
  features {
    key_vault {
      purge_soft_delete_on_destroy    = false
      recover_soft_deleted_key_vaults = false
    }
  }
}

data "azurerm_resource_group" "run" {
  name = "rg-${var.run}"
  lifecycle {
    postcondition {
      condition     = self.location == var.region && self.tags == tomap(local.tags)
      error_message = "Use the exact disposable group and lease."
    }
  }
}

locals {
  tags     = { purpose = "enterprise-gateway-disposable-lab", run = var.run, expires_at = var.expires_at }
  hostname = "${var.run}.employee.test"
}

resource "azurerm_log_analytics_workspace" "edge" {
  name                         = "${var.run}-edge-logs"
  resource_group_name          = data.azurerm_resource_group.run.name
  location                     = var.region
  sku                          = "PerGB2018"
  retention_in_days            = 30
  daily_quota_gb               = 0.5
  local_authentication_enabled = true
  tags                         = local.tags
}

resource "azurerm_user_assigned_identity" "edge" {
  name                = "${var.run}-edge-certificate"
  resource_group_name = data.azurerm_resource_group.run.name
  location            = var.region
  tags                = local.tags
}

resource "azurerm_key_vault" "edge" {
  name                          = "eg${substr(var.run, 3, 12)}edge"
  resource_group_name           = data.azurerm_resource_group.run.name
  location                      = var.region
  tenant_id                     = var.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  soft_delete_retention_days    = 7
  purge_protection_enabled      = false
  public_network_access_enabled = true
  tags                          = local.tags

  network_acls {
    bypass                     = "AzureServices"
    default_action             = "Deny"
    ip_rules                   = [var.issuer_ipv4]
    virtual_network_subnet_ids = []
  }
}

resource "azurerm_role_assignment" "issue" {
  scope                = azurerm_key_vault.edge.id
  role_definition_name = "Key Vault Certificates Officer"
  principal_id         = var.issuer_principal_id
}

resource "azurerm_role_assignment" "read" {
  scope                = azurerm_key_vault.edge.id
  role_definition_name = "Key Vault Secrets User"
  principal_id         = azurerm_user_assigned_identity.edge.principal_id
  principal_type       = "ServicePrincipal"
}

output "employee_edge" {
  value = {
    hostname              = local.hostname
    certificate_secret_id = "${trimsuffix(azurerm_key_vault.edge.vault_uri, "/")}/secrets/employee"
    identity_id           = azurerm_user_assigned_identity.edge.id
    workspace_id          = azurerm_log_analytics_workspace.edge.id
  }
}
