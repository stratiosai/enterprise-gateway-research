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

provider "azurerm" {
  tenant_id                       = var.tenant_id
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  features {}
}

provider "azapi" {
  tenant_id                  = var.tenant_id
  subscription_id            = var.subscription_id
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
      error_message = "The runtime requires the resource group and lease for this run."
    }
  }
}

locals {
  suffix    = trimprefix(var.run, "eg-")
  group     = data.azurerm_resource_group.run
  tags      = { purpose = "enterprise-gateway-disposable-lab", run = var.run, expires_at = var.expires_at }
  consumers = toset(["catalog", "records"])
  secrets   = { catalog = "catalog-client", records = "records-audit" }
}

resource "azurerm_container_registry" "run" {
  name                 = "eg${local.suffix}acr"
  resource_group_name  = local.group.name
  location             = local.group.location
  sku                  = "Basic"
  admin_enabled        = false
  role_assignment_mode = "LegacyRegistryPermissions"
  tags                 = local.tags
}

resource "azurerm_user_assigned_identity" "service" {
  for_each            = local.consumers
  name                = "${var.run}-${each.key}"
  resource_group_name = local.group.name
  location            = local.group.location
  tags                = local.tags
}

resource "azurerm_role_assignment" "pull" {
  for_each                         = azurerm_user_assigned_identity.service
  scope                            = azurerm_container_registry.run.id
  role_definition_name             = "AcrPull"
  principal_id                     = each.value.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azurerm_role_assignment" "push" {
  scope                = azurerm_container_registry.run.id
  role_definition_name = "AcrPush"
  principal_id         = var.image_publisher_id
}

resource "azurerm_key_vault" "secrets" {
  name                       = "eg-${local.suffix}-kv"
  resource_group_name        = local.group.name
  location                   = local.group.location
  tenant_id                  = var.tenant_id
  sku_name                   = "standard"
  rbac_authorization_enabled = true
  soft_delete_retention_days = 7
  purge_protection_enabled   = false
  tags                       = local.tags
}

resource "azurerm_role_assignment" "write_secrets" {
  scope                = azurerm_key_vault.secrets.id
  role_definition_name = "Key Vault Secrets Officer"
  principal_id         = var.image_publisher_id
}

resource "azurerm_role_assignment" "read_secret" {
  for_each                         = var.workload == null ? {} : local.secrets
  scope                            = "${azurerm_key_vault.secrets.id}/secrets/${each.value}"
  role_definition_name             = "Key Vault Secrets User"
  principal_id                     = azurerm_user_assigned_identity.service[each.key].principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

# Keep provisioning and refresh on ARM. The workloads use Entra on the Table data plane.
resource "azapi_resource" "audit" {
  type      = "Microsoft.Storage/storageAccounts@2023-05-01"
  name      = "eg${local.suffix}audit"
  parent_id = local.group.id
  location  = local.group.location
  tags      = local.tags
  body = {
    kind = "StorageV2"
    sku  = { name = "Standard_LRS" }
    properties = {
      allowBlobPublicAccess    = false
      allowSharedKeyAccess     = false
      minimumTlsVersion        = "TLS1_2"
      supportsHttpsTrafficOnly = true
    }
  }
  response_export_values = ["properties.primaryEndpoints.table"]
}

locals {
  audit_table_endpoint = azapi_resource.audit.output.properties.primaryEndpoints.table
}

resource "azapi_resource" "decisions" {
  type      = "Microsoft.Storage/storageAccounts/tableServices/tables@2023-05-01"
  name      = "decisions"
  parent_id = "${azapi_resource.audit.id}/tableServices/default"
  body      = { properties = {} }
}

resource "azurerm_role_assignment" "records_audit" {
  scope                            = azapi_resource.decisions.id
  role_definition_name             = "Storage Table Data Contributor"
  principal_id                     = azurerm_user_assigned_identity.service["records"].principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azurerm_role_assignment" "audit_export" {
  scope                = azapi_resource.decisions.id
  role_definition_name = "Storage Table Data Reader"
  principal_id         = var.audit_reviewer_id
}

resource "azapi_resource" "suspensions" {
  count     = var.security_operator_id == null ? 0 : 1
  type      = "Microsoft.Storage/storageAccounts/tableServices/tables@2023-05-01"
  name      = "suspensions"
  parent_id = "${azapi_resource.audit.id}/tableServices/default"
  body      = { properties = {} }
}

resource "azurerm_role_assignment" "suspension_operator" {
  count                = var.security_operator_id == null ? 0 : 1
  scope                = azapi_resource.suspensions[0].id
  role_definition_name = "Storage Table Data Contributor"
  principal_id         = var.security_operator_id
  lifecycle {
    precondition {
      condition     = !contains([var.image_publisher_id, var.audit_reviewer_id], var.security_operator_id)
      error_message = "The security operator must be separate from deployment and audit review."
    }
  }
}

resource "azurerm_role_assignment" "suspension_reader" {
  for_each                         = var.security_operator_id == null ? toset([]) : local.consumers
  scope                            = azapi_resource.suspensions[0].id
  role_definition_name             = "Storage Table Data Reader"
  principal_id                     = azurerm_user_assigned_identity.service[each.key].principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azurerm_role_assignment" "suspension_publisher_read" {
  count                = var.security_operator_id == null ? 0 : 1
  scope                = azapi_resource.suspensions[0].id
  role_definition_name = "Storage Table Data Reader"
  principal_id         = var.image_publisher_id
}

data "azurerm_log_analytics_workspace" "gateway" {
  name                = "${var.run}-logs"
  resource_group_name = local.group.name
}

resource "azurerm_container_app_environment" "run" {
  name                       = "${var.run}-apps"
  location                   = local.group.location
  resource_group_name        = local.group.name
  logs_destination           = "log-analytics"
  log_analytics_workspace_id = data.azurerm_log_analytics_workspace.gateway.id
  tags                       = local.tags

  workload_profile {
    name                  = "Consumption"
    workload_profile_type = "Consumption"
  }
}

output "bootstrap" {
  value = {
    registry = azurerm_container_registry.run.login_server
    vault    = azurerm_key_vault.secrets.name
    table    = "${local.audit_table_endpoint}decisions"
  }
}

output "catalog_origin" {
  value = var.workload == null ? null : "https://${module.catalog[0].fqdn}"
}
