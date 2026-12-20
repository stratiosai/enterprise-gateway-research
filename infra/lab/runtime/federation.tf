variable "federation" {
  type = object({
    digest               = string
    audience             = string
    clients              = set(string)
    gateway_client_id    = string
    gateway_principal_id = string
  })
  default = null
  validation {
    condition = var.federation == null || try(
      can(regex("^sha256:[a-f0-9]{64}$", var.federation.digest)) &&
      length(var.federation.clients) >= 1 &&
      alltrue([for identifier in setunion(var.federation.clients, toset([
        var.federation.audience, var.federation.gateway_client_id, var.federation.gateway_principal_id,
      ])) : can(regex("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", identifier))]) &&
      var.federation.audience != var.federation.gateway_client_id &&
      length(setintersection(var.federation.clients, toset([
        var.federation.audience, var.federation.gateway_client_id,
      ]))) == 0, false
    )
    error_message = "Provide an immutable federation image and separate app, gateway and approved client IDs."
  }
}

resource "azurerm_user_assigned_identity" "federation" {
  count               = var.federation == null ? 0 : 1
  name                = "${var.run}-federation"
  resource_group_name = local.group.name
  location            = local.group.location
  tags                = local.tags
}

resource "azurerm_role_assignment" "federation_pull" {
  count                            = var.federation == null ? 0 : 1
  scope                            = azurerm_container_registry.run.id
  role_definition_name             = "AcrPull"
  principal_id                     = azurerm_user_assigned_identity.federation[0].principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azapi_resource" "federation_calls" {
  count     = var.federation == null ? 0 : 1
  type      = "Microsoft.Storage/storageAccounts/tableServices/tables@2023-05-01"
  name      = "federationcalls"
  parent_id = "${azurerm_storage_account.audit.id}/tableServices/default"
  body      = { properties = {} }
}

resource "azurerm_role_assignment" "federation_write" {
  count                            = var.federation == null ? 0 : 1
  scope                            = azapi_resource.federation_calls[0].id
  role_definition_name             = "Storage Table Data Contributor"
  principal_id                     = azurerm_user_assigned_identity.federation[0].principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azurerm_role_assignment" "federation_read" {
  count                = var.federation == null ? 0 : 1
  scope                = azapi_resource.federation_calls[0].id
  role_definition_name = "Storage Table Data Reader"
  principal_id         = var.audit_reviewer_id
}

resource "azurerm_role_assignment" "federation_suspension_read" {
  count                            = var.federation == null || var.security_operator_id == null ? 0 : 1
  scope                            = azapi_resource.suspensions[0].id
  role_definition_name             = "Storage Table Data Reader"
  principal_id                     = azurerm_user_assigned_identity.federation[0].principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

module "federation" {
  count            = var.federation == null ? 0 : 1
  source           = "./service"
  name             = "${var.run}-federation"
  group            = local.group.name
  environment_id   = azurerm_container_app_environment.run.id
  registry         = azurerm_container_registry.run.login_server
  identity         = azurerm_user_assigned_identity.federation[0].id
  digest           = var.federation.digest
  external_ingress = true
  factory          = "services.catalog_mcp.federation:from_environment()"
  tags             = local.tags
  environment = merge(
    {
      LAB_TENANT_ID             = var.tenant_id
      FEDERATION_AUDIENCE       = var.federation.audience
      FEDERATION_CLIENT_IDS     = join(",", sort(tolist(var.federation.clients)))
      GATEWAY_CLIENT_ID         = var.federation.gateway_client_id
      GATEWAY_PRINCIPAL_ID      = var.federation.gateway_principal_id
      LEDGER_CLIENT_ID          = azurerm_user_assigned_identity.federation[0].client_id
      FEDERATION_TABLE_ENDPOINT = azurerm_storage_account.audit.primary_table_endpoint
      }, var.security_operator_id == null ? {} : {
      LAB_RUN                   = var.run
      SUSPENSION_TABLE_ENDPOINT = azurerm_storage_account.audit.primary_table_endpoint
    }
  )
  depends_on = [
    azurerm_role_assignment.federation_pull,
    azurerm_role_assignment.federation_write,
    azurerm_role_assignment.federation_suspension_read,
  ]
}

output "federation_backend" {
  value = var.federation == null ? null : {
    origin         = "https://${module.federation[0].fqdn}"
    table_id       = azapi_resource.federation_calls[0].id
    table_endpoint = azurerm_storage_account.audit.primary_table_endpoint
  }
}
