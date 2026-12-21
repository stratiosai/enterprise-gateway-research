locals {
  common_environment = var.workload == null ? {} : {
    LAB_TENANT_ID  = var.tenant_id
    CATALOG_APP_ID = var.workload.catalog_app_id
    RECORDS_APP_ID = var.workload.records_app_id
  }
  suspension_environment = var.security_operator_id == null ? {} : {
    for name in local.consumers : name => {
      LAB_RUN                   = var.run
      SUSPENSION_TABLE_ENDPOINT = local.audit_table_endpoint
      SUSPENSION_CLIENT_ID      = azurerm_user_assigned_identity.service[name].client_id
    }
  }
}

module "records" {
  count            = var.workload == null ? 0 : 1
  source           = "./service"
  name             = "${var.run}-records"
  group            = local.group.name
  environment_id   = azurerm_container_app_environment.run.id
  registry         = azurerm_container_registry.run.login_server
  identity         = azurerm_user_assigned_identity.service["records"].id
  digest           = var.workload.digest
  external_ingress = false
  factory          = "services.records.app:from_environment()"
  credential_env   = "RECORDS_AUDIT_SECRET"
  secret_id        = "${azurerm_key_vault.secrets.vault_uri}secrets/records-audit/${var.workload.audit_secret_version}"
  tags             = local.tags
  environment = merge(local.common_environment, try(local.suspension_environment.records, {}), {
    RECORDS_SUBJECT_A            = var.workload.subject_a
    RECORDS_SUBJECT_B            = var.workload.subject_b
    RECORDS_AUDIT_TABLE_ENDPOINT = local.audit_table_endpoint
    RECORDS_AUDIT_CLIENT_ID      = azurerm_user_assigned_identity.service["records"].client_id
    LAB_RUN                      = var.run
  })
  depends_on = [azurerm_role_assignment.read_secret, azurerm_role_assignment.pull, azurerm_role_assignment.records_audit, azurerm_role_assignment.suspension_reader]
}

module "catalog" {
  count            = var.workload == null ? 0 : 1
  source           = "./service"
  name             = "${var.run}-catalog"
  group            = local.group.name
  environment_id   = azurerm_container_app_environment.run.id
  registry         = azurerm_container_registry.run.login_server
  identity         = azurerm_user_assigned_identity.service["catalog"].id
  digest           = var.workload.digest
  external_ingress = true
  factory          = "services.catalog_mcp.app:from_environment()"
  credential_env   = "CATALOG_CLIENT_SECRET"
  secret_id        = "${azurerm_key_vault.secrets.vault_uri}secrets/catalog-client/${var.workload.catalog_secret_version}"
  tags             = local.tags
  environment = merge(local.common_environment, try(local.suspension_environment.catalog, {}), {
    RECORDS_ORIGIN       = "https://${module.records[0].fqdn}"
    PUBLIC_CLIENT_ID     = var.workload.public_client_id
    HOSTED_CLIENT_ID     = coalesce(var.workload.hosted_client_id, "-")
    GATEWAY_CLIENT_ID    = var.workload.gateway_client_id
    GATEWAY_PRINCIPAL_ID = var.workload.gateway_principal_id
  })
  depends_on = [azurerm_role_assignment.read_secret, azurerm_role_assignment.pull, azurerm_role_assignment.suspension_reader]
}
