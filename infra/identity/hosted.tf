variable "hosted_client" {
  type    = bool
  default = false
}

resource "azuread_application" "hosted" {
  count            = var.hosted_client ? 1 : 0
  display_name     = "${var.run}-hosted"
  sign_in_audience = "AzureADMyOrg"
  owners           = [data.azuread_client_config.current.object_id]

  required_resource_access {
    resource_app_id = module.catalog.client_id
    resource_access {
      id   = module.catalog.scope_id
      type = "Scope"
    }
  }

  lifecycle {
    # Foundry generates the exact callback after the project connection exists.
    ignore_changes = [web]
  }
}

resource "azuread_service_principal" "hosted" {
  count     = var.hosted_client ? 1 : 0
  client_id = azuread_application.hosted[0].client_id
  owners    = [data.azuread_client_config.current.object_id]
}

resource "azuread_service_principal_delegated_permission_grant" "hosted_to_catalog" {
  for_each = var.hosted_client ? var.subjects : {}

  service_principal_object_id          = azuread_service_principal.hosted[0].object_id
  resource_service_principal_object_id = module.catalog.principal_id
  claim_values                         = ["Catalog.Invoke"]
  user_object_id                       = local.verified_subjects[each.key]
}

output "hosted_client" {
  sensitive = true
  value = var.hosted_client ? {
    client_id = azuread_application.hosted[0].client_id
    object_id = azuread_application.hosted[0].object_id
  } : null
}
