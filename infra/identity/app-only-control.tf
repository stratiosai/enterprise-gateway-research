variable "app_only_control" {
  type = object({
    certificate_pem = string
    expires_at      = string
  })
  default = null

  validation {
    condition = var.app_only_control == null ? true : (
      can(regex("^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----\n?$", var.app_only_control.certificate_pem)) &&
      can(timecmp(var.app_only_control.expires_at, var.app_only_control.expires_at))
    )
    error_message = "Supply one public PEM certificate and a valid expiry for the lab control."
  }
}

resource "azuread_application" "app_only_control" {
  count            = var.app_only_control == null ? 0 : 1
  display_name     = "${var.run}-app-only"
  sign_in_audience = "AzureADMyOrg"
  owners           = [data.azuread_client_config.current.object_id]

  required_resource_access {
    resource_app_id = module.catalog.client_id
    resource_access {
      id   = module.catalog.probe_role_id
      type = "Role"
    }
  }
}

resource "azuread_application_certificate" "app_only_control" {
  count          = var.app_only_control == null ? 0 : 1
  application_id = azuread_application.app_only_control[0].id
  type           = "AsymmetricX509Cert"
  value          = var.app_only_control.certificate_pem
  end_date       = var.app_only_control.expires_at
}

resource "azuread_service_principal" "app_only_control" {
  count     = var.app_only_control == null ? 0 : 1
  client_id = azuread_application.app_only_control[0].client_id
  owners    = [data.azuread_client_config.current.object_id]
}

resource "azuread_app_role_assignment" "app_only_control" {
  count               = var.app_only_control == null ? 0 : 1
  app_role_id         = module.catalog.probe_role_id
  principal_object_id = azuread_service_principal.app_only_control[0].object_id
  resource_object_id  = module.catalog.principal_id
}

output "app_only_control" {
  value = var.app_only_control == null ? null : {
    client_id    = azuread_application.app_only_control[0].client_id
    principal_id = azuread_service_principal.app_only_control[0].object_id
    expires_at   = var.app_only_control.expires_at
  }
}
