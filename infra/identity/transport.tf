variable "transport_probe" {
  description = "Create the single-tenant resource only for the planned disposable streaming proof."
  type        = bool
  default     = false
}

module "transport" {
  count        = var.transport_probe ? 1 : 0
  source       = "./resource-api"
  name         = "${var.run}-transport"
  owner        = data.azuread_client_config.current.object_id
  scope        = "Transport.Probe"
  subjects     = local.verified_subjects
  gateway_role = true
}

resource "azuread_service_principal_delegated_permission_grant" "public_to_transport" {
  for_each = var.transport_probe ? local.verified_subjects : {}

  service_principal_object_id          = azuread_service_principal.cli.object_id
  resource_service_principal_object_id = module.transport[0].principal_id
  claim_values                         = ["Transport.Probe"]
  user_object_id                       = each.value
  depends_on                           = [module.transport]
}

output "transport" {
  value = var.transport_probe ? {
    app_id          = module.transport[0].client_id
    principal_id    = module.transport[0].principal_id
    gateway_role_id = module.transport[0].gateway_role_id
    public_client   = azuread_application.cli.client_id
  } : null
  sensitive = true
}
