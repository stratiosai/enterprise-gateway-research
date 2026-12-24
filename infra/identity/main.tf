terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "~> 3.0"
    }
  }
}

provider "azuread" {
  tenant_id = var.tenant_id
}

data "azuread_client_config" "current" {}

data "azuread_user" "subject" {
  for_each  = var.subjects
  object_id = each.value

  lifecycle {
    postcondition {
      condition     = self.account_enabled && self.user_type == "Member"
      error_message = "Use an enabled member account in the lab tenant for each test subject."
    }
  }
}

locals {
  verified_subjects = { for label, user in data.azuread_user.subject : label => user.object_id }
}

module "records" {
  source   = "./resource-api"
  name     = "${var.run}-records"
  owner    = data.azuread_client_config.current.object_id
  scope    = "Records.Read"
  subjects = local.verified_subjects
}

module "catalog" {
  source       = "./resource-api"
  name         = "${var.run}-catalog"
  owner        = data.azuread_client_config.current.object_id
  scope        = "Catalog.Invoke"
  subjects     = local.verified_subjects
  gateway_role = true
  probe_role   = var.app_only_control != null
  downstream   = { client_id = module.records.client_id, scope_id = module.records.scope_id }
}

resource "azuread_application" "cli" {
  display_name     = "${var.run}-public"
  sign_in_audience = "AzureADMyOrg"
  owners           = [data.azuread_client_config.current.object_id]

  public_client {
    redirect_uris = ["http://localhost"]
  }

  required_resource_access {
    resource_app_id = module.catalog.client_id
    resource_access {
      id   = module.catalog.scope_id
      type = "Scope"
    }
  }

  dynamic "required_resource_access" {
    for_each = var.transport_probe ? module.transport : []
    content {
      resource_app_id = required_resource_access.value.client_id
      resource_access {
        id   = required_resource_access.value.scope_id
        type = "Scope"
      }
    }
  }
}

resource "azuread_service_principal" "cli" {
  client_id = azuread_application.cli.client_id
  owners    = [data.azuread_client_config.current.object_id]
}

resource "azuread_service_principal_delegated_permission_grant" "public_to_catalog" {
  for_each = var.subjects

  service_principal_object_id          = azuread_service_principal.cli.object_id
  resource_service_principal_object_id = module.catalog.principal_id
  claim_values                         = ["Catalog.Invoke"]
  user_object_id                       = local.verified_subjects[each.key]
  depends_on                           = [module.catalog]
}

resource "azuread_service_principal_delegated_permission_grant" "catalog_to_records" {
  for_each = var.subjects

  service_principal_object_id          = module.catalog.principal_id
  resource_service_principal_object_id = module.records.principal_id
  claim_values                         = ["Records.Read"]
  user_object_id                       = local.verified_subjects[each.key]
  depends_on                           = [module.records, module.catalog]
}

output "protected_route" {
  value = {
    tenant_id               = var.tenant_id
    catalog_app_id          = module.catalog.client_id
    catalog_object_id       = module.catalog.application_object_id
    catalog_principal_id    = module.catalog.principal_id
    catalog_gateway_role_id = module.catalog.gateway_role_id
    records_app_id          = module.records.client_id
    records_principal_id    = module.records.principal_id
    public_client_id        = azuread_application.cli.client_id
    public_principal_id     = azuread_service_principal.cli.object_id
  }
  sensitive = true
}
