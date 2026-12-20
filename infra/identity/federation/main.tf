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

data "azuread_client_config" "current" {
  lifecycle {
    postcondition {
      condition     = self.tenant_id == var.tenant_id
      error_message = "Use the approved lab tenant for federation identity provisioning."
    }
  }
}

data "azuread_user" "subject" {
  for_each  = var.actors
  object_id = each.value

  lifecycle {
    postcondition {
      condition     = self.object_id == each.value && self.account_enabled && self.user_type == "Member"
      error_message = "Each test actor must be the named, enabled lab member."
    }
  }
}

locals {
  actor_ids = { for role, user in data.azuread_user.subject : role => user.object_id }
  actor_roles = {
    reader  = "Mcp.Reader"
    analyst = "Mcp.Analyst"
  }
  grants = {
    for pair in setproduct(keys(var.clients), keys(var.actors)) :
    "${pair[0]}/${pair[1]}" => { surface = pair[0], role = pair[1] }
  }
}

module "federation" {
  source        = "../resource-api"
  name          = "${var.run}-federation-api"
  owner         = data.azuread_client_config.current.object_id
  scope         = "Mcp.Invoke"
  subjects      = local.actor_ids
  subject_roles = local.actor_roles
  gateway_role  = true
}

resource "azuread_application" "client" {
  for_each         = var.clients
  display_name     = "${var.run}-${each.key}"
  sign_in_audience = "AzureADMyOrg"
  owners           = [data.azuread_client_config.current.object_id]

  dynamic "public_client" {
    for_each = each.value.kind == "public" ? [each.value.redirect_uri] : []
    content {
      redirect_uris = [public_client.value]
    }
  }

  dynamic "web" {
    for_each = each.value.kind == "web" ? [each.value.redirect_uri] : []
    content {
      redirect_uris = web.value == null ? [] : [web.value]
    }
  }

  required_resource_access {
    resource_app_id = module.federation.client_id
    resource_access {
      id   = module.federation.scope_id
      type = "Scope"
    }
  }
}

resource "azuread_service_principal" "client" {
  for_each                     = var.clients
  client_id                    = azuread_application.client[each.key].client_id
  owners                       = [data.azuread_client_config.current.object_id]
  app_role_assignment_required = true
}

resource "azuread_app_role_assignment" "sign_in" {
  for_each            = local.grants
  app_role_id         = "00000000-0000-0000-0000-000000000000"
  principal_object_id = local.actor_ids[each.value.role]
  resource_object_id  = azuread_service_principal.client[each.value.surface].object_id
}

resource "azuread_service_principal_delegated_permission_grant" "invoke" {
  for_each                             = local.grants
  service_principal_object_id          = azuread_service_principal.client[each.value.surface].object_id
  resource_service_principal_object_id = module.federation.principal_id
  claim_values                         = ["Mcp.Invoke"]
  user_object_id                       = local.actor_ids[each.value.role]
  depends_on                           = [module.federation, azuread_app_role_assignment.sign_in]
}

output "federation_identity" {
  value = {
    tenant_id               = var.tenant_id
    catalog_app_id          = module.federation.client_id
    catalog_principal_id    = module.federation.principal_id
    catalog_gateway_role_id = module.federation.gateway_role_id
    resource_object_id      = module.federation.application_object_id
    scope                   = "api://${module.federation.client_id}/Mcp.Invoke"
    actor_roles             = local.actor_roles
    role_ids                = module.federation.user_role_ids
    clients = {
      for surface, client in azuread_application.client : surface => {
        client_id    = client.client_id
        object_id    = client.object_id
        principal_id = azuread_service_principal.client[surface].object_id
        registration = var.clients[surface].kind
        redirect_uri = var.clients[surface].redirect_uri
      }
    }
  }
  sensitive  = true
  depends_on = [azuread_service_principal_delegated_permission_grant.invoke]
}
