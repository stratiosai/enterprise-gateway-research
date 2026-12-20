terraform {
  required_providers {
    azuread = {
      source = "hashicorp/azuread"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
}

variable "name" { type = string }
variable "owner" { type = string }
variable "scope" { type = string }
variable "subjects" { type = map(string) }
variable "downstream" {
  type    = object({ client_id = string, scope_id = string })
  default = null
}

variable "gateway_role" {
  type    = bool
  default = false
}

resource "random_uuid" "gateway" {
  count = var.gateway_role ? 1 : 0
}

resource "random_uuid" "scope" {}
resource "random_uuid" "role" {}

resource "azuread_application" "resource" {
  display_name     = var.name
  sign_in_audience = "AzureADMyOrg"
  owners           = [var.owner]

  api {
    requested_access_token_version = 2

    oauth2_permission_scope {
      id                         = random_uuid.scope.result
      value                      = var.scope
      type                       = "Admin"
      admin_consent_display_name = var.scope
      admin_consent_description  = "Allow the named lab user to call this disposable API."
    }
  }

  app_role {
    allowed_member_types = ["User"]
    description          = "Permit a delegated user to sign in to this lab API. The Records ACL makes a separate decision."
    display_name         = "Lab caller"
    id                   = random_uuid.role.result
    value                = "Lab.Caller"
  }

  dynamic "app_role" {
    for_each = random_uuid.gateway
    content {
      allowed_member_types = ["Application"]
      description          = "Allow only the assigned lab gateway workload to forward requests to Catalog."
      display_name         = "Forward through the lab gateway"
      id                   = app_role.value.result
      value                = "Gateway.Forward"
    }
  }

  dynamic "required_resource_access" {
    for_each = var.downstream == null ? [] : [var.downstream]
    content {
      resource_app_id = required_resource_access.value.client_id
      resource_access {
        id   = required_resource_access.value.scope_id
        type = "Scope"
      }
    }
  }
}

resource "azuread_application_identifier_uri" "resource" {
  application_id = azuread_application.resource.id
  identifier_uri = "api://${azuread_application.resource.client_id}"
}

resource "azuread_service_principal" "resource" {
  client_id                    = azuread_application.resource.client_id
  owners                       = [var.owner]
  app_role_assignment_required = true
}

resource "azuread_app_role_assignment" "caller" {
  for_each = var.subjects

  app_role_id         = random_uuid.role.result
  principal_object_id = each.value
  resource_object_id  = azuread_service_principal.resource.object_id
}

output "client_id" {
  value      = azuread_application.resource.client_id
  depends_on = [azuread_application_identifier_uri.resource]
}
output "application_object_id" { value = azuread_application.resource.object_id }
output "principal_id" { value = azuread_service_principal.resource.object_id }
output "scope_id" { value = random_uuid.scope.result }

output "gateway_role_id" { value = one(random_uuid.gateway[*].result) }
