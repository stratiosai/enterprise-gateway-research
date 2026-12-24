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
variable "subject_roles" {
  type    = map(string)
  default = {}
}

variable "downstream" {
  type    = object({ client_id = string, scope_id = string })
  default = null
}

variable "gateway_role" {
  type    = bool
  default = false
}

variable "probe_role" {
  type    = bool
  default = false
}

resource "random_uuid" "probe" {
  count = var.probe_role ? 1 : 0
}

resource "random_uuid" "gateway" {
  count = var.gateway_role ? 1 : 0
}

resource "random_uuid" "scope" {}
resource "random_uuid" "role" {}

locals {
  subject_roles = length(var.subject_roles) == 0 ? {
    for name in keys(var.subjects) : name => "Lab.Caller"
  } : var.subject_roles
  assigned_roles = length(var.subject_roles) == 0 ? ["Lab.Caller"] : sort(distinct(values(var.subject_roles)))
  role_ids = merge({ (local.assigned_roles[0]) = random_uuid.role.result }, {
    for name, role in random_uuid.additional_role : name => role.result
  })
}

resource "random_uuid" "additional_role" {
  for_each = toset(slice(local.assigned_roles, 1, length(local.assigned_roles)))
}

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

  lifecycle {
    precondition {
      condition     = toset(keys(local.subject_roles)) == toset(keys(var.subjects))
      error_message = "Supply one app role per approved subject."
    }
  }

  dynamic "app_role" {
    for_each = local.role_ids
    content {
      allowed_member_types = ["User"]
      description          = app_role.key == "Lab.Caller" ? "Permit a delegated user to sign in to this lab API. The Records ACL makes a separate decision." : "Permit the assigned delegated caller to act as ${app_role.key} in the disposable MCP lab."
      display_name         = app_role.key == "Lab.Caller" ? "Lab caller" : app_role.key
      id                   = app_role.value
      value                = app_role.key
    }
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

  dynamic "app_role" {
    for_each = random_uuid.probe
    content {
      allowed_member_types = ["Application"]
      description          = "Identifies the isolated app-only test caller for the delegated route refusal."
      display_name         = "App-only refusal control"
      id                   = app_role.value.result
      value                = "Probe.AppOnly"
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

  # Delete the principal before changing the backing application identifier URI.
  depends_on = [azuread_application_identifier_uri.resource]
}

resource "azuread_app_role_assignment" "caller" {
  for_each = var.subjects

  app_role_id         = local.role_ids[local.subject_roles[each.key]]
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

output "user_role_ids" { value = local.role_ids }

output "probe_role_id" { value = one(random_uuid.probe[*].result) }
