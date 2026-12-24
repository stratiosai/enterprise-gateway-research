mock_provider "azuread" {
  mock_data "azuread_user" {
    defaults = {
      account_enabled = true
      user_type       = "Member"
    }
  }
  mock_data "azuread_client_config" {
    defaults = {
      object_id = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
    }
  }
}

mock_provider "random" {}

variables {
  run       = "eg-123456789abc"
  tenant_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  subjects = {
    A = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    B = "dddddddd-dddd-dddd-dddd-dddddddddddd"
  }
}

run "per_user_scopes" {
  command = plan

  assert {
    condition = (
      length(azuread_service_principal_delegated_permission_grant.public_to_catalog) == 2 &&
      length(azuread_service_principal_delegated_permission_grant.catalog_to_records) == 2 &&
      alltrue([for kind, grant in azuread_service_principal_delegated_permission_grant.public_to_catalog :
        grant.user_object_id == var.subjects[kind] && grant.claim_values == toset(["Catalog.Invoke"])
      ]) &&
      alltrue([for kind, grant in azuread_service_principal_delegated_permission_grant.catalog_to_records :
        grant.user_object_id == var.subjects[kind] && grant.claim_values == toset(["Records.Read"])
      ])
    )
    error_message = "Both named users must have only the delegated permission for each hop."
  }
}

run "reject_reused_subject" {
  command = plan

  variables {
    subjects = {
      A = "cccccccc-cccc-cccc-cccc-cccccccccccc"
      B = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    }
  }

  expect_failures = [var.subjects]
}

run "app_only_control_grants_only_probe_role" {
  command = plan

  variables {
    app_only_control = {
      certificate_pem = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----"
      expires_at      = "2099-01-01T00:00:00Z"
    }
  }

  assert {
    condition = (
      length(azuread_application_certificate.app_only_control) == 1 &&
      azuread_application_certificate.app_only_control[0].value == var.app_only_control.certificate_pem &&
      azuread_application_certificate.app_only_control[0].end_date == var.app_only_control.expires_at &&
      one(one(azuread_application.app_only_control[0].required_resource_access).resource_access).type == "Role" &&
      length(azuread_app_role_assignment.app_only_control) == 1 &&
      length(azuread_service_principal_delegated_permission_grant.public_to_catalog) == 2
    )
    error_message = "The app-only certificate and role must be separate from the two user grants."
  }
}

run "transport_grants_are_opt_in_and_per_user" {
  command = plan

  variables {
    transport_probe = true
  }

  assert {
    condition = (
      length(module.transport) == 1 &&
      length(azuread_service_principal_delegated_permission_grant.public_to_transport) == 2 &&
      alltrue([for label, grant in azuread_service_principal_delegated_permission_grant.public_to_transport :
        grant.user_object_id == var.subjects[label] && grant.claim_values == toset(["Transport.Probe"])
      ])
    )
    error_message = "Only the two approved subjects should receive Transport.Probe."
  }
}
