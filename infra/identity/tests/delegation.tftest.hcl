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
