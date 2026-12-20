mock_provider "azuread" {
  mock_data "azuread_client_config" {
    defaults = {
      tenant_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
      object_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
    }
  }
  mock_data "azuread_user" {
    defaults = {
      account_enabled = true
      user_type       = "Member"
    }
  }
}

mock_provider "random" {}

variables {
  run       = "eg-123456789abc"
  tenant_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  actors = {
    reader  = "dddddddd-dddd-dddd-dddd-dddddddddddd"
    analyst = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
  }
  clients = {
    foundry         = { kind = "web", redirect_uri = "https://foundry.example/oauth/callback" }
    studio          = { kind = "web", redirect_uri = "https://studio.example/oauth/callback" }
    "codex-desktop" = { kind = "public", redirect_uri = "http://localhost" }
  }
}

run "scoped_federation_roles_and_consent" {
  command = plan

  assert {
    condition = (
      toset(keys(module.federation.user_role_ids)) == toset(["Mcp.Reader", "Mcp.Analyst"]) &&
      length(azuread_application.client) == 3 &&
      length(azuread_app_role_assignment.sign_in) == 6 &&
      length(azuread_service_principal_delegated_permission_grant.invoke) == 6 &&
      alltrue([for id, grant in azuread_service_principal_delegated_permission_grant.invoke :
        toset(grant.claim_values) == toset(["Mcp.Invoke"]) && grant.user_object_id == var.actors[local.grants[id].role]
      ]) &&
      alltrue([for principal in azuread_service_principal.client : principal.app_role_assignment_required])
    )
    error_message = "Ensure distinct API roles, three restricted clients and six user-scoped invoke grants."
  }
}

run "reject_same_reader_and_analyst" {
  command = plan
  variables {
    actors = {
      reader  = "dddddddd-dddd-dddd-dddd-dddddddddddd"
      analyst = "dddddddd-dddd-dddd-dddd-dddddddddddd"
    }
  }
  expect_failures = [var.actors]
}

run "reject_unpinned_callback" {
  command = plan
  variables {
    clients = {
      foundry         = { kind = "web", redirect_uri = "https://foundry.example/*" }
      studio          = { kind = "web", redirect_uri = "https://studio.example/oauth/callback" }
      "codex-desktop" = { kind = "public", redirect_uri = "http://localhost" }
    }
  }
  expect_failures = [var.clients]
}
