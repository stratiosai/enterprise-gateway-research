mock_provider "azapi" {
  override_during = plan
}

override_data {
  target = data.azapi_resource.workspace
  values = {
    id     = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-test/providers/Microsoft.OperationalInsights/workspaces/test-logs"
    output = { location = "eastus" }
  }
}

override_data {
  target = data.azapi_resource.source_component
  values = {
    output = {
      location = "eastus"
      properties = {
        WorkspaceResourceId = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-test/providers/Microsoft.OperationalInsights/workspaces/test-logs"
      }
    }
  }
}

variables {
  tenant_id         = "22222222-2222-2222-2222-222222222222"
  subscription_id   = "11111111-1111-1111-1111-111111111111"
  workspace_region  = "eastus"
  workspace_id      = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-test/providers/Microsoft.OperationalInsights/workspaces/test-logs"
  source_components = ["/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/rg-eg-0123456789ab/providers/Microsoft.Insights/components/eg-0123456789ab-insights"]
}

run "disabled_default" {
  command = plan

  assert {
    condition = (
      azapi_resource.gateway_denials.parent_id == var.workspace_id &&
      azapi_resource.gateway_denials.body.properties.enabled == false &&
      azapi_resource.gateway_denials.body.properties.incidentConfiguration.createIncident == false &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "Denials >= 3")
    )
    error_message = "Rule must target the verified workspace and default to disabled."
  }
}

run "exact_case_guard" {
  command = plan

  variables {
    enabled = true
    proof = {
      run          = "eg-0123456789ab"
      request_id   = "33333333-3333-3333-3333-333333333333"
      principal_id = "44444444-4444-4444-4444-444444444444"
      client_id    = "55555555-5555-5555-5555-555555555555"
      starts_utc   = "2026-12-19T15:00:00Z"
      expires_utc  = "2026-12-19T17:00:00Z"
    }
  }

  assert {
    condition = (
      azapi_resource.gateway_denials.body.properties.suppressionEnabled &&
      azapi_resource.gateway_denials.body.properties.incidentConfiguration.createIncident &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "now() <= datetime(2026-12-19T17:00:00Z)") &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "RequestId == ${jsonencode(var.proof.request_id)}") &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "AadUserId == ${jsonencode(var.proof.principal_id)}") &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "ClientId == ${jsonencode(var.proof.client_id)}")
    )
    error_message = "Proof must restrict incident generation to the selected request, account, client and time window."
  }
}

run "reject_outside_workspace" {
  command = plan

  variables {
    subscription_id = "66666666-6666-6666-6666-666666666666"
  }

  expect_failures = [data.azapi_resource.workspace]
}

run "reject_outside_proof_window" {
  command = plan

  variables {
    proof = {
      run          = "eg-0123456789ab"
      request_id   = "33333333-3333-3333-3333-333333333333"
      principal_id = "44444444-4444-4444-4444-444444444444"
      client_id    = "55555555-5555-5555-5555-555555555555"
      starts_utc   = "2026-12-19T15:00:00Z"
      expires_utc  = "2026-12-19T17:01:00Z"
    }
  }

  expect_failures = [var.proof]
}
run "enabled_operational_rule_requires_the_bound_workspace_review" {
  command = plan

  variables {
    enabled = true
  }

  expect_failures = [azapi_resource.gateway_denials]
}

run "federated_role_case_uses_exact_policy_branch" {
  command = plan

  variables {
    proof = {
      run          = "eg-0123456789ab"
      denial_class = "federated_role"
      request_id   = "33333333-3333-3333-3333-333333333333"
      principal_id = "44444444-4444-4444-4444-444444444444"
      client_id    = "55555555-5555-5555-5555-555555555555"
      starts_utc   = "2026-12-19T15:00:00Z"
      expires_utc  = "2026-12-19T17:00:00Z"
    }
  }

  assert {
    condition = (
      strcontains(azapi_resource.gateway_denials.body.properties.query, "missing_analyst") &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "hf_models_search") &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "deny_pre_forward") &&
      strcontains(azapi_resource.gateway_denials.body.properties.query, "RequestId == ${jsonencode(var.proof.request_id)}") &&
      !strcontains(azapi_resource.gateway_denials.body.properties.query, "unapproved_tool")
    )
    error_message = "The federation rule must select the exact authenticated role denial."
  }
}
