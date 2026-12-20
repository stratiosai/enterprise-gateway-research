mock_provider "azapi" {
  mock_data "azapi_resource" {
    defaults = { output = { properties = { pricingTier = "Free" } } }
  }
}

variables {
  tenant_id       = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
  subscription_id = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
}

run "empty_configuration_has_no_resources_or_budget_reads" {
  command = plan

  assert {
    condition     = length(azapi_resource.pricing) == 0 && length(azapi_resource.api_collection) == 0 && length(data.azapi_resource.budget) == 0
    error_message = "The default configuration should leave the subscription alone."
  }
}

run "requires_fresh_cost_and_notification_evidence_for_paid_plan" {
  command = plan

  variables {
    plans = { AI = { tier = "Standard", expected_live_tier = "Free" } }
  }

  expect_failures = [azapi_resource.pricing]
}

run "restore_paid_api_plan_without_a_new_cost_review" {
  command = plan

  variables {
    plans = { Api = { tier = "Free", expected_live_tier = "Standard" } }
  }

  override_data {
    target = data.azapi_resource.pricing["Api"]
    values = { output = { properties = { pricingTier = "Standard", subPlan = "P1" } } }
  }

  assert {
    condition     = azapi_resource.pricing["Api"].body.properties == { pricingTier = "Free" }
    error_message = "Rollback should restore the Free baseline without changing a separate plan."
  }
}

run "reject_existing_extension_drift_on_rollback" {
  command = plan

  variables {
    plans = { AI = { tier = "Free", expected_live_tier = "Standard" } }
  }

  override_data {
    target = data.azapi_resource.pricing["AI"]
    values = { output = { properties = {
      pricingTier = "Standard", extensions = [{ name = "AIPromptEvidence", isEnabled = "True" }]
    } } }
  }

  expect_failures = [azapi_resource.pricing]
}
