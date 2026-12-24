mock_provider "azurerm" {}

run "disposable_budget" {
  command = plan

  variables {
    resource_group_id = "/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/rg-eg-123456789abc"
    contact_email     = "operator@example.com"
    month_start_utc   = "2026-12-01T00:00:00Z"
  }

  assert {
    condition = (
      azurerm_consumption_budget_resource_group.run.amount == 100 &&
      toset([for n in azurerm_consumption_budget_resource_group.run.notification : n.threshold]) == toset([50, 75, 100, 125, 150]) &&
      alltrue([for n in azurerm_consumption_budget_resource_group.run.notification :
        n.enabled && n.threshold_type == "Actual" && n.operator == "GreaterThanOrEqualTo"
      ])
    )
    error_message = "The lab budget must notify at $50, $75, $100, $125 and $150 actual spend."
  }
}

run "reject_shared_group" {
  command = plan

  variables {
    resource_group_id = "/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/production"
    contact_email     = "operator@example.com"
    month_start_utc   = "2026-12-01T00:00:00Z"
  }

  expect_failures = [var.resource_group_id]
}
