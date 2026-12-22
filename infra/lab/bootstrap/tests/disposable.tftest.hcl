mock_provider "azurerm" {
  mock_resource "azurerm_resource_group" {
    override_during = plan
    defaults = {
      id = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc"
    }
  }
  mock_resource "azurerm_consumption_budget_resource_group" {
    override_during = plan
    defaults = {
      id = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc/providers/Microsoft.Consumption/budgets/gateway-lab-100"
    }
  }
}

variables {
  subscription_id         = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  tenant_id               = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  run                     = "eg-123456789abc"
  region                  = "eastus"
  expires_at              = "2026-12-20T04:00:00Z"
  month_start_utc         = "2026-12-01T00:00:00Z"
  notification_amount_usd = 100
  contact_email           = "operator@example.com"
}

run "bind_disposable_budget_to_run_group" {
  command = plan

  assert {
    condition = (
      azurerm_resource_group.run.name == "rg-eg-123456789abc" &&
      azurerm_resource_group.run.location == var.region &&
      azurerm_resource_group.run.tags == tomap({
        purpose    = "enterprise-gateway-disposable-lab"
        run        = var.run
        expires_at = var.expires_at
      }) &&
      startswith(output.budget_id, "${azurerm_resource_group.run.id}/")
    )
    error_message = "The foundation must bind the budget to the disposable group and lease."
  }
}

run "reject_wrong_notification_base" {
  command = plan

  variables {
    notification_amount_usd = 50
  }

  expect_failures = [var.notification_amount_usd]
}
