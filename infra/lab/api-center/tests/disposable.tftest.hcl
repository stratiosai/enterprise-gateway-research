mock_provider "azurerm" {
  mock_data "azurerm_resource_group" {
    override_during = plan
    defaults = {
      id       = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc"
      location = "eastus"
      tags = {
        purpose    = "enterprise-gateway-disposable-lab"
        run        = "eg-123456789abc"
        expires_at = "2026-12-20T04:00:00Z"
      }
    }
  }
}

mock_provider "azapi" {
  mock_resource "azapi_resource" {
    override_during = plan
    defaults = {
      id     = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiCenter/services/eg-123456789abc-inventory"
      output = { sku = { name = "Free" } }
    }
  }
}

variables {
  subscription_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  tenant_id       = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  run             = "eg-123456789abc"
  expires_at      = "2026-12-20T04:00:00Z"
}

run "free_catalog_on_bound_group" {
  command = plan

  assert {
    condition     = output.catalog.plan == "Free" && endswith(output.catalog.id, "/rg-eg-123456789abc/providers/Microsoft.ApiCenter/services/eg-123456789abc-inventory")
    error_message = "The disposable root must publish the Free center in the exact run group."
  }
}

run "reject_other_lease" {
  command = plan

  variables {
    expires_at = "2026-12-20T05:00:00Z"
  }

  expect_failures = [data.azurerm_resource_group.run]
}
