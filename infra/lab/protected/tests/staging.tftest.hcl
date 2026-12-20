mock_provider "azurerm" {
  mock_data "azurerm_resource_group" {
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
  mock_data "azapi_resource" {
    defaults = {
      output = {
        properties = { configuration = { ingress = { fqdn = "catalog.some-environment.eastus.azurecontainerapps.io" } } }
        tags       = { run = "eg-123456789abc" }
      }
    }
  }
}
mock_provider "azuread" {
  mock_data "azuread_service_principal" {
    defaults = {
      object_id    = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
      app_role_ids = { "Gateway.Forward" = "ffffffff-ffff-ffff-ffff-ffffffffffff" }
    }
  }
}

variables {
  run                     = "eg-123456789abc"
  tenant_id               = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  subscription_id         = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  expires_at              = "2026-12-20T04:00:00Z"
  publisher_email         = "operator@example.com"
  catalog_app_id          = "dddddddd-dddd-dddd-dddd-dddddddddddd"
  catalog_principal_id    = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
  catalog_gateway_role_id = "ffffffff-ffff-ffff-ffff-ffffffffffff"
  public_client_id        = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
}

run "default_deny_foundation" {
  command = plan

  assert {
    condition = (
      azurerm_api_management.lab.sku_name == "Developer_1" &&
      strcontains(azurerm_api_management_policy.foundation.xml_content, "403") &&
      length(azapi_resource.catalog) == 0 &&
      length(azurerm_api_management_api_policy.catalog) == 0
    )
    error_message = "The foundation must use one Developer unit and publish no route."
  }
}

run "attach_catalog" {
  command = plan

  variables {
    catalog_origin = "https://catalog.some-environment.eastus.azurecontainerapps.io"
  }

  assert {
    condition = (
      length(azapi_resource.catalog) == 1 &&
      length(azurerm_api_management_api_policy.catalog) == 1 &&
      one(azurerm_api_management_api_diagnostic.catalog[0].frontend_request).body_bytes == 0 &&
      one(azurerm_api_management_api_diagnostic.catalog[0].backend_request).body_bytes == 0
    )
    error_message = "Attach one protected route without request body logging."
  }
}
