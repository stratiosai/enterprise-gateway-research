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

mock_provider "azapi" {}

variables {
  tenant_id       = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  subscription_id = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  publisher_email = "lab@example.invalid"
  run             = "eg-123456789abc"
  region          = "eastus"
  expires_at      = "2026-12-20T04:00:00Z"
}

run "initial_foundation_has_no_probe" {
  command = plan

  assert {
    condition = (
      azapi_resource.gateway.body.sku.name == "StandardV2" &&
      azapi_resource.gateway.body.sku.capacity == 1 &&
      azapi_resource.gateway.body.properties.virtualNetworkType == "External" &&
      azapi_resource.storage.body.properties.publicNetworkAccess == "Disabled" &&
      azapi_resource.storage.body.properties.allowSharedKeyAccess == false &&
      azurerm_role_assignment.private_origin.role_definition_name == "Storage Blob Data Reader" &&
      length(azapi_update_resource.disable_public_gateway) == 0 &&
      length(azurerm_api_management_api_operation.probe) == 0
    )
    error_message = "Use one Standard v2 unit and private storage. Start with the deny policy and no probe."
  }

  assert {
    condition = (
      one(one(azurerm_subnet.integration.delegation).service_delegation).name == "Microsoft.Web/serverFarms" &&
      length(azurerm_subnet.endpoints.delegation) == 0 &&
      azurerm_subnet.clients.name == "private-test-clients" &&
      toset(one(azurerm_private_endpoint.endpoint["gateway"].private_service_connection).subresource_names) == toset(["Gateway"]) &&
      toset(one(azurerm_private_endpoint.endpoint["storage"].private_service_connection).subresource_names) == toset(["blob"]) &&
      azurerm_private_dns_zone.endpoint["gateway"].name == "privatelink.azure-api.net" &&
      azurerm_private_dns_zone.endpoint["storage"].name == "privatelink.blob.core.windows.net"
    )
    error_message = "Use separate integration and endpoint subnets with service-specific DNS links."
  }
}

run "disable_gateway_public_access_without_probe" {
  command = plan
  variables {
    private_only = true
  }

  assert {
    condition = (
      length(data.azapi_resource.approved_endpoint) == 2 &&
      azapi_update_resource.disable_public_gateway[0].body.properties.publicNetworkAccess == "Disabled" &&
      length(azurerm_api_management_api.probe) == 0
    )
    error_message = "Approve both private endpoints before disabling public access."
  }
}

run "reject_probe_with_public_network_access" {
  command = plan
  variables {
    publish_probe = true
  }
  expect_failures = [azapi_resource.gateway]
}

run "publish_only_after_readback" {
  command = plan
  variables {
    private_only  = true
    publish_probe = true
  }

  assert {
    condition = (
      length(data.azapi_resource.closed_gateway) == 1 &&
      length(azurerm_api_management_api_operation.probe) == 1 &&
      azurerm_api_management_api_operation.probe[0].method == "GET" &&
      azurerm_api_management_api_operation.probe[0].url_template == "/probe"
    )
    error_message = "Publish only the bounded probe operation after checking gateway isolation."
  }
}
