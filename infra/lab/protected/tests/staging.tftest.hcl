mock_provider "azurerm" {
  mock_resource "azurerm_user_assigned_identity" {
    override_during = plan
    defaults = {
      client_id    = "12345678-1234-1234-1234-123456789abc"
      principal_id = "87654321-4321-4321-4321-cba987654321"
      id           = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ManagedIdentity/userAssignedIdentities/eg-123456789abc-gateway"
    }
  }

  mock_resource "azurerm_api_management" {
    override_during = plan
    defaults = {
      id = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiManagement/service/eg-123456789abc-apim"
    }
  }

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
      length(module.catalog_route) == 0 && length(azapi_resource.federation) == 0 &&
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
      length(module.catalog_route) == 1 &&
      azurerm_api_management_backend.catalog[0].url == var.catalog_origin &&
      module.catalog_route[0].properties.backendId == "catalog" &&
      module.catalog_route[0].properties.mcpProperties.endpoints.mcp.uriTemplate == "/mcp" &&
      length(azurerm_api_management_api_policy.catalog) == 1 &&
      strcontains(azurerm_api_management_api_policy.catalog[0].xml_content, "subject == Guid.Empty") &&
      strcontains(azurerm_api_management_api_policy.catalog[0].xml_content, "mcp.lifecycle") &&
      !strcontains(lower(azurerm_api_management_api_policy.catalog[0].xml_content), "/subscriptions/") &&
      strcontains(azurerm_api_management_api_policy.catalog[0].xml_content, "gatewayResourceId") &&
      strcontains(azurerm_api_management_api_policy.catalog[0].xml_content, " + \"/\" + \"subscriptions\"") &&
      strcontains(azurerm_api_management_api_policy.catalog[0].xml_content, "policy == \"mcp-verify-caller\"") &&
      one(azurerm_api_management_api_diagnostic.catalog[0].frontend_request).body_bytes == 0 &&
      one(azurerm_api_management_api_diagnostic.catalog[0].backend_request).body_bytes == 0
    )
    error_message = "Attach one protected route without request body logging."
  }
}


run "attach_federation_route" {
  command = plan

  override_data {
    target = data.azapi_resource.federation_origin[0]
    values = {
      output = {
        properties = { configuration = { ingress = { fqdn = "federation.some-environment.eastus.azurecontainerapps.io" } } }
        tags = {
          purpose    = "enterprise-gateway-disposable-lab"
          run        = "eg-123456789abc"
          expires_at = "2026-12-20T04:00:00Z"
        }
      }
    }
  }

  variables {
    federation = {
      origin = "https://federation.some-environment.eastus.azurecontainerapps.io"
      client_ids = [
        "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        "11111111-1111-1111-1111-111111111111",
        "22222222-2222-2222-2222-222222222222",
      ]
    }
  }

  assert {
    condition = (
      length(module.catalog_route) == 0 &&
      azapi_resource.federation[0].name == "hf-lab" &&
      azurerm_api_management_backend.federation[0].url == var.federation.origin &&
      azapi_resource.federation[0].body.properties.backendId == "hf-lab" &&
      azapi_resource.federation[0].body.properties.mcpProperties.endpoints.mcp.uriTemplate == "/mcp" &&
      strcontains(azurerm_api_management_api_policy.federation[0].xml_content, "subject == Guid.Empty") &&
      strcontains(azurerm_api_management_api_policy.federation[0].xml_content, "mcp.lifecycle") &&
      !strcontains(lower(azurerm_api_management_api_policy.federation[0].xml_content), "/subscriptions/") &&
      strcontains(azurerm_api_management_api_policy.federation[0].xml_content, "gatewayResourceId") &&
      strcontains(azurerm_api_management_api_policy.federation[0].xml_content, " + \"/\" + \"subscriptions\"") &&
      strcontains(azurerm_api_management_api_policy.federation[0].xml_content, "reason == \"RateLimitExceeded\"") &&
      one(azurerm_api_management_api_diagnostic.federation[0].frontend_request).body_bytes == 0 &&
      one(azurerm_api_management_api_diagnostic.federation[0].backend_response).body_bytes == 0 &&
      length(local.federation_revision) == 64
    )
    error_message = "Publish a separately scoped MCP fixture with a bound origin, diagnostics and no payload logging."
  }
}

run "reject_federation_origin_outside_run" {
  command = plan

  override_data {
    target = data.azapi_resource.federation_origin[0]
    values = {
      output = {
        properties = { configuration = { ingress = { fqdn = "federation.some-environment.eastus.azurecontainerapps.io" } } }
        tags = {
          purpose    = "enterprise-gateway-disposable-lab"
          run        = "eg-123456789abc"
          expires_at = "2026-12-20T04:00:00Z"
        }
      }
    }
  }

  variables {
    federation = {
      origin     = "https://other.some-environment.eastus.azurecontainerapps.io"
      client_ids = ["aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"]
    }
  }

  expect_failures = [azapi_resource.federation]
}

run "foundation_rehearsal_has_no_directory_assignment_or_route" {
  command = plan

  variables {
    catalog_app_id          = null
    catalog_principal_id    = null
    catalog_gateway_role_id = null
    public_client_id        = null
  }

  assert {
    condition = (
      length(data.azuread_service_principal.catalog) == 0 &&
      length(azuread_app_role_assignment.forward) == 0 &&
      length(module.catalog_route) == 0 && length(azapi_resource.federation) == 0 &&
      azurerm_api_management.lab.sku_name == "Developer_1" &&
      azurerm_monitor_diagnostic_setting.gateway.log_analytics_destination_type == "Dedicated" &&
      toset([for log in azurerm_monitor_diagnostic_setting.gateway.enabled_log : log.category]) == toset(["GatewayLogs", "GatewayMCPLogs"])
    )
    error_message = "An unbound lab foundation must have only APIM, its identity and diagnostics."
  }
}

run "foundation_rehearsal_refuses_unbound_route" {
  command = plan

  variables {
    catalog_app_id          = null
    catalog_principal_id    = null
    catalog_gateway_role_id = null
    public_client_id        = null
    catalog_origin          = "https://catalog.some-environment.eastus.azurecontainerapps.io"
  }

  expect_failures = [azurerm_api_management.lab]
}

run "agent365_basic_v2_keeps_gateway_closed_before_publication" {
  command = plan

  variables {
    agent365_server_control = true
  }

  assert {
    condition = (
      azurerm_api_management.lab.sku_name == "BasicV2_1" &&
      length(module.catalog_route) == 0 &&
      length(module.agent365_control_route) == 0 &&
      strcontains(azurerm_api_management_policy.foundation.xml_content, "403")
    )
    error_message = "The one-unit Agent 365 gateway must start in default deny without either route."
  }
}

run "agent365_publishes_an_independently_addressable_protected_control" {
  command = plan

  variables {
    agent365_server_control = true
    catalog_origin          = "https://catalog.some-environment.eastus.azurecontainerapps.io"
  }

  assert {
    condition = (
      azurerm_api_management.lab.sku_name == "BasicV2_1" &&
      module.catalog_route[0].properties.path == "catalog" &&
      module.agent365_control_route[0].properties.path == "agent365-control" &&
      module.agent365_control_route[0].properties.backendId == module.catalog_route[0].properties.backendId &&
      strcontains(azurerm_api_management_api_policy.agent365_control[0].xml_content, "validate-azure-ad-token") &&
      strcontains(azurerm_api_management_api_policy.agent365_control[0].xml_content, "agent365-control")
    )
    error_message = "The unrelated branch must have its own API and authentication policy on the same protected origin."
  }
}

run "seed_legacy_routes" {
  command   = apply
  state_key = "legacy_mcp_migration"

  module {
    source = "./tests/legacy-mcp-state"
  }
}

run "move_existing_routes" {
  command   = plan
  state_key = "legacy_mcp_migration"

  variables {
    agent365_server_control = true
    catalog_origin          = "https://catalog.some-environment.eastus.azurecontainerapps.io"
  }

  assert {
    condition = (
      module.catalog_route[0].id == run.seed_legacy_routes.catalog_id &&
      module.agent365_control_route[0].id == run.seed_legacy_routes.agent365_control_id
    )
    error_message = "Both MCP resources must retain their pre-module Terraform identities."
  }
}
