mock_provider "azurerm" {}
mock_provider "azapi" {}
mock_provider "azuread" {}

variables {
  run                  = "eg-123456789abc"
  tenant_id            = "11111111-1111-4111-8111-111111111111"
  subscription_id      = "22222222-2222-4222-8222-222222222222"
  expires_at           = "2099-01-01T00:00:00Z"
  gateway_principal_id = "77777777-7777-4777-8777-777777777777"
  transport = {
    image_digest    = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    app_id          = "33333333-3333-4333-8333-333333333333"
    principal_id    = "44444444-4444-4444-8444-444444444444"
    gateway_role_id = "55555555-5555-4555-8555-555555555555"
    public_client   = "66666666-6666-4666-8666-666666666666"
  }
}

override_data {
  override_during = plan
  target          = data.azurerm_resource_group.run
  values = {
    id       = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc"
    location = "eastus"
    tags     = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
  }
}
override_data {
  override_during = plan
  target          = data.azurerm_user_assigned_identity.gateway
  values = {
    id           = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ManagedIdentity/userAssignedIdentities/eg-123456789abc-gateway"
    principal_id = "77777777-7777-4777-8777-777777777777"
    client_id    = "88888888-8888-4888-8888-888888888888"
  }
}
override_data {
  override_during = plan
  target          = data.azapi_resource.gateway
  values = {
    id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiManagement/service/eg-123456789abc-apim"
    output = {
      sku  = { name = "Developer" }
      tags = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
      properties = {
        gatewayUrl         = "https://eg-123456789abc-apim.azure-api.net"
        publicIPAddresses  = ["192.0.2.9"]
        virtualNetworkType = "None"
      }
      identity = { userAssignedIdentities = {
        "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ManagedIdentity/userAssignedIdentities/eg-123456789abc-gateway" = {}
      } }
    }
  }
}
override_data {
  override_during = plan
  target          = data.azurerm_container_registry.run
  values = {
    id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ContainerRegistry/registries/eg123456789abcacr"
    sku           = "Basic"
    admin_enabled = false
    login_server  = "eg123456789abcacr.azurecr.io"
    tags          = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
  }
}
override_data {
  override_during = plan
  target          = data.azurerm_container_app_environment.run
  values = {
    id       = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.App/managedEnvironments/eg-123456789abc-apps"
    location = "eastus"
    tags     = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
  }
}
override_data {
  override_during = plan
  target          = data.azuread_service_principal.transport
  values = {
    object_id                   = "44444444-4444-4444-8444-444444444444"
    display_name                = "eg-123456789abc-transport"
    app_role_ids                = { "Gateway.Forward" = "55555555-5555-4555-8555-555555555555" }
    oauth2_permission_scope_ids = { "Transport.Probe" = "99999999-9999-4999-8999-999999999999" }
  }
}
override_data {
  override_during = plan
  target          = data.azapi_resource.logger[0]
  values = {
    id     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiManagement/service/eg-123456789abc-apim/loggers/protected-read"
    output = { properties = { loggerType = "applicationInsights" } }
  }
}
override_resource {
  override_during = plan
  target          = module.transport.azurerm_container_app.service
  values = {
    id       = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.App/containerApps/eg-123456789abc-transport"
    location = "eastus"
    ingress  = { fqdn = "eg-123456789abc-transport.mock.eastus.azurecontainerapps.io" }
  }
}

run "plans_a_single_developer_sse_fixture" {
  command = plan
  assert {
    condition = (
      output.transport.url == "https://eg-123456789abc-apim.azure-api.net/transport/mcp" &&
      output.transport.origin == "https://eg-123456789abc-transport.mock.eastus.azurecontainerapps.io" &&
      azurerm_api_management_api_operation.invoke.method == "POST" &&
      azurerm_api_management_api_operation.metadata.method == "GET" &&
      strcontains(azurerm_api_management_api_operation_policy.invoke.xml_content, "buffer-response=\"false\"") &&
      strcontains(azurerm_api_management_api_operation_policy.invoke.xml_content, "X-Transport-Gateway-Request-Id") &&
      strcontains(azurerm_api_management_api_operation_policy.invoke.xml_content, "X-MCP-Request-Id") &&
      !strcontains(azurerm_api_management_api_operation_policy.invoke.xml_content, "X-Lab-Transport-Preflight") &&
      strcontains(azurerm_api_management_api_operation_policy.metadata.xml_content, "authorization_servers")
    )
    error_message = "Expose only synthetic metadata and a protected, unbuffered operation with exact correlation."
  }
  assert {
    condition = (
      azurerm_role_assignment.pull.scope == data.azurerm_container_registry.run.id &&
      azurerm_role_assignment.pull.role_definition_name == "AcrPull" &&
      azuread_app_role_assignment.gateway.app_role_id == var.transport.gateway_role_id &&
      azuread_app_role_assignment.gateway.principal_object_id == data.azurerm_user_assigned_identity.gateway.principal_id &&
      one(azurerm_api_management_api_diagnostic.transport[0].frontend_request).body_bytes == 0 &&
      one(azurerm_api_management_api_diagnostic.transport[0].frontend_response).body_bytes == 0 &&
      one(azurerm_api_management_api_diagnostic.transport[0].backend_request).body_bytes == 0 &&
      one(azurerm_api_management_api_diagnostic.transport[0].backend_response).body_bytes == 0
    )
    error_message = "Use the isolated pull identity and Gateway.Forward grant without body logging."
  }
}

run "rejects_non_developer_gateway" {
  command = plan
  override_data {
    override_during = plan
    target          = data.azapi_resource.gateway
    values          = { output = { sku = { name = "Consumption" } } }
  }
  expect_failures = [data.azapi_resource.gateway]
}

run "rejects_a_different_transport_principal" {
  command = plan
  override_data {
    override_during = plan
    target          = data.azuread_service_principal.transport
    values = {
      object_id                   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
      display_name                = "another-app"
      app_role_ids                = { "Gateway.Forward" = "55555555-5555-4555-8555-555555555555" }
      oauth2_permission_scope_ids = { "Transport.Probe" = "99999999-9999-4999-8999-999999999999" }
    }
  }
  expect_failures = [data.azuread_service_principal.transport]
}

run "plans_private_standard_v2_stream" {
  command = plan

  variables {
    private_edge = {
      listener_host      = "employee.lab.example"
      workspace_id       = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.OperationalInsights/workspaces/reviewed-stream"
      environment_id     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.App/managedEnvironments/eg-123456789abc-stream-apps"
      environment_domain = "mock.eastus.azurecontainerapps.io"
      integration_id     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.Network/virtualNetworks/eg-123456789abc-network/subnets/apim-integration"
    }
  }

  override_data {
    target = data.azapi_resource.edge_logger[0]
    values = {
      id     = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiManagement/service/eg-123456789abc-network-apim/loggers/azuremonitor"
      output = { properties = { loggerType = "azureMonitor" } }
    }
  }

  override_data {
    target = data.azurerm_user_assigned_identity.gateway
    values = {
      id           = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ManagedIdentity/userAssignedIdentities/eg-123456789abc-network-gateway"
      principal_id = "77777777-7777-4777-8777-777777777777"
      client_id    = "88888888-8888-4888-8888-888888888888"
    }
  }

  override_data {
    target = data.azapi_resource.gateway
    values = {
      id = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiManagement/service/eg-123456789abc-network-apim"
      output = {
        sku  = { name = "StandardV2" }
        tags = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
        properties = {
          gatewayUrl          = "https://eg-123456789abc-network-apim.azure-api.net"
          virtualNetworkType  = "External"
          publicNetworkAccess = "Disabled"
          virtualNetworkConfiguration = {
            subnetResourceId = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.Network/virtualNetworks/eg-123456789abc-network/subnets/apim-integration"
          }
        }
        identity = { userAssignedIdentities = {
          "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ManagedIdentity/userAssignedIdentities/eg-123456789abc-network-gateway" = {}
        } }
      }
    }
  }

  override_data {
    target = data.azurerm_container_app_environment.run
    values = {
      id                             = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.App/managedEnvironments/eg-123456789abc-stream-apps"
      default_domain                 = "mock.eastus.azurecontainerapps.io"
      internal_load_balancer_enabled = true
      public_network_access          = "Disabled"
      location                       = "eastus"
      tags                           = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
    }
  }

  assert {
    condition = (
      output.transport.url == "https://employee.lab.example/transport/mcp" &&
      strcontains(azurerm_api_management_api_operation_policy.metadata.xml_content, "https://employee.lab.example/transport/mcp") &&
      azurerm_api_management_api.transport.api_management_name == "eg-123456789abc-network-apim" &&
      strcontains(azurerm_api_management_api_operation_policy.invoke.xml_content, "X-Lab-Transport-Preflight") &&
      strcontains(azurerm_api_management_api_operation_policy.invoke.xml_content, "${output.transport.origin}/healthz") &&
      length(azurerm_api_management_api_diagnostic.transport) == 0 &&
      one(azapi_resource.edge_api_diagnostic).name == "azuremonitor" &&
      one(azapi_resource.edge_api_diagnostic).body.properties.loggerId == data.azapi_resource.edge_logger[0].id &&
      !contains(keys(one(azapi_resource.edge_api_diagnostic).body.properties), "operationNameFormat") &&
      one(azapi_resource.edge_api_diagnostic).body.properties.sampling.percentage == 100 &&
      one(azapi_resource.edge_api_diagnostic).body.properties.frontend.request.body.bytes == 0 &&
      one(azurerm_monitor_diagnostic_setting.edge_transport).log_analytics_workspace_id == var.private_edge.workspace_id &&
      one(one(azurerm_monitor_diagnostic_setting.edge_transport).enabled_log).category == "GatewayLogs"
    )
    error_message = "Bind consumer metadata to the employee listener and record metadata-only GatewayLogs in the reviewed workspace."
  }
}
