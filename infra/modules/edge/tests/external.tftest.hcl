mock_provider "azurerm" {}
mock_provider "azapi" {}

variables {
  deployment = {
    name                = "pilot-edge"
    region              = "eastus"
    resource_group_name = "rg-pilot"
    subnet_id           = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/virtualNetworks/pilot/subnets/edge"
    frontend_ip         = "10.0.2.250"
    workspace_id        = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.OperationalInsights/workspaces/pilot"
    tags                = { purpose = "synthetic" }
  }
  listener = {
    hostname              = "employee.example.com"
    identity_id           = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.ManagedIdentity/userAssignedIdentities/edge"
    certificate_secret_id = "https://pilot-example.vault.azure.net/secrets/employee"
  }
  apim = { hostname = "pilot-apim.azure-api.net" }
  external = {
    public_ip_id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/publicIPAddresses/edge"
    listeners = {
      partner = {
        hostname              = "partner.example.com"
        certificate_secret_id = "https://pilot-example.vault.azure.net/secrets/partner"
        apim_id               = "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-origins/providers/Microsoft.ApiManagement/service/partner-apim"
        private_endpoint_id   = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/privateEndpoints/partner"
        source_ipv4_cidrs     = ["192.0.2.0/28", "198.51.100.16/28"]
      }
      public = {
        hostname              = "public.example.com"
        certificate_secret_id = "https://pilot-example.vault.azure.net/secrets/public"
        apim_id               = "/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-origins/providers/Microsoft.ApiManagement/service/public-apim"
        private_endpoint_id   = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/privateEndpoints/public"
      }
    }
  }
}

override_data {
  override_during = plan
  target          = data.azapi_resource.external_frontend[0]
  values = {
    output = {
      location   = "eastus"
      sku        = { name = "Standard" }
      properties = { publicIPAllocationMethod = "Static", publicIPAddressVersion = "IPv4" }
    }
  }
}

override_data {
  override_during = plan
  target          = data.azapi_resource.external_apim["partner"]
  values = {
    output = { properties = {
      publicNetworkAccess = "Disabled"
      gatewayUrl          = "https://partner-apim.azure-api.net"
      privateEndpointConnections = [{ properties = {
        privateEndpoint                   = { id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/privateEndpoints/partner" }
        privateLinkServiceConnectionState = { status = "Approved" }
      } }]
    } }
  }
}

override_data {
  override_during = plan
  target          = data.azapi_resource.external_apim["public"]
  values = {
    output = { properties = {
      publicNetworkAccess = "Disabled"
      gatewayUrl          = "https://public-apim.azure-api.net"
      privateEndpointConnections = [{ properties = {
        privateEndpoint                   = { id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/privateEndpoints/public" }
        privateLinkServiceConnectionState = { status = "Approved" }
      } }]
    } }
  }
}

override_resource {
  target = azurerm_web_application_firewall_policy.employee
  values = {
    id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/pilot-edge"
  }
}

override_resource {
  target = azurerm_web_application_firewall_policy.external["partner"]
  values = {
    id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/pilot-edge-partner"
  }
}

override_resource {
  target = azurerm_web_application_firewall_policy.external["public"]
  values = {
    id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/applicationGatewayWebApplicationFirewallPolicies/pilot-edge-public"
  }
}

override_resource {
  target = azurerm_application_gateway.employee
  values = {
    id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/applicationGateways/pilot-edge"
  }
}

run "external_audiences_have_separate_routes_and_prevention" {
  command = apply

  assert {
    condition = (
      length(azurerm_application_gateway.employee.frontend_ip_configuration) == 2 &&
      length(azurerm_application_gateway.employee.http_listener) == 3 &&
      alltrue([for listener in azurerm_application_gateway.employee.http_listener :
        listener.require_sni && listener.protocol == "Https" && listener.frontend_port_name == "https"
      ]) &&
      tomap({ for listener in azurerm_application_gateway.employee.http_listener : listener.host_name => listener.frontend_ip_configuration_name })
      == tomap({ "employee.example.com" = "employee-private", "partner.example.com" = "external-ipv4", "public.example.com" = "external-ipv4" })
    )
    error_message = "One shared gateway must keep the employee listener private and bind exact HTTPS names to the external IPv4 frontend."
  }
  assert {
    condition = (
      one([for route in azurerm_application_gateway.employee.request_routing_rule : route.backend_address_pool_name if route.http_listener_name == "external-partner"]) == "external-partner-apim" &&
      one([for route in azurerm_application_gateway.employee.request_routing_rule : route.backend_address_pool_name if route.http_listener_name == "external-public"]) == "external-public-apim" &&
      alltrue([for settings in azurerm_application_gateway.employee.backend_http_settings :
        settings.host_name == settings.sni_name && settings.sni_validation_enabled && settings.certificate_chain_validation_enabled
      ]) &&
      toset(flatten([for pool in azurerm_application_gateway.employee.backend_address_pool : tolist(pool.fqdns)]))
      == toset(["pilot-apim.azure-api.net", "partner-apim.azure-api.net", "public-apim.azure-api.net"])
    )
    error_message = "External routes must use distinct APIM origins with host and certificate validation."
  }
  assert {
    condition = (
      one([for listener in azurerm_application_gateway.employee.http_listener : listener.firewall_policy_id if listener.name == "external-partner"]) == azurerm_web_application_firewall_policy.external["partner"].id &&
      one([for listener in azurerm_application_gateway.employee.http_listener : listener.firewall_policy_id if listener.name == "external-public"]) == azurerm_web_application_firewall_policy.external["public"].id &&
      length(azurerm_web_application_firewall_policy.external) == 2 &&
      alltrue([for policy in azurerm_web_application_firewall_policy.external :
        policy.policy_settings[0].mode == "Prevention" && policy.policy_settings[0].request_body_check
      ]) &&
      one(azurerm_web_application_firewall_policy.external["partner"].custom_rules).action == "Block" &&
      one(one(azurerm_web_application_firewall_policy.external["partner"].custom_rules).match_conditions).negation_condition &&
      one(one(azurerm_web_application_firewall_policy.external["partner"].custom_rules).match_conditions).operator == "IPMatch" &&
      one(one(one(azurerm_web_application_firewall_policy.external["partner"].custom_rules).match_conditions).match_variables).variable_name == "RemoteAddr" &&
      length(azurerm_web_application_firewall_policy.external["public"].custom_rules) == 0
    )
    error_message = "Partner source restrictions must block excluded peers while leaving managed prevention enabled for both audiences."
  }
}

run "rejects_publicly_reachable_apim_origin" {
  command = plan

  override_data {
    override_during = plan
    target          = data.azapi_resource.external_apim["public"]
    values = {
      output = { properties = {
        publicNetworkAccess = "Enabled"
        gatewayUrl          = "https://public-apim.azure-api.net"
        privateEndpointConnections = [{ properties = {
          privateEndpoint                   = { id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/privateEndpoints/public" }
          privateLinkServiceConnectionState = { status = "Approved" }
        } }]
      } }
    }
  }

  expect_failures = [data.azapi_resource.external_apim["public"]]
}

run "rejects_frontend_from_wrong_region" {
  command = plan

  override_data {
    override_during = plan
    target          = data.azapi_resource.external_frontend[0]
    values = {
      output = {
        location   = "westus"
        sku        = { name = "Standard" }
        properties = { publicIPAllocationMethod = "Static", publicIPAddressVersion = "IPv4" }
      }
    }
  }

  expect_failures = [data.azapi_resource.external_frontend[0]]
}

run "rejects_unapproved_private_endpoint" {
  command = plan

  override_data {
    override_during = plan
    target          = data.azapi_resource.external_apim["partner"]
    values = {
      output = { properties = {
        publicNetworkAccess = "Disabled"
        gatewayUrl          = "https://partner-apim.azure-api.net"
        privateEndpointConnections = [{ properties = {
          privateEndpoint                   = { id = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.Network/privateEndpoints/public" }
          privateLinkServiceConnectionState = { status = "Approved" }
        } }]
      } }
    }
  }

  expect_failures = [data.azapi_resource.external_apim["partner"]]
}
