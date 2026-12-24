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
}

run "private_frontend_with_inspected_requests_and_streaming_responses" {
  command = plan

  assert {
    condition = (
      one(azurerm_application_gateway.employee.frontend_ip_configuration).public_ip_address_id == null &&
      one(azurerm_application_gateway.employee.frontend_ip_configuration).private_ip_address == var.deployment.frontend_ip &&
      one(azurerm_application_gateway.employee.http_listener).require_sni &&
      one(azurerm_application_gateway.employee.http_listener).host_name == var.listener.hostname &&
      one(azurerm_application_gateway.employee.frontend_port).port == 443
    )
    error_message = "The employee listener must use a single private address and one exact TLS hostname."
  }

  assert {
    condition = (
      one(azurerm_application_gateway.employee.global).request_buffering_enabled &&
      !one(azurerm_application_gateway.employee.global).response_buffering_enabled &&
      azurerm_web_application_firewall_policy.employee.policy_settings[0].mode == "Prevention" &&
      azurerm_web_application_firewall_policy.employee.policy_settings[0].request_body_check &&
      length(azurerm_web_application_firewall_policy.employee.custom_rules) == 0
    )
    error_message = "Streaming must preserve request inspection and disable response buffering."
  }

  assert {
    condition = (
      one(azurerm_application_gateway.employee.backend_http_settings).host_name == var.apim.hostname &&
      one(azurerm_application_gateway.employee.backend_http_settings).sni_name == var.apim.hostname &&
      one(azurerm_application_gateway.employee.backend_http_settings).sni_validation_enabled &&
      one(azurerm_application_gateway.employee.backend_http_settings).certificate_chain_validation_enabled &&
      one(azurerm_application_gateway.employee.probe).host == var.apim.hostname
    )
    error_message = "The route and probe must use the exact APIM hostname with origin certificate validation enabled."
  }

  assert {
    condition = (
      one(azurerm_application_gateway.employee.request_routing_rule).rewrite_rule_set_name ==
      one(azurerm_application_gateway.employee.rewrite_rule_set).name &&
      length(one(one(azurerm_application_gateway.employee.rewrite_rule_set).rewrite_rule).condition) == 0 &&
      tomap({ for header in one(one(azurerm_application_gateway.employee.rewrite_rule_set).rewrite_rule).request_header_configuration :
        lower(header.header_name) => header.header_value }) == tomap({
        "x-forwarded-for"   = "{var_client_ip}"
        "x-forwarded-host"  = var.listener.hostname
        "x-forwarded-proto" = "https"
      })
    )
    error_message = "The employee routing rule must replace the three forwarded headers with gateway-derived values."
  }
}

run "lab_explicitly_enables_benign_request_block" {
  command = plan

  variables {
    synthetic_block = true
  }

  assert {
    condition = (
      one(azurerm_web_application_firewall_policy.employee.custom_rules).action == "Block" &&
      one(one(azurerm_web_application_firewall_policy.employee.custom_rules).match_conditions).operator == "Equal" &&
      toset(one(one(azurerm_web_application_firewall_policy.employee.custom_rules).match_conditions).match_values) ==
      toset(["deny-synthetic"])
    )
    error_message = "The lab-only control must be one exact-value header block."
  }
}

run "rejects_certificate_version_pin" {
  command = plan

  variables {
    listener = {
      hostname              = "employee.example.com"
      identity_id           = "/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-pilot/providers/Microsoft.ManagedIdentity/userAssignedIdentities/edge"
      certificate_secret_id = "https://pilot-example.vault.azure.net/secrets/employee/0123456789abcdef0123456789abcdef"
    }
  }

  expect_failures = [var.listener]
}

run "rejects_origin_url_override" {
  command = plan

  variables {
    apim = { hostname = "pilot-apim.azure-api.net/other" }
  }

  expect_failures = [var.apim]
}
