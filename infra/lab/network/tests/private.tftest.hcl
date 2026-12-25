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
      strcontains(azurerm_api_management_policy.deny.xml_content, "403") &&
      length(azapi_update_resource.disable_public_gateway) == 0 &&
      length(azurerm_api_management_api_operation.probe) == 0 &&
      length(azurerm_linux_virtual_machine.runner) == 0 &&
      length(module.employee_edge) == 0 &&
      length(azurerm_container_app_environment.stream_runtime) == 0 &&
      azurerm_subnet.endpoints.private_endpoint_network_policies == "Disabled"
    )
    error_message = "Use one Standard v2 unit and private storage. Start with the deny policy and no probe."
  }

  assert {
    condition = (
      one(one(azurerm_subnet.integration.delegation).service_delegation).name == "Microsoft.Web/serverFarms" &&
      toset(one(one(azurerm_subnet.integration.delegation).service_delegation).actions) == toset(["Microsoft.Network/virtualNetworks/subnets/action"]) &&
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

run "edge_foundation_isolates_private_endpoint_ingress" {
  command = plan

  variables {
    edge_perimeter = true
  }

  assert {
    condition = (
      azurerm_subnet.endpoints.private_endpoint_network_policies == "NetworkSecurityGroupEnabled" &&
      one(one(one(azurerm_subnet.edge).delegation).service_delegation).name == "Microsoft.Network/applicationGateways" &&
      toset([for rule in one(azurerm_network_security_group.edge_endpoints).security_rule : rule.name]) ==
      toset(["allow-edge-and-apim-integration", "deny-other-endpoint-ingress"]) &&
      toset(one([for rule in one(azurerm_network_security_group.edge_endpoints).security_rule : rule
        if rule.access == "Allow"
      ]).source_address_prefixes) == toset(["10.84.25.96/27", "10.84.25.0/27"]) &&
      length(azurerm_subnet_network_security_group_association.edge_endpoints) == 1 &&
      length(module.employee_edge) == 0
    )
    error_message = "The edge profile must limit endpoint traffic before provisioning the WAF."
  }
}

run "employee_edge_attaches_to_closed_gateway" {
  command = plan

  override_resource {
    override_during = plan
    target          = azapi_resource.gateway
    values          = { id = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc/providers/Microsoft.ApiManagement/service/eg-123456789abc-network-apim" }
  }

  variables {
    edge_perimeter = true
    private_only   = true
    publish_probe  = true
    employee_edge = {
      hostname              = "employee.example.com"
      certificate_secret_id = "https://pilot-example.vault.azure.net/secrets/employee"
      identity_id           = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-approved/providers/Microsoft.ManagedIdentity/userAssignedIdentities/edge"
      workspace_id          = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-approved/providers/Microsoft.OperationalInsights/workspaces/edge"
    }
  }

  assert {
    condition = (
      length(module.employee_edge) == 1 &&
      one(azurerm_monitor_diagnostic_setting.employee_apim).name == "employee-stream-gateway" &&
      one(azurerm_monitor_diagnostic_setting.employee_apim).target_resource_id == azapi_resource.gateway.id &&
      one(azurerm_monitor_diagnostic_setting.employee_apim).log_analytics_workspace_id == var.employee_edge.workspace_id &&
      one(one(azurerm_monitor_diagnostic_setting.employee_apim).enabled_log).category == "GatewayLogs" &&
      length(data.azapi_resource.closed_gateway) == 1 &&
      length(data.azapi_resource.approved_endpoint) == 2 &&
      output.employee_edge_proof.listener_ip == "10.84.25.126" &&
      output.employee_edge_proof.gateway_host == "eg-123456789abc-network-apim.azure-api.net"
    )
    error_message = "The employee edge must attach only to the private run-owned gateway."
  }
}

run "employee_stream_runtime_has_private_ingress_and_scoped_publishing" {
  command = plan

  variables {
    edge_perimeter = true
    private_only   = true
    publish_probe  = true
    employee_edge = {
      hostname              = "employee.example.com"
      certificate_secret_id = "https://pilot-example.vault.azure.net/secrets/employee"
      identity_id           = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-approved/providers/Microsoft.ManagedIdentity/userAssignedIdentities/edge"
      workspace_id          = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-approved/providers/Microsoft.OperationalInsights/workspaces/edge"
    }
    stream_runtime = { image_publisher_id = "11111111-1111-1111-1111-111111111111" }
  }

  assert {
    condition = (
      one(azurerm_subnet.stream_runtime).address_prefixes == tolist(["10.84.25.128/27"]) &&
      one(one(one(azurerm_subnet.stream_runtime).delegation).service_delegation).name == "Microsoft.App/environments" &&
      one(azurerm_container_app_environment.stream_runtime).internal_load_balancer_enabled &&
      one(azurerm_container_app_environment.stream_runtime).public_network_access == "Disabled" &&
      one(azurerm_container_app_environment.stream_runtime).log_analytics_workspace_id == var.employee_edge.workspace_id &&
      one(azurerm_container_app_environment.stream_runtime).infrastructure_resource_group_name == "rg-eg-123456789abc-stream-infra" &&
      one(one(azurerm_container_app_environment.stream_runtime).workload_profile).workload_profile_type == "Consumption"
    )
    error_message = "Use the internal Consumption environment with a dedicated subnet and approved edge workspace."
  }

  assert {
    condition = (
      !one(azurerm_private_dns_zone_virtual_network_link.stream_runtime).registration_enabled &&
      one(azurerm_private_dns_a_record.stream_runtime).name == "*" &&
      one(azurerm_container_registry.stream_runtime).sku == "Basic" &&
      !one(azurerm_container_registry.stream_runtime).admin_enabled &&
      !one(azurerm_container_registry.stream_runtime).anonymous_pull_enabled &&
      one(azurerm_container_registry.stream_runtime).role_assignment_mode == "LegacyRegistryPermissions" &&
      one(azurerm_role_assignment.stream_publisher).role_definition_name == "AcrPush" &&
      one(azurerm_role_assignment.stream_publisher).principal_id == var.stream_runtime.image_publisher_id
    )
    error_message = "Use private environment DNS and scope authenticated publishing to the reviewed registry."
  }
}

run "reject_stream_runtime_without_employee_edge" {
  command = plan

  variables {
    stream_runtime = { image_publisher_id = "11111111-1111-1111-1111-111111111111" }
  }

  expect_failures = [azurerm_container_app_environment.stream_runtime]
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

run "private_runner_is_one_small_vm_with_no_public_nic" {
  command = plan
  variables {
    private_only  = true
    publish_probe = true
    runner = {
      nonce          = "77777777777777777777777777777777"
      image_version  = "24.04.202612110"
      vm_size        = "Standard_D2ls_v6"
      ssh_public_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCqAOJBUQY+Wf2jS9MCH4xWIVIiHSke4kGtd8YxBXbKfAX9C8nT7mrFgNtZWW1FSZeKGoEuSvtSx1AKHpXkVdyYrJDt96Tc3JKq98N5FyinJJYoTesNBhziEL6CX5MUx4ibx/ki4K3cJVTkCwYCNnw1J3SwVU+zhm/0+kycEsbgR7wuaSypWjJscLBXo1HF+paTjHuHpeX13bqWeozS/r87eZFyMF1+SdnzibpXhwrcNSVVgZ6nu+/nSCQsM/CLSMErBNnbxyqQBSzmb3NiZDLbJeCOb6LtjDp1kGhEKqdx+Ndm5mxnwzrTHBKGiDt/6NCNBEOTY068XenchUozbakx"
    }
  }

  assert {
    condition = (
      length(azurerm_linux_virtual_machine.runner) == 1 &&
      one(azurerm_linux_virtual_machine.runner).size == "Standard_D2ls_v6" &&
      one(azurerm_linux_virtual_machine.runner).disk_controller_type == "NVMe" &&
      one(azurerm_linux_virtual_machine.runner).disable_password_authentication &&
      length(one(azurerm_linux_virtual_machine.runner).identity) == 0 &&
      one(one(azurerm_network_interface.runner).ip_configuration).public_ip_address_id == null &&
      toset([for rule in one(azurerm_network_security_group.runner).security_rule : rule.name]) == toset([
        "deny-inbound", "allow-private-gateway", "deny-other-outbound",
      ])
    )
    error_message = "The starter client must be a single private VM with no VM identity, public IP or password."
  }
}
