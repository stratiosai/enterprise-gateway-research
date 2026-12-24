mock_provider "azurerm" {}

variables {
  run                 = "eg-123456789abc"
  tenant_id           = "11111111-1111-4111-8111-111111111111"
  subscription_id     = "22222222-2222-4222-8222-222222222222"
  issuer_principal_id = "33333333-3333-4333-8333-333333333333"
  region              = "eastus"
  expires_at          = "2099-01-01T00:00:00Z"
  issuer_ipv4         = "192.0.2.20"
}

override_data {
  target = data.azurerm_resource_group.run
  values = {
    id       = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc"
    location = "eastus"
    tags     = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
  }
}

run "leased_certificate_and_logging_support" {
  command = plan

  assert {
    condition = (
      one(azurerm_key_vault.edge.network_acls).default_action == "Deny" &&
      one(azurerm_key_vault.edge.network_acls).ip_rules == toset([var.issuer_ipv4]) &&
      azurerm_key_vault.edge.rbac_authorization_enabled &&
      azurerm_role_assignment.issue.role_definition_name == "Key Vault Certificates Officer" &&
      azurerm_role_assignment.issue.principal_id == var.issuer_principal_id &&
      azurerm_role_assignment.read.role_definition_name == "Key Vault Secrets User" &&
      azurerm_log_analytics_workspace.edge.daily_quota_gb == 0.5 &&
      output.employee_edge.hostname == "eg-123456789abc.employee.test"
    )
    error_message = "Scope certificate issuance, retrieval, and log retention to the leased resources."
  }
}
