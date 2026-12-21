mock_provider "azurerm" {
  mock_data "azurerm_log_analytics_workspace" {
    defaults = {
      id = "/subscriptions/cccccccc-cccc-cccc-cccc-cccccccccccc/resourceGroups/rg-eg-123456789abc/providers/Microsoft.OperationalInsights/workspaces/eg-123456789abc-logs"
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
mock_provider "azapi" {}

variables {
  run                = "eg-123456789abc"
  tenant_id          = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
  subscription_id    = "cccccccc-cccc-cccc-cccc-cccccccccccc"
  image_publisher_id = "dddddddd-dddd-dddd-dddd-dddddddddddd"
  audit_reviewer_id  = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
  expires_at         = "2026-12-20T04:00:00Z"
}

run "workload_is_disabled_until_publish" {
  command = plan

  assert {
    condition = (
      length(module.catalog) == 0 && length(module.records) == 0 &&
      azurerm_container_registry.run.sku == "Basic" &&
      !azurerm_container_registry.run.admin_enabled &&
      azapi_resource.audit.type == "Microsoft.Storage/storageAccounts@2023-05-01" &&
      azapi_resource.audit.body.sku.name == "Standard_LRS" &&
      !azapi_resource.audit.body.properties.allowSharedKeyAccess &&
      !azapi_resource.audit.body.properties.allowBlobPublicAccess &&
      azapi_resource.audit.body.properties.supportsHttpsTrafficOnly &&
      azapi_resource.audit.body.properties.minimumTlsVersion == "TLS1_2" &&
      length(azurerm_container_app_environment.run.workload_profile) == 1 &&
      alltrue([for profile in azurerm_container_app_environment.run.workload_profile :
        profile.name == "Consumption" && profile.workload_profile_type == "Consumption"
      ]) &&
      length(azurerm_user_assigned_identity.service) == 2
    )
    error_message = "Use an identity-only registry and data account. Workload apps require an approved image."
  }
}

run "publish_pinned_image" {
  command = plan

  variables {
    workload = {
      digest                 = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
      audit_secret_version   = "11111111111111111111111111111111"
      catalog_secret_version = "22222222222222222222222222222222"
      catalog_app_id         = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
      records_app_id         = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
      public_client_id       = "cccccccc-cccc-cccc-cccc-cccccccccccc"
      gateway_client_id      = "dddddddd-dddd-dddd-dddd-dddddddddddd"
      gateway_principal_id   = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
      subject_a              = "ffffffff-ffff-ffff-ffff-ffffffffffff"
      subject_b              = "11111111-1111-1111-1111-111111111111"
    }
  }

  assert {
    condition     = length(module.catalog) == 1 && length(module.records) == 1
    error_message = "The approved image must run one instance of each application definition."
  }
}

run "reject_mutable_image" {
  command = plan

  variables {
    workload = {
      digest                 = "latest"
      audit_secret_version   = "11111111111111111111111111111111"
      catalog_secret_version = "22222222222222222222222222222222"
      catalog_app_id         = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
      records_app_id         = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
      public_client_id       = "cccccccc-cccc-cccc-cccc-cccccccccccc"
      gateway_client_id      = "dddddddd-dddd-dddd-dddd-dddddddddddd"
      gateway_principal_id   = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee"
      subject_a              = "ffffffff-ffff-ffff-ffff-ffffffffffff"
      subject_b              = "11111111-1111-1111-1111-111111111111"
    }
  }

  expect_failures = [var.workload]
}

run "security_state_has_one_operator_and_two_readers" {
  command = plan

  variables {
    security_operator_id = "ffffffff-ffff-ffff-ffff-ffffffffffff"
  }

  assert {
    condition = (
      azapi_resource.suspensions[0].name == "suspensions" &&
      azurerm_role_assignment.suspension_operator[0].principal_id == var.security_operator_id &&
      azurerm_role_assignment.suspension_operator[0].role_definition_name == "Storage Table Data Contributor" &&
      azurerm_role_assignment.suspension_publisher_read[0].role_definition_name == "Storage Table Data Reader" &&
      azurerm_role_assignment.suspension_publisher_read[0].principal_id == var.image_publisher_id &&
      toset(keys(azurerm_role_assignment.suspension_reader)) == toset(["records", "catalog"]) &&
      alltrue([for entry in azurerm_role_assignment.suspension_reader : entry.role_definition_name == "Storage Table Data Reader"])
    )
    error_message = "Two workloads may read the suspension state. Only the separate operator can change it."
  }
}

run "reject_publisher_as_security_operator" {
  command = plan

  variables {
    security_operator_id = "dddddddd-dddd-dddd-dddd-dddddddddddd"
  }

  expect_failures = [azurerm_role_assignment.suspension_operator]
}

run "federation_uses_an_independent_table_and_managed_identity" {
  command = plan

  variables {
    security_operator_id = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    federation = {
      digest               = "sha256:0000000000000000000000000000000000000000000000000000000000000001"
      audience             = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
      clients              = ["bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"]
      gateway_client_id    = "cccccccc-cccc-cccc-cccc-cccccccccccc"
      gateway_principal_id = "ffffffff-ffff-ffff-ffff-ffffffffffff"
    }
  }

  assert {
    condition = (
      length(module.federation) == 1 && length(module.records) == 0 && length(module.catalog) == 0 &&
      azapi_resource.federation_calls[0].name == "federationcalls" &&
      azurerm_role_assignment.federation_write[0].role_definition_name == "Storage Table Data Contributor" &&
      azurerm_role_assignment.federation_read[0].role_definition_name == "Storage Table Data Reader" &&
      azurerm_role_assignment.federation_read[0].principal_id == var.audit_reviewer_id &&
      azurerm_role_assignment.federation_suspension_read[0].role_definition_name == "Storage Table Data Reader" &&
      azurerm_role_assignment.suspension_operator[0].principal_id == var.security_operator_id
    )
    error_message = "Deploy the approved fixture and table with separate managed writer and reviewer read access."
  }
}
