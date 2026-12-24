mock_provider "azapi" {}
mock_provider "azurerm" {}

variables {
  tenant_id       = "1762a4b0-0feb-55cc-ace1-4581c92486ea"
  catalog_id      = "/subscriptions/2679cb2d-765f-526a-aff2-df998871018b/resourceGroups/rg-catalog/providers/Microsoft.ApiCenter/services/catalog-sandbox"
  apim_service_id = "/subscriptions/f2f41bd7-dd09-5c5a-b76a-e55ea2590d67/resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/service/gateway-sandbox"
}

override_data {
  target = data.azurerm_client_config.source
  values = {
    subscription_id = "f2f41bd7-dd09-5c5a-b76a-e55ea2590d67"
    tenant_id       = "1762a4b0-0feb-55cc-ace1-4581c92486ea"
  }
}

override_data {
  target = data.azapi_resource.catalog
  values = {
    output = { identity = {
      type        = "SystemAssigned"
      tenantId    = "1762a4b0-0feb-55cc-ace1-4581c92486ea"
      principalId = "c1f5a1ff-a2a6-5395-b571-f4cc3ddcf6e7"
    } }
  }
}

run "plans_only_the_builtin_role_for_the_catalog_identity" {
  command = plan

  assert {
    condition = (
      azurerm_role_assignment.catalog_reader.scope == var.apim_service_id &&
      azurerm_role_assignment.catalog_reader.principal_id == "c1f5a1ff-a2a6-5395-b571-f4cc3ddcf6e7" &&
      azurerm_role_assignment.catalog_reader.principal_type == "ServicePrincipal" &&
      azurerm_role_assignment.catalog_reader.role_definition_id == "/subscriptions/f2f41bd7-dd09-5c5a-b76a-e55ea2590d67/providers/Microsoft.Authorization/roleDefinitions/71522526-b88f-4d52-b57f-d31fc3546d0d"
    )
    error_message = "The grant must bind the catalog's system identity to the built-in reader at the exact APIM service."
  }
}

run "refuses_an_identity_in_a_different_tenant" {
  command = plan

  override_data {
    target = data.azapi_resource.catalog
    values = {
      output = { identity = {
        type        = "SystemAssigned"
        tenantId    = "2679cb2d-765f-526a-aff2-df998871018b"
        principalId = "c1f5a1ff-a2a6-5395-b571-f4cc3ddcf6e7"
      } }
    }
  }

  expect_failures = [azurerm_role_assignment.catalog_reader]
}

run "refuses_resource_group_level_grant" {
  command = plan

  variables {
    apim_service_id = "/subscriptions/f2f41bd7-dd09-5c5a-b76a-e55ea2590d67/resourceGroups/rg-gateway"
  }

  expect_failures = [var.apim_service_id]
}
