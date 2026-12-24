mock_provider "azapi" {}
mock_provider "azuread" {}

variables {
  tenant_id = "1762a4b0-0feb-55cc-ace1-4581c92486ea"
  center_id = "/subscriptions/2679cb2d-765f-526a-aff2-df998871018b/resourceGroups/rg-catalog/providers/Microsoft.ApiCenter/services/catalog-sandbox"
  owner_ids = ["f2f41bd7-dd09-5c5a-b76a-e55ea2590d67"]
}

override_data {
  target = data.azapi_client_config.current
  values = { tenant_id = "1762a4b0-0feb-55cc-ace1-4581c92486ea" }
}

override_data {
  target = data.azuread_client_config.current
  values = { tenant_id = "1762a4b0-0feb-55cc-ace1-4581c92486ea" }
}

override_data {
  target = data.azapi_resource.center
  values = { output = { location = "East US" } }
}

run "plans_tenant_only_spa_and_one_exact_redirect" {
  command = plan

  assert {
    condition = (
      azuread_application.portal.sign_in_audience == "AzureADMyOrg" &&
      one(azuread_application.portal.single_page_application).redirect_uris == toset(["https://catalog-sandbox.portal.eastus.azure-apicenter.ms/"]) &&
      length(azuread_application.portal.required_resource_access) == 0 &&
      length(azuread_application.portal.public_client) == 0 &&
      azuread_application.portal.owners == var.owner_ids
    )
    error_message = "The catalog browser app must be a single-tenant SPA with its exact redirect and no explicit resource grants."
  }
}

run "rejects_different_azure_and_entra_tenants" {
  command = plan

  override_data {
    target = data.azapi_client_config.current
    values = { tenant_id = "2679cb2d-765f-526a-aff2-df998871018b" }
  }

  expect_failures = [azuread_application.portal]
}
