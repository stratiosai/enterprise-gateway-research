mock_provider "azapi" {}

variables {
  publication = {
    asset_id    = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-eg-a01b02c03d04/providers/Microsoft.ApiCenter/services/eg-a01b02c03d04-inventory/workspaces/default/apis/service-desk-mcp"
    name        = "pilot-v1"
    endpoint    = "https://tools.example.invalid/service-desk/mcp"
    environment = "sandbox"
    version     = "pilot-v1"
    definition  = "streamable"
  }
}

run "plans_one_reviewed_advertisement" {
  command = plan

  assert {
    condition = (
      azapi_resource.deployment.body.properties.state == "active" &&
      azapi_resource.deployment.create_headers["If-None-Match"] == "*" &&
      azapi_resource.deployment.parent_id == var.publication.asset_id &&
      azapi_resource.deployment.body.properties.definitionId == "/workspaces/default/apis/service-desk-mcp/versions/pilot-v1/definitions/streamable" &&
      azapi_resource.deployment.body.properties.environmentId == "/workspaces/default/environments/sandbox" &&
      azapi_resource.deployment.body.properties.server.runtimeUri[0] == var.publication.endpoint
    )
    error_message = "Advertise only the approved URL and exact definition and environment in the same API Center workspace."
  }
}

run "refuses_a_direct_apim_hostname" {
  command = plan
  variables {
    publication = {
      asset_id    = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-eg-a01b02c03d04/providers/Microsoft.ApiCenter/services/eg-a01b02c03d04-inventory/workspaces/default/apis/service-desk-mcp"
      name        = "pilot-v1"
      endpoint    = "https://gateway.azure-api.net/service-desk/mcp"
      environment = "sandbox"
      version     = "pilot-v1"
      definition  = "streamable"
    }
  }
  expect_failures = [var.publication]
}
