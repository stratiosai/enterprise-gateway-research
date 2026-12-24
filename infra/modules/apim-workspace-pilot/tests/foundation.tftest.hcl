mock_provider "azapi" {}

variables {
  service_id = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-gateway-sandbox/providers/Microsoft.ApiManagement/service/gateway-sandbox"
  workspaces = {
    team-a = "Team A"
    team-b = "Team B"
  }
}

run "stages_two_workspace_children_below_existing_service" {
  command = plan

  override_data {
    target = data.azapi_resource.service
    values = { output = { sku = { name = "PremiumV2" } } }
  }

  assert {
    condition = (
      length(azapi_resource.workspace) == 2 &&
      alltrue([
        for name, workspace in azapi_resource.workspace :
        workspace.name == name &&
        workspace.parent_id == var.service_id &&
        workspace.type == "Microsoft.ApiManagement/service/workspaces@2024-05-01" &&
        workspace.body.properties.displayName == var.workspaces[name] &&
        length(workspace.body.properties) == 2
      ])
    )
    error_message = "Both workspaces must be empty children of the reviewed APIM instance."
  }
}

run "rejects_standard_v2_without_upgrading_the_service" {
  command = plan

  override_data {
    target = data.azapi_resource.service
    values = { output = { sku = { name = "StandardV2" } } }
  }

  expect_failures = [azapi_resource.workspace]
}

run "rejects_missing_service_sku" {
  command = plan

  override_data {
    target = data.azapi_resource.service
    values = { output = {} }
  }

  expect_failures = [azapi_resource.workspace]
}
