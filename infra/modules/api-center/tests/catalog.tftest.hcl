mock_provider "azapi" {
  override_during = plan
  mock_resource "azapi_resource" {
    defaults = {
      id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/pilot/providers/Microsoft.ApiCenter/services/curated-pilot"
      output = {
        sku = { name = "Free" }
      }
    }
  }
}

mock_provider "azurerm" {}

variables {
  name              = "curated-pilot"
  location          = "eastus"
  resource_group_id = "/subscriptions/11111111-1111-1111-1111-111111111111/resourceGroups/pilot"
}

run "free_center_without_grants" {
  command = plan
  assert {
    condition = (
      azapi_resource.catalog.body.sku.name == "Free" &&
      length(azapi_resource.catalog.identity) == 0 &&
      length(azapi_resource.metadata) == 0 &&
      length(azapi_resource.environment) == 0 &&
      length(azurerm_role_assignment.discovery) == 0
    )
    error_message = "A default pilot should create only one Free center."
  }
}

run "owned_catalog_and_scoped_readers" {
  command = plan
  variables {
    managed_identity = true
    metadata_schemas = {
      owner = { title = "Owning team" }
    }
    environments = {
      pilot = { title = "Pilot", kind = "testing" }
    }
    discovery_groups = {
      pilot_team = "22222222-2222-2222-2222-222222222222"
    }
  }
  assert {
    condition = (
      one(azapi_resource.catalog.identity).type == "SystemAssigned" &&
      azapi_resource.metadata["owner"].parent_id == azapi_resource.catalog.id &&
      one(azapi_resource.metadata["owner"].body.properties.assignedTo).entity == "api" &&
      azapi_resource.environment["pilot"].parent_id == "${azapi_resource.catalog.id}/workspaces/default" &&
      azurerm_role_assignment.discovery["pilot_team"].scope == azapi_resource.catalog.id &&
      azurerm_role_assignment.discovery["pilot_team"].role_definition_name == "Azure API Center Data Reader" &&
      azurerm_role_assignment.discovery["pilot_team"].principal_type == "Group"
    )
    error_message = "Catalog metadata and discovery roles must be scoped to the designated center."
  }
}
