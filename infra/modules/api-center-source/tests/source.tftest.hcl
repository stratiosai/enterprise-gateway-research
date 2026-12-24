mock_provider "azapi" {}

variables {
  link = {
    catalog_id  = "/subscriptions/2679cb2d-765f-526a-aff2-df998871018b/resourceGroups/rg-catalog/providers/Microsoft.ApiCenter/services/restricted-catalog"
    apim_id     = "/subscriptions/f2f41bd7-dd09-5c5a-b76a-e55ea2590d67/resourceGroups/rg-gateway/providers/Microsoft.ApiManagement/service/team-gateway"
    name        = "team-source"
    environment = "team-design"
    lifecycle   = "design"
  }
}

run "plans_only_the_reviewed_metadata_link" {
  command = plan

  assert {
    condition = (
      azapi_resource.source.parent_id == "${var.link.catalog_id}/workspaces/default" &&
      azapi_resource.source.name == var.link.name &&
      azapi_resource.source.body.properties.azureApiManagementSource.resourceId == var.link.apim_id &&
      !can(azapi_resource.source.body.properties.azureApiManagementSource.msiResourceId) &&
      azapi_resource.source.body.properties.importSpecification == "never" &&
      azapi_resource.source.body.properties.targetEnvironmentId == "${var.link.catalog_id}/workspaces/default/environments/team-design" &&
      azapi_resource.source.create_headers["If-None-Match"] == "*"
    )
    error_message = "The source must use only the reviewed APIM service, catalog workspace and metadata-only import."
  }
}
