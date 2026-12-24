mock_provider "azapi" {}

variables {
  gateway_id = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-team-sandbox/providers/Microsoft.ApiManagement/service/team-sandbox"
  route = {
    name         = "service-desk-status"
    path         = "service-desk-api"
    display_name = "Service Desk status"
    service_url  = "https://service-desk-origin.internal.example.com"
  }
  operations = {
    read-status = { method = "GET", path = "/status" }
  }
}

run "stages_selected_https_api" {
  command = plan

  assert {
    condition = (
      azapi_resource.route.parent_id == var.gateway_id &&
      azapi_resource.route.body.properties.protocols == ["https"] &&
      azapi_resource.route.body.properties.serviceUrl == var.route.service_url &&
      length(azapi_resource.route.identity) == 0 &&
      azapi_resource.staged_policy.parent_id == output.api_id &&
      azapi_resource.staged_policy.body.properties.format == "rawxml" &&
      strcontains(azapi_resource.staged_policy.body.properties.value, "RouteStaged") &&
      azapi_resource.operation["read-status"].body.properties.urlTemplate == "/status" &&
      azapi_resource.operation["read-status"].body.properties.method == "GET"
    )
    error_message = "The HTTPS API must use the approved origin, deny policy and explicit operations."
  }
}

run "refuses_duplicate_method_and_path" {
  command = plan
  variables {
    operations = {
      read-status = { method = "GET", path = "/status" }
      duplicate   = { method = "GET", path = "/status" }
    }
  }
  expect_failures = [var.operations]
}
