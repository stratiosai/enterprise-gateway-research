mock_provider "azapi" {}

run "reviewed_http_handoff" {
  command = plan

  assert {
    condition = (
      azapi_resource.route.body.properties.serviceUrl == var.route.service_url &&
      azapi_resource.staged_policy.body.properties.value == file("${path.module}/staged-policy.xml") &&
      azapi_resource.staged_policy.parent_id == output.api_id &&
      length(azapi_resource.operation) == length(var.operations)
    )
    error_message = "The rendered input must produce the staged API and its approved operations."
  }
}
