mock_provider "azapi" {}

run "reviewed_web_handoff" {
  command = plan
  assert {
    condition = (
      azapi_resource.staged_route.body.properties.enabledState == "Disabled" &&
      azapi_resource.staged_route.body.properties.customDomains[0].id == var.route.domain_id &&
      azapi_resource.staged_route.body.properties.originGroup.id == var.route.origin_group &&
      azapi_resource.staged_route.body.properties.linkToDefaultDomain == "Disabled" &&
      !can(azapi_resource.staged_route.body.properties.cacheConfiguration)
    )
    error_message = "The rendered deployment must preserve the approved domain, origin and disabled state."
  }
}
