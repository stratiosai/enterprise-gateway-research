mock_provider "azapi" {}

variables {
  endpoint_id = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-edge-sandbox/providers/Microsoft.Cdn/profiles/enterprise-edge-sandbox/afdEndpoints/employee"
  route = {
    name         = "service-desk-portal"
    path         = "/portal"
    domain_id    = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-edge-sandbox/providers/Microsoft.Cdn/profiles/enterprise-edge-sandbox/customDomains/service-desk"
    origin_group = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-edge-sandbox/providers/Microsoft.Cdn/profiles/enterprise-edge-sandbox/originGroups/service-desk-private"
  }
}

run "stages_one_uncached_session_route" {
  command = plan

  assert {
    condition = (
      azapi_resource.staged_route.parent_id == var.endpoint_id &&
      azapi_resource.staged_route.body.properties.enabledState == "Disabled" &&
      azapi_resource.staged_route.body.properties.linkToDefaultDomain == "Disabled" &&
      azapi_resource.staged_route.body.properties.forwardingProtocol == "HttpsOnly" &&
      !can(azapi_resource.staged_route.body.properties.cacheConfiguration) &&
      contains(azapi_resource.staged_route.body.properties.patternsToMatch, "/.auth/login/aad/callback") &&
      !contains(azapi_resource.staged_route.body.properties.patternsToMatch, "/.auth/*")
    )
    error_message = "A staged browser route must keep custom-domain HTTPS and its narrow auth callback without caching."
  }
}

run "refuses_origin_group_in_another_profile" {
  command = plan
  variables {
    route = {
      name         = "service-desk-portal"
      path         = "/portal"
      domain_id    = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-edge-sandbox/providers/Microsoft.Cdn/profiles/enterprise-edge-sandbox/customDomains/service-desk"
      origin_group = "/subscriptions/1762a4b0-0feb-55cc-ace1-4581c92486ea/resourceGroups/rg-edge-sandbox/providers/Microsoft.Cdn/profiles/unapproved-edge/originGroups/service-desk-private"
    }
  }
  expect_failures = [azapi_resource.staged_route]
}
