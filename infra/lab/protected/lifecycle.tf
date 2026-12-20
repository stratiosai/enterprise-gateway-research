locals {
  mcp_lifecycle_template = "${path.module}/lifecycle-policy.xml.tftpl"
  mcp_lifecycle_events = {
    caller_denied = { stage = "decision", forwarding = "not_attempted", outcome = "ineligible_caller", status = 403 }
    method_denied = { stage = "decision", forwarding = "not_attempted", outcome = "method_not_allowed", status = 405 }
    media_denied  = { stage = "decision", forwarding = "not_attempted", outcome = "unsupported_media_type", status = 415 }
    policy_denied = { stage = "decision", forwarding = "not_attempted", outcome = "policy_denied", status = 403 }
    forward       = { stage = "forward", forwarding = "attempted", outcome = "forward_attempt", status = null }
    response      = { stage = "response", forwarding = "attempted", outcome = "upstream_http_response", status = null }
    error         = { stage = "error", forwarding = null, outcome = null, status = null }
  }
  mcp_lifecycle = {
    for route, revision in {
      catalog          = local.catalog_policy_revision
      federation       = local.federation_revision
      agent365-control = local.catalog_policy_revision
    } :
    route => {
      for alias, event in local.mcp_lifecycle_events :
      alias => templatefile(local.mcp_lifecycle_template, merge(event, {
        run_id          = var.run
        gateway_id      = lower(azurerm_api_management.lab.id)
        policy_revision = revision == null ? "" : revision
        route           = route
      }))
    }
  }
}
