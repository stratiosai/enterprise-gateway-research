variable "federation" {
  type = object({
    origin     = string
    client_ids = set(string)
  })
  default = null
  validation {
    condition = var.federation == null || try(
      can(regex("^https://[a-z0-9.-]+\\.azurecontainerapps\\.io$", var.federation.origin)) &&
      length(var.federation.client_ids) > 0 &&
      alltrue([for id in var.federation.client_ids : can(regex("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", id))]), false
    )
    error_message = "Provide a run-owned HTTPS Container App origin and approved OAuth client application IDs."
  }
}

locals {
  federation_template = "${path.module}/federation-policy.xml.tftpl"
  federation_lookup = {
    repos  = ["openai-community/gpt2"]
    kind   = "model"
    fields = ["license", "downloads", "pipelineTag"]
  }
  federation_search = { query = "gpt2", limit = 2 }
  federation_revision = var.federation == null ? null : sha256(jsonencode({
    template   = filesha256(local.federation_template)
    lifecycle  = [filesha256(local.mcp_lifecycle_template), local.mcp_lifecycle_events]
    lookup     = local.federation_lookup
    search     = local.federation_search
    audience   = var.catalog_app_id
    client_ids = sort(tolist(var.federation.client_ids))
  }))
}

data "azapi_resource" "federation_origin" {
  count                  = var.federation == null ? 0 : 1
  type                   = "Microsoft.App/containerApps@2025-01-01"
  name                   = "${local.name}-federation"
  parent_id              = data.azurerm_resource_group.run.id
  response_export_values = ["properties.configuration.ingress.fqdn", "tags"]
}

resource "azurerm_api_management_backend" "federation" {
  count               = var.federation == null ? 0 : 1
  name                = "hf-lab"
  resource_group_name = data.azurerm_resource_group.run.name
  api_management_name = azurerm_api_management.lab.name
  protocol            = "http"
  url                 = var.federation.origin
}

resource "azapi_resource" "federation" {
  count                     = var.federation == null ? 0 : 1
  type                      = "Microsoft.ApiManagement/service/apis@2025-09-01-preview"
  name                      = "hf-lab"
  parent_id                 = azurerm_api_management.lab.id
  schema_validation_enabled = false
  body = {
    properties = {
      type                 = "mcp"
      path                 = "hf-lab"
      displayName          = "Disposable federation catalog"
      protocols            = ["https"]
      backendId            = azurerm_api_management_backend.federation[0].name
      subscriptionRequired = false
      mcpProperties        = { endpoints = { mcp = { uriTemplate = "/mcp" } } }
    }
  }
  lifecycle {
    precondition {
      condition     = var.catalog_origin == null && !contains(var.federation.client_ids, var.catalog_app_id)
      error_message = "Use the federation fixture in its own proof and keep the resource audience separate from caller clients."
    }
    precondition {
      condition = (
        var.federation.origin == "https://${data.azapi_resource.federation_origin[0].output.properties.configuration.ingress.fqdn}" &&
        data.azapi_resource.federation_origin[0].output.tags.purpose == local.tags.purpose &&
        data.azapi_resource.federation_origin[0].output.tags.run == var.run &&
        data.azapi_resource.federation_origin[0].output.tags.expires_at == var.expires_at
      )
      error_message = "Federation origin must match the Container App in this disposable run and lease."
    }
  }
  depends_on = [azurerm_api_management_policy.foundation]
}

resource "azurerm_api_management_api_diagnostic" "federation" {
  count                     = var.federation == null ? 0 : 1
  identifier                = "applicationinsights"
  api_management_name       = azurerm_api_management.lab.name
  resource_group_name       = data.azurerm_resource_group.run.name
  api_name                  = azapi_resource.federation[0].name
  api_management_logger_id  = azurerm_api_management_logger.lab.id
  sampling_percentage       = 100
  always_log_errors         = true
  log_client_ip             = false
  verbosity                 = "information"
  http_correlation_protocol = "W3C"

  frontend_request { body_bytes = 0 }
  frontend_response { body_bytes = 0 }
  backend_request { body_bytes = 0 }
  backend_response { body_bytes = 0 }
}

resource "azurerm_api_management_api_policy" "federation" {
  count               = var.federation == null ? 0 : 1
  api_name            = azapi_resource.federation[0].name
  api_management_name = azurerm_api_management.lab.name
  resource_group_name = data.azurerm_resource_group.run.name
  xml_content = templatefile(local.federation_template, {
    tenant_id             = var.tenant_id
    run_id                = var.run
    subscription_id       = var.subscription_id
    audience              = var.catalog_app_id
    client_ids            = sort(tolist(var.federation.client_ids))
    gateway_client_id     = azurerm_user_assigned_identity.gateway.client_id
    gateway_id_expression = local.telemetry_gateway_id_expression
    policy_revision       = local.federation_revision
    lifecycle             = local.mcp_lifecycle.federation
    lookup_json_cs        = replace(jsonencode(local.federation_lookup), "\"", "\\\"")
    search_json_cs        = replace(jsonencode(local.federation_search), "\"", "\\\"")
  })
  depends_on = [azuread_app_role_assignment.forward, azurerm_api_management_api_diagnostic.federation]
}

output "federation_route" {
  value = var.federation == null ? null : {
    endpoint        = "${trimsuffix(azurerm_api_management.lab.gateway_url, "/")}/hf-lab/mcp"
    gateway_id      = azurerm_api_management.lab.id
    audience        = var.catalog_app_id
    policy_revision = local.federation_revision
    insights_id     = azurerm_application_insights.lab.id
    workspace_id    = azurerm_log_analytics_workspace.lab.id
  }
}
