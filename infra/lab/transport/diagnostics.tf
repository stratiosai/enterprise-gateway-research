data "azapi_resource" "logger" {
  count                  = local.private ? 0 : 1
  type                   = "Microsoft.ApiManagement/service/loggers@2024-05-01"
  name                   = "protected-read"
  parent_id              = data.azapi_resource.gateway.id
  response_export_values = ["properties.loggerType"]
  lifecycle {
    postcondition {
      condition     = self.output.properties.loggerType == "applicationInsights"
      error_message = "Bind the existing Application Insights logger on the exact lab gateway."
    }
  }
}

resource "azurerm_api_management_api_diagnostic" "transport" {
  count                     = local.private ? 0 : 1
  identifier                = "applicationinsights"
  api_management_name       = local.gateway_name
  resource_group_name       = data.azurerm_resource_group.run.name
  api_name                  = azurerm_api_management_api.transport.name
  api_management_logger_id  = data.azapi_resource.logger[0].id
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

moved {
  from = azurerm_api_management_api_diagnostic.transport
  to   = azurerm_api_management_api_diagnostic.transport[0]
}

locals {
  metadata_only_message = { headers = [], body = { bytes = 0 } }
  metadata_only_leg     = { request = local.metadata_only_message, response = local.metadata_only_message }
}

resource "azapi_resource" "edge_api_diagnostic" {
  count     = local.private ? 1 : 0
  type      = "Microsoft.ApiManagement/service/apis/diagnostics@2024-05-01"
  name      = "azuremonitor"
  parent_id = "${data.azapi_resource.gateway.id}/apis/${azurerm_api_management_api.transport.name}"
  body = {
    properties = {
      loggerId    = data.azapi_resource.edge_logger[0].id
      sampling    = { samplingType = "fixed", percentage = 100 }
      alwaysLog   = "allErrors"
      logClientIp = false
      verbosity   = "information"
      frontend    = local.metadata_only_leg
      backend     = local.metadata_only_leg
    }
  }

}

data "azapi_resource" "edge_logger" {
  count                  = local.private ? 1 : 0
  type                   = "Microsoft.ApiManagement/service/loggers@2024-05-01"
  name                   = "azuremonitor"
  parent_id              = data.azapi_resource.gateway.id
  response_export_values = ["properties.loggerType"]

  lifecycle {
    postcondition {
      condition     = self.output.properties.loggerType == "azureMonitor"
      error_message = "Bind the existing Azure Monitor logger on the private lab gateway."
    }
  }
}

resource "azurerm_monitor_diagnostic_setting" "edge_transport" {
  count                          = local.private ? 1 : 0
  name                           = "employee-stream-gateway"
  target_resource_id             = data.azapi_resource.gateway.id
  log_analytics_workspace_id     = try(var.private_edge.workspace_id, null)
  log_analytics_destination_type = "Dedicated"

  enabled_log {
    category = "GatewayLogs"
  }
}
