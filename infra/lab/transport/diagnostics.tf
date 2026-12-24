data "azapi_resource" "logger" {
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
  identifier                = "applicationinsights"
  api_management_name       = local.gateway_name
  resource_group_name       = data.azurerm_resource_group.run.name
  api_name                  = azurerm_api_management_api.transport.name
  api_management_logger_id  = data.azapi_resource.logger.id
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
