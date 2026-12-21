resource "azurerm_log_analytics_workspace" "lab" {
  name                = "${local.name}-logs"
  location            = data.azurerm_resource_group.run.location
  resource_group_name = data.azurerm_resource_group.run.name
  sku                 = "PerGB2018"
  retention_in_days   = 30
  daily_quota_gb      = 0.5
  tags                = local.tags
}

resource "azurerm_application_insights" "lab" {
  name                = "${local.name}-insights"
  location            = data.azurerm_resource_group.run.location
  resource_group_name = data.azurerm_resource_group.run.name
  workspace_id        = azurerm_log_analytics_workspace.lab.id
  application_type    = "web"
  tags                = local.tags
}

resource "azurerm_api_management_logger" "lab" {
  name                = "protected-read"
  api_management_name = azurerm_api_management.lab.name
  resource_group_name = data.azurerm_resource_group.run.name
  resource_id         = azurerm_application_insights.lab.id
  application_insights {
    instrumentation_key = azurerm_application_insights.lab.instrumentation_key
  }
}

resource "azurerm_api_management_api_diagnostic" "catalog" {
  count                     = var.catalog_origin == null ? 0 : 1
  identifier                = "applicationinsights"
  api_management_name       = azurerm_api_management.lab.name
  resource_group_name       = data.azurerm_resource_group.run.name
  api_name                  = azapi_resource.catalog[0].name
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

resource "azurerm_monitor_diagnostic_setting" "gateway" {
  name                           = "protected-read"
  target_resource_id             = azurerm_api_management.lab.id
  log_analytics_workspace_id     = azurerm_log_analytics_workspace.lab.id
  log_analytics_destination_type = "Dedicated"

  enabled_log {
    category = "GatewayLogs"
  }

  enabled_log {
    category = "GatewayMCPLogs"
  }
}

output "workspace_id" { value = azurerm_log_analytics_workspace.lab.id }
