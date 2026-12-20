mock_provider "azurerm" {
  mock_data "azurerm_monitor_diagnostic_categories" {
    defaults = {
      log_category_types = ["GatewayLogs", "RequestResponse"]
    }
  }
}

variables {
  workspace_id = "/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/scr/providers/Microsoft.OperationalInsights/workspaces/scr"
  targets = {
    gateway = {
      resource_id = "/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/scr/providers/Microsoft.ApiManagement/service/scr"
      name        = "regional-gateway"
      mode        = "Dedicated"
      categories  = ["GatewayLogs"]
    }
  }
}

run "routes_exact_category_to_existing_workspace" {
  command = plan

  assert {
    condition = (
      azurerm_monitor_diagnostic_setting.regional["gateway"].log_analytics_workspace_id == var.workspace_id &&
      azurerm_monitor_diagnostic_setting.regional["gateway"].log_analytics_destination_type == "Dedicated" &&
      one(azurerm_monitor_diagnostic_setting.regional["gateway"].enabled_log).category == "GatewayLogs"
    )
    error_message = "Route only the reviewed category into the chosen workspace."
  }
}

run "rejects_payload_category_even_if_advertised" {
  command = plan

  variables {
    targets = {
      gateway = {
        resource_id = "/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/scr/providers/Microsoft.ApiManagement/service/scr"
        name        = "regional-gateway"
        mode        = "Dedicated"
        categories  = ["GatewayLogs", "RequestResponse"]
      }
    }
  }

  expect_failures = [azurerm_monitor_diagnostic_setting.regional]
}
