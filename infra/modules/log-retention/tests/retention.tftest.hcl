mock_provider "azapi" {
  mock_data "azapi_resource" {
    defaults = {
      output = {
        properties = { plan = "Analytics", provisioningState = "Succeeded" }
      }
    }
  }
}

variables {
  workspace_id = "/subscriptions/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/resourceGroups/scr/providers/Microsoft.OperationalInsights/workspaces/scr"
  tables = {
    AppRequests = { plan = "Analytics", analytics_days = 30, total_days = 90 }
  }
}

run "changes_only_existing_analytics_retention" {
  command = plan

  assert {
    condition = (
      azapi_update_resource.retention["AppRequests"].body.properties.retentionInDays == 30 &&
      azapi_update_resource.retention["AppRequests"].body.properties.totalRetentionInDays == 90 &&
      !contains(keys(azapi_update_resource.retention["AppRequests"].body.properties), "plan")
    )
    error_message = "Apply only the reviewed retention, leaving the live table plan unchanged."
  }
}

run "basic_table_only_changes_total_retention" {
  command = plan

  variables {
    tables = { AGWAccessLogs = { plan = "Basic", total_days = 90 } }
  }

  override_data {
    target = data.azapi_resource.table["AGWAccessLogs"]
    values = {
      output = { properties = { plan = "Basic", provisioningState = "Succeeded" } }
    }
  }

  assert {
    condition = (
      azapi_update_resource.retention["AGWAccessLogs"].body.properties.totalRetentionInDays == 90 &&
      !contains(keys(azapi_update_resource.retention["AGWAccessLogs"].body.properties), "retentionInDays")
    )
    error_message = "The Basic plan accepts total retention only."
  }
}

run "rejects_live_plan_mismatch" {
  command = plan

  override_data {
    target = data.azapi_resource.table["AppRequests"]
    values = {
      output = { properties = { plan = "Basic", provisioningState = "Succeeded" } }
    }
  }

  expect_failures = [azapi_update_resource.retention]
}
