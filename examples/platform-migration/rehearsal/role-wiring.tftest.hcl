mock_provider "azuread" {}

override_data {
  target = data.azuread_application.gateway
  values = {
    id = "/applications/10000000-0000-0000-0000-000000000001"
  }
}

run "preserves_role_addresses_ids_and_output" {
  command = plan

  assert {
    condition = (
      azuread_application_app_role.gateway-endpoint["model-router-model"].role_id == "10000000-0000-0000-0000-000000000002" &&
      azuread_application_app_role.gateway-endpoint["model-router-model"].value == "model.router.access" &&
      azuread_application_app_role.gateway-endpoint["model-router-model"].allowed_member_types == toset(["Application", "User"])
    )
    error_message = "The model router must retain its original role ID, role value and member types."
  }

  assert {
    condition = (
      azuread_application_app_role.gateway-endpoint["high-spot-mcp"].role_id == uuidv5("dns", "${local.gateway_app_id}/role/high.spot.mcp.access") &&
      jsonencode(output.gateway_app_roles) == jsonencode({ high-spot-mcp = "high.spot.mcp.access" })
    )
    error_message = "The unreleased Highspot route must retain its legacy role definition and output."
  }
}

run "refuses_turning_the_compatibility_role_into_a_route" {
  command = plan

  variables {
    gateway_endpoint_manifest = {
      model-router-model = {
        lane                 = "model-router"
        compatibility_output = false
        role = {
          value                = "model.router.access"
          existing_role_id     = "10000000-0000-0000-0000-000000000002"
          allowed_member_types = ["Application", "User"]
          display_name         = "Model Router"
          description          = "Synthetic role"
          enabled              = true
        }
      }
      high-spot-mcp = {
        lane                 = "model-router"
        compatibility_output = true
        role = {
          value                = "high.spot.mcp.access"
          allowed_member_types = ["Application"]
          display_name         = "Highspot"
          description          = "Synthetic role"
          enabled              = true
        }
      }
    }
  }

  expect_failures = [var.gateway_endpoint_manifest]
}
