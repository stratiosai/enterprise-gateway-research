variable "agent365_server_control" {
  type    = bool
  default = false
}

locals {
  agent365_control_enabled = var.agent365_server_control && var.catalog_origin != null
}

module "agent365_control_route" {
  count      = local.agent365_control_enabled ? 1 : 0
  source     = "../../modules/mcp"
  gateway_id = azurerm_api_management.lab.id
  route = {
    name         = "agent365-control"
    path         = "agent365-control"
    display_name = "Disposable Agent 365 unrelated-route control"
    backend      = azurerm_api_management_backend.catalog[0].name
  }
  depends_on = [azurerm_api_management_api_policy.catalog]
}

moved {
  from = azapi_resource.agent365_control[0]
  to   = module.agent365_control_route[0].azapi_resource.route
}

resource "azurerm_api_management_api_policy" "agent365_control" {
  count               = local.agent365_control_enabled ? 1 : 0
  api_name            = module.agent365_control_route[0].name
  api_management_name = azurerm_api_management.lab.name
  resource_group_name = data.azurerm_resource_group.run.name
  xml_content = templatefile("${path.module}/catalog-policy.xml.tftpl", {
    tenant_id         = var.tenant_id
    catalog_app_id    = var.catalog_app_id
    public_client_id  = var.public_client_id
    hosted_client_id  = null
    gateway_client_id = azurerm_user_assigned_identity.gateway.client_id
    gateway_name      = azurerm_api_management.lab.name
    policy_revision   = local.catalog_policy_revision
    lifecycle         = local.mcp_lifecycle["agent365-control"]
  })
  depends_on = [azuread_app_role_assignment.forward]
}

output "agent365_control_endpoint" {
  value = local.agent365_control_enabled ? "${trimsuffix(azurerm_api_management.lab.gateway_url, "/")}/agent365-control/mcp" : null
}
