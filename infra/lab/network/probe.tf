data "azapi_resource" "approved_endpoint" {
  for_each               = var.private_only ? local.zones : {}
  type                   = "Microsoft.Network/privateEndpoints@2024-05-01"
  resource_id            = azurerm_private_endpoint.endpoint[each.key].id
  response_export_values = ["properties.privateLinkServiceConnections"]

  lifecycle {
    postcondition {
      condition     = one(self.output.properties.privateLinkServiceConnections).properties.privateLinkServiceConnectionState.status == "Approved"
      error_message = "Both run-owned private endpoint connections must be approved."
    }
  }
}

data "azapi_resource" "closed_gateway" {
  count                  = var.publish_probe && var.private_only ? 1 : 0
  type                   = "Microsoft.ApiManagement/service@2024-05-01"
  resource_id            = azapi_resource.gateway.id
  response_export_values = ["properties.publicNetworkAccess"]
  depends_on             = [azapi_update_resource.disable_public_gateway]

  lifecycle {
    postcondition {
      condition     = self.output.properties.publicNetworkAccess == "Disabled"
      error_message = "Azure must report disabled public network access before the probe can be published."
    }
  }
}

resource "azurerm_api_management_api" "probe" {
  count                 = var.publish_probe && var.private_only ? 1 : 0
  name                  = "network-proof"
  api_management_name   = local.gateway_name
  resource_group_name   = local.group.name
  revision              = "1"
  display_name          = "Private network synthetic probe"
  path                  = "network-proof"
  protocols             = ["https"]
  subscription_required = false
  depends_on            = [data.azapi_resource.closed_gateway, azurerm_api_management_policy.deny]
}

resource "azurerm_api_management_api_operation" "probe" {
  count               = var.publish_probe && var.private_only ? 1 : 0
  operation_id        = "private-origin"
  api_name            = azurerm_api_management_api.probe[0].name
  api_management_name = local.gateway_name
  resource_group_name = local.group.name
  display_name        = "List the empty lab container"
  method              = "GET"
  url_template        = "/probe"
  depends_on          = [azurerm_api_management_api_policy.probe]
}

resource "azurerm_api_management_api_policy" "probe" {
  count               = var.publish_probe && var.private_only ? 1 : 0
  api_name            = azurerm_api_management_api.probe[0].name
  api_management_name = local.gateway_name
  resource_group_name = local.group.name
  xml_content         = <<-XML
    <policies>
      <inbound>
        <choose>
          <when condition="@(System.Text.RegularExpressions.Regex.IsMatch(context.Request.Url.Query.GetValueOrDefault(&quot;edge_proof&quot;, &quot;&quot;), &quot;^[a-f0-9]{32}$&quot;))">
            <set-variable name="edgeForwardingChecks" value="@{
              var headers = context.Request.Headers;
              var peer = headers.GetValueOrDefault(&quot;x-edge-proof-expected-peer&quot;, &quot;&quot;);
              var host = headers.GetValueOrDefault(&quot;x-edge-proof-expected-host&quot;, &quot;&quot;);
              var peerMatches = peer.Length > 0 &amp;&amp; headers.GetValueOrDefault(&quot;X-Forwarded-For&quot;, &quot;&quot;) == peer;
              var hostMatches = host.Length > 0 &amp;&amp; headers.GetValueOrDefault(&quot;X-Forwarded-Host&quot;, &quot;&quot;) == host;
              var protocolMatches = headers.GetValueOrDefault(&quot;X-Forwarded-Proto&quot;, &quot;&quot;) == &quot;https&quot;;
              return (peerMatches ? &quot;1&quot; : &quot;0&quot;) + (hostMatches ? &quot;1&quot; : &quot;0&quot;) + (protocolMatches ? &quot;1&quot; : &quot;0&quot;);
            }" />
          </when>
        </choose>
        <set-header name="x-edge-proof-expected-peer" exists-action="delete" />
        <set-header name="x-edge-proof-expected-host" exists-action="delete" />
        <set-backend-service base-url="https://${local.storage_host}" />
        <rewrite-uri template="/synthetic?restype=container&amp;comp=list" copy-unmatched-params="false" />
        <set-header name="x-ms-date" exists-action="override"><value>@(DateTime.UtcNow.ToString("R"))</value></set-header>
        <set-header name="x-ms-version" exists-action="override"><value>2023-11-03</value></set-header>
        <authentication-managed-identity resource="https://storage.azure.com/"
          client-id="${azurerm_user_assigned_identity.gateway.client_id}" ignore-error="false" />
      </inbound>
      <backend><forward-request timeout="15" /></backend>
      <outbound>
        <set-header name="Cache-Control" exists-action="override"><value>no-store</value></set-header>
        <set-header name="x-network-proof-request" exists-action="override"><value>@(context.RequestId.ToString())</value></set-header>
        <set-header name="x-network-proof-forwarding" exists-action="delete" />
        <set-header name="x-network-proof-forwarding-checks" exists-action="delete" />
        <choose>
          <when condition="@(context.Variables.ContainsKey(&quot;edgeForwardingChecks&quot;))">
            <set-header name="x-network-proof-forwarding-checks" exists-action="override">
              <value>@((string)context.Variables[&quot;edgeForwardingChecks&quot;])</value>
            </set-header>
          </when>
        </choose>
        <choose>
          <when condition="@(context.Variables.ContainsKey(&quot;edgeForwardingChecks&quot;) &amp;&amp; (string)context.Variables[&quot;edgeForwardingChecks&quot;] == &quot;111&quot;)">
            <set-header name="x-network-proof-forwarding" exists-action="override"><value>matched</value></set-header>
          </when>
        </choose>
      </outbound>
      <on-error />
    </policies>
  XML
  depends_on          = [azurerm_role_assignment.private_origin]
}

output "network_proof" {
  value = {
    gateway_id          = azapi_resource.gateway.id
    gateway_host        = local.gateway_host
    gateway_private_ip  = one(azurerm_private_endpoint.endpoint["gateway"].private_service_connection).private_ip_address
    gateway_endpoint_id = azurerm_private_endpoint.endpoint["gateway"].id
    storage_id          = azapi_resource.storage.id
    storage_private_ip  = one(azurerm_private_endpoint.endpoint["storage"].private_service_connection).private_ip_address
    storage_endpoint_id = azurerm_private_endpoint.endpoint["storage"].id
    storage_host        = local.storage_host
    probe_path          = var.publish_probe ? "/network-proof/probe" : null
    client_subnet_id    = azurerm_subnet.clients.id
    integration_id      = azurerm_subnet.integration.id
    private_only        = var.private_only
  }
}
