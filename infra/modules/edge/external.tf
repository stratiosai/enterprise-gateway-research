variable "external" {
  description = "Optional, reviewed IPv4 public frontend and dedicated private APIM origins for external audiences."
  type = object({
    public_ip_id = string
    listeners = map(object({
      hostname              = string
      certificate_secret_id = string
      apim_id               = string
      private_endpoint_id   = string
      source_ipv4_cidrs     = optional(set(string), [])
    }))
  })
  default = null

  validation {
    condition = var.external == null ? true : (
      can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/Microsoft\\.Network/publicIPAddresses/[^/]+$", var.external.public_ip_id)) &&
      length(var.external.listeners) > 0 &&
      alltrue([
        for audience, listener in var.external.listeners :
        contains(["partner", "public"], audience) &&
        can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", listener.hostname)) &&
        can(regex("^https://[a-z0-9-]+\\.vault\\.azure\\.net/secrets/[a-zA-Z0-9-]+/?$", listener.certificate_secret_id)) &&
        can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/Microsoft\\.ApiManagement/service/[a-z0-9][a-z0-9-]*[a-z0-9]$", listener.apim_id)) &&
        can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/Microsoft\\.Network/privateEndpoints/[^/]+$", listener.private_endpoint_id)) &&
        (audience == "partner" ? length(listener.source_ipv4_cidrs) > 0 : length(listener.source_ipv4_cidrs) == 0) &&
        alltrue([for cidr in listener.source_ipv4_cidrs :
          can(cidrnetmask(cidr)) && can(regex("/([1-9]|[12][0-9]|3[0-2])$", cidr))
        ])
      ])
    )
    error_message = "Bind exact partner or public listeners, a public IPv4 ARM ID, versionless certificates, APIM ARM IDs and approved private endpoint ARM IDs. Supply a non-empty IPv4 CIDR set for partner only."
  }
}

locals {
  external_listeners = var.external == null ? {} : var.external.listeners
  external_priority  = { partner = 110, public = 120 }
  listener_hosts     = concat([var.listener.hostname], [for listener in local.external_listeners : listener.hostname])
  external_apim_hosts = {
    for audience, listener in local.external_listeners : audience => "${lower(split("/", listener.apim_id)[8])}.azure-api.net"
  }
  apim_hosts = concat([var.apim.hostname], values(local.external_apim_hosts))
  listener_configurations = merge({
    employee = {
      listener_name         = "employee-private"
      frontend_name         = "employee-private"
      hostname              = var.listener.hostname
      certificate_name      = "employee-listener"
      certificate_secret_id = var.listener.certificate_secret_id
      policy_id             = azurerm_web_application_firewall_policy.employee.id
      apim_hostname         = var.apim.hostname
      pool_name             = "regional-apim"
      settings_name         = "apim-https"
      probe_name            = "apim-status"
      route_name            = "employee-to-regional-apim"
      priority              = 100
    }
    }, {
    for audience, listener in local.external_listeners : "external-${audience}" => {
      listener_name         = "external-${audience}"
      frontend_name         = "external-ipv4"
      hostname              = listener.hostname
      certificate_name      = "external-${audience}"
      certificate_secret_id = listener.certificate_secret_id
      policy_id             = azurerm_web_application_firewall_policy.external[audience].id
      apim_hostname         = local.external_apim_hosts[audience]
      pool_name             = "external-${audience}-apim"
      settings_name         = "external-${audience}-https"
      probe_name            = "external-${audience}-status"
      route_name            = "external-${audience}-to-apim"
      priority              = local.external_priority[audience]
    }
  })
}

data "azapi_resource" "external_frontend" {
  count                  = var.external == null ? 0 : 1
  type                   = "Microsoft.Network/publicIPAddresses@2024-05-01"
  resource_id            = var.external.public_ip_id
  response_export_values = ["location", "sku.name", "properties.publicIPAllocationMethod", "properties.publicIPAddressVersion"]

  lifecycle {
    postcondition {
      condition = try(
        replace(lower(self.output.location), " ", "") == replace(lower(var.deployment.region), " ", "") &&
        self.output.sku.name == "Standard" && self.output.properties.publicIPAllocationMethod == "Static" &&
        self.output.properties.publicIPAddressVersion == "IPv4", false
      )
      error_message = "Use an existing Standard static IPv4 frontend in the gateway region."
    }
  }
}

data "azapi_resource" "external_apim" {
  for_each               = local.external_listeners
  type                   = "Microsoft.ApiManagement/service@2024-05-01"
  resource_id            = each.value.apim_id
  response_export_values = ["properties.publicNetworkAccess", "properties.gatewayUrl", "properties.privateEndpointConnections"]

  lifecycle {
    postcondition {
      condition = try(
        self.output.properties.publicNetworkAccess == "Disabled" &&
        trimsuffix(lower(self.output.properties.gatewayUrl), "/") == "https://${local.external_apim_hosts[each.key]}" &&
        anytrue([for connection in self.output.properties.privateEndpointConnections :
          lower(connection.properties.privateEndpoint.id) == lower(each.value.private_endpoint_id) &&
          connection.properties.privateLinkServiceConnectionState.status == "Approved"
        ]), false
      )
      error_message = "External APIM requires disabled public gateway access and the exact approved private endpoint."
    }
  }
}

resource "azurerm_web_application_firewall_policy" "external" {
  for_each            = local.external_listeners
  name                = "${var.deployment.name}-${each.key}"
  resource_group_name = var.deployment.resource_group_name
  location            = var.deployment.region
  tags                = var.deployment.tags

  policy_settings {
    enabled                          = true
    mode                             = "Prevention"
    request_body_check               = true
    request_body_enforcement         = true
    max_request_body_size_in_kb      = 128
    request_body_inspect_limit_in_kb = 128
  }

  dynamic "custom_rules" {
    for_each = each.key == "partner" ? [each.value.source_ipv4_cidrs] : []
    content {
      name      = "BlockOutsidePartnerNetworks"
      priority  = 10
      rule_type = "MatchRule"
      action    = "Block"
      enabled   = true

      match_conditions {
        match_variables {
          variable_name = "RemoteAddr"
        }
        operator           = "IPMatch"
        negation_condition = true
        match_values       = sort(tolist(custom_rules.value))
      }
    }
  }

  managed_rules {
    managed_rule_set {
      type    = "Microsoft_DefaultRuleSet"
      version = "2.1"
    }
  }
}
