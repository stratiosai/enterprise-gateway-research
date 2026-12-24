terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.81.0, < 5.0.0"
    }
  }
}

variable "deployment" {
  description = "Approved regional resource group, dedicated delegated subnet, static frontend IP and diagnostic workspace."
  type = object({
    name                = string
    region              = string
    resource_group_name = string
    subnet_id           = string
    frontend_ip         = string
    workspace_id        = string
    tags                = map(string)
  })
}

variable "listener" {
  description = "Employee HTTPS hostname and the gateway identity and versionless Key Vault certificate secret reference."
  type = object({
    hostname              = string
    identity_id           = string
    certificate_secret_id = string
  })

  validation {
    condition = (
      can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", var.listener.hostname)) &&
      can(regex("^https://[a-z0-9-]+\\.vault\\.azure\\.net/secrets/[a-zA-Z0-9-]+/?$", var.listener.certificate_secret_id))
    )
    error_message = "Supply an exact lowercase listener hostname and a versionless Azure Key Vault secret URI."
  }
}

variable "apim" {
  description = "Standard v2 gateway hostname, resolved privately from the Application Gateway subnet, and reviewed timeout."
  type = object({
    hostname                = string
    request_timeout_seconds = optional(number, 120)
  })

  validation {
    condition = (
      can(regex("^[a-z0-9][a-z0-9-]*[a-z0-9]\\.azure-api\\.net$", var.apim.hostname)) &&
      var.apim.request_timeout_seconds >= 30 && var.apim.request_timeout_seconds <= 600 &&
      floor(var.apim.request_timeout_seconds) == var.apim.request_timeout_seconds
    )
    error_message = "Use the exact default APIM hostname and an integer request timeout from 30 to 600 seconds."
  }
}

variable "synthetic_block" {
  description = "Enable the harmless block control only on a disposable lab listener."
  type        = bool
  default     = false
}

resource "azurerm_web_application_firewall_policy" "employee" {
  name                = var.deployment.name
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
    for_each = var.synthetic_block ? [true] : []
    content {
      name      = "DenySyntheticEdgeProbe"
      priority  = 10
      rule_type = "MatchRule"
      action    = "Block"
      enabled   = true

      match_conditions {
        match_variables {
          variable_name = "RequestHeaders"
          selector      = "x-enterprise-edge-proof"
        }
        operator     = "Equal"
        match_values = ["deny-synthetic"]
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

resource "azurerm_application_gateway" "employee" {
  name                = var.deployment.name
  resource_group_name = var.deployment.resource_group_name
  location            = var.deployment.region
  tags                = var.deployment.tags

  sku {
    name     = "WAF_v2"
    tier     = "WAF_v2"
    capacity = 1
  }

  identity {
    type         = "UserAssigned"
    identity_ids = [var.listener.identity_id]
  }

  global {
    request_buffering_enabled  = true
    response_buffering_enabled = false
  }

  gateway_ip_configuration {
    name      = "regional-edge"
    subnet_id = var.deployment.subnet_id
  }

  frontend_ip_configuration {
    name                          = "employee-private"
    subnet_id                     = var.deployment.subnet_id
    private_ip_address_allocation = "Static"
    private_ip_address            = var.deployment.frontend_ip
  }

  dynamic "frontend_ip_configuration" {
    for_each = var.external == null ? [] : [var.external.public_ip_id]
    content {
      name                 = "external-ipv4"
      public_ip_address_id = frontend_ip_configuration.value
    }
  }

  frontend_port {
    name = "https"
    port = 443
  }

  dynamic "ssl_certificate" {
    for_each = local.listener_configurations
    iterator = listener
    content {
      name                = listener.value.certificate_name
      key_vault_secret_id = listener.value.certificate_secret_id
    }
  }

  ssl_policy {
    policy_type = "Predefined"
    policy_name = "AppGwSslPolicy20220101S"
  }

  dynamic "http_listener" {
    for_each = local.listener_configurations
    iterator = listener
    content {
      name                           = listener.value.listener_name
      frontend_ip_configuration_name = listener.value.frontend_name
      frontend_port_name             = "https"
      host_name                      = listener.value.hostname
      protocol                       = "Https"
      ssl_certificate_name           = listener.value.certificate_name
      require_sni                    = true
      firewall_policy_id             = listener.value.policy_id
    }
  }

  dynamic "backend_address_pool" {
    for_each = local.listener_configurations
    iterator = listener
    content {
      name  = listener.value.pool_name
      fqdns = [listener.value.apim_hostname]
    }
  }

  dynamic "backend_http_settings" {
    for_each = local.listener_configurations
    iterator = listener
    content {
      name                                 = listener.value.settings_name
      protocol                             = "Https"
      port                                 = 443
      cookie_based_affinity                = "Disabled"
      host_name                            = listener.value.apim_hostname
      sni_name                             = listener.value.apim_hostname
      sni_validation_enabled               = true
      certificate_chain_validation_enabled = true
      probe_name                           = listener.value.probe_name
      request_timeout                      = var.apim.request_timeout_seconds
    }
  }

  dynamic "probe" {
    for_each = local.listener_configurations
    iterator = listener
    content {
      name                = listener.value.probe_name
      protocol            = "Https"
      host                = listener.value.apim_hostname
      path                = "/status-0123456789abcdef"
      interval            = 30
      timeout             = 10
      unhealthy_threshold = 3

      match {
        status_code = ["200"]
      }
    }
  }

  dynamic "rewrite_rule_set" {
    for_each = local.listener_configurations
    iterator = listener
    content {
      name = "${listener.key}-forwarding"

      rewrite_rule {
        name          = "${listener.key}-request-context"
        rule_sequence = 100

        request_header_configuration {
          header_name  = "X-Forwarded-For"
          header_value = "{var_client_ip}"
        }

        request_header_configuration {
          header_name  = "X-Forwarded-Host"
          header_value = listener.value.hostname
        }

        request_header_configuration {
          header_name  = "X-Forwarded-Proto"
          header_value = "https"
        }
      }
    }
  }

  dynamic "request_routing_rule" {
    for_each = local.listener_configurations
    iterator = listener
    content {
      name                       = listener.value.route_name
      rule_type                  = "Basic"
      priority                   = listener.value.priority
      http_listener_name         = listener.value.listener_name
      rewrite_rule_set_name      = "${listener.key}-forwarding"
      backend_address_pool_name  = listener.value.pool_name
      backend_http_settings_name = listener.value.settings_name
    }
  }

  depends_on = [data.azapi_resource.external_frontend, data.azapi_resource.external_apim]

  lifecycle {
    precondition {
      condition = (
        length(distinct(local.listener_hosts)) == length(local.listener_hosts) &&
        length(distinct(local.apim_hosts)) == length(local.apim_hosts) &&
        (var.external == null ? true :
        split("/", lower(var.external.public_ip_id))[2] == split("/", lower(var.deployment.subnet_id))[2])
      )
      error_message = "Each audience needs a distinct listener hostname and APIM origin. The public IPv4 resource must belong to the gateway subscription."
    }
  }
}

resource "azurerm_monitor_diagnostic_setting" "employee" {
  name                           = "edge-access-and-firewall"
  target_resource_id             = azurerm_application_gateway.employee.id
  log_analytics_workspace_id     = var.deployment.workspace_id
  log_analytics_destination_type = "Dedicated"

  enabled_log {
    category = "ApplicationGatewayAccessLog"
  }

  enabled_log {
    category = "ApplicationGatewayFirewallLog"
  }
}

output "application_gateway_id" {
  value = azurerm_application_gateway.employee.id
}
