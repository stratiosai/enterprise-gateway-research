terraform {
  required_providers {
    azurerm = { source = "hashicorp/azurerm" }
  }
}

variable "name" { type = string }
variable "group" { type = string }
variable "environment_id" { type = string }
variable "registry" { type = string }
variable "identity" { type = string }
variable "digest" { type = string }
variable "external_ingress" { type = bool }
variable "ingress_ipv4_allow" {
  type    = set(string)
  default = []

  validation {
    condition     = alltrue([for cidr in var.ingress_ipv4_allow : can(cidrnetmask(cidr)) && endswith(cidr, "/32")])
    error_message = "Use one exact IPv4 /32 per approved ingress address."
  }
}
variable "factory" { type = string }
variable "environment" { type = map(string) }
variable "credential_env" {
  type    = string
  default = null
}
variable "secret_id" {
  type    = string
  default = null
}
variable "tags" { type = map(string) }

resource "azurerm_container_app" "service" {
  name                         = var.name
  container_app_environment_id = var.environment_id
  resource_group_name          = var.group
  revision_mode                = "Single"
  workload_profile_name        = "Consumption"
  tags                         = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [var.identity]
  }

  registry {
    server   = var.registry
    identity = var.identity
  }

  dynamic "secret" {
    for_each = var.secret_id == null ? [] : [var.secret_id]
    content {
      name                = "credential"
      identity            = var.identity
      key_vault_secret_id = secret.value
    }
  }

  lifecycle {
    precondition {
      condition     = (var.credential_env == null) == (var.secret_id == null)
      error_message = "The credential environment name and Key Vault secret must be supplied together."
    }
  }

  ingress {
    target_port                = 8080
    external_enabled           = var.external_ingress
    allow_insecure_connections = false
    transport                  = "http"

    dynamic "ip_security_restriction" {
      for_each = var.ingress_ipv4_allow
      content {
        name             = "approved-${replace(trimsuffix(ip_security_restriction.value, "/32"), ".", "-")}"
        action           = "Allow"
        ip_address_range = ip_security_restriction.value
      }
    }

    traffic_weight {
      latest_revision = true
      percentage      = 100
    }
  }

  template {
    min_replicas = 0
    max_replicas = 1
    container {
      name   = "api"
      image  = "${var.registry}/protected-read@${var.digest}"
      args   = [var.factory]
      cpu    = 0.25
      memory = "0.5Gi"

      dynamic "env" {
        for_each = var.environment
        content {
          name  = env.key
          value = env.value
        }
      }

      dynamic "env" {
        for_each = var.credential_env == null ? [] : [var.credential_env]
        content {
          name        = env.value
          secret_name = "credential"
        }
      }

      readiness_probe {
        transport = "HTTP"
        port      = 8080
        path      = "/healthz"
      }
    }
  }
}

output "fqdn" { value = one(azurerm_container_app.service.ingress).fqdn }

output "id" { value = azurerm_container_app.service.id }
