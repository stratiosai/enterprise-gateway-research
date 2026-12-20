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
variable "factory" { type = string }
variable "environment" { type = map(string) }
variable "credential_env" { type = string }
variable "secret_id" { type = string }
variable "tags" { type = map(string) }

resource "azurerm_container_app" "service" {
  name                         = var.name
  container_app_environment_id = var.environment_id
  resource_group_name          = var.group
  revision_mode                = "Single"
  tags                         = var.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [var.identity]
  }

  registry {
    server   = var.registry
    identity = var.identity
  }

  secret {
    name                = "credential"
    identity            = var.identity
    key_vault_secret_id = var.secret_id
  }

  ingress {
    target_port                = 8080
    external_enabled           = var.external_ingress
    allow_insecure_connections = false
    transport                  = "http"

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

      env {
        name        = var.credential_env
        secret_name = "credential"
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
