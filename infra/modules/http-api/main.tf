terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "gateway_id" {
  type = string
  validation {
    condition     = can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/Microsoft\\.ApiManagement/service/[^/]+$", var.gateway_id))
    error_message = "Use the existing approved APIM service ARM ID."
  }
}

variable "route" {
  type = object({
    name         = string
    path         = string
    display_name = string
    service_url  = string
  })
  validation {
    condition = (
      can(regex("^[a-z][a-z0-9-]{0,62}$", var.route.name)) &&
      can(regex("^[a-z0-9_-]+(/[a-z0-9_-]+)*$", var.route.path)) &&
      trimspace(var.route.display_name) != "" &&
      can(regex("^https://[a-z0-9.-]+(:[0-9]+)?(/[a-zA-Z0-9_./-]*)?$", var.route.service_url))
    )
    error_message = "Use a reviewed API name, gateway-relative path, display name and HTTPS service URL."
  }
}

variable "operations" {
  type = map(object({
    method = string
    path   = string
  }))
  validation {
    condition = (
      length(var.operations) > 0 &&
      alltrue([for key, operation in var.operations :
        can(regex("^[a-z][a-z0-9-]{0,62}$", key)) &&
        contains(["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"], operation.method) &&
        can(regex("^/([a-z0-9_-]+(/[a-z0-9_-]+)*)?$", operation.path))
      ]) &&
      length(distinct([for operation in values(var.operations) : "${operation.method} ${operation.path}"])) == length(var.operations)
    )
    error_message = "Supply explicit operation names with approved methods and distinct paths."
  }
}

locals {
  api_id = "${var.gateway_id}/apis/${var.route.name}"
}

resource "azapi_resource" "route" {
  type      = "Microsoft.ApiManagement/service/apis@2024-05-01"
  name      = var.route.name
  parent_id = var.gateway_id

  body = {
    properties = {
      type                 = "http"
      path                 = var.route.path
      displayName          = var.route.display_name
      protocols            = ["https"]
      serviceUrl           = var.route.service_url
      subscriptionRequired = false
    }
  }
}

resource "azapi_resource" "staged_policy" {
  type      = "Microsoft.ApiManagement/service/apis/policies@2024-05-01"
  name      = "policy"
  parent_id = local.api_id

  body = {
    properties = {
      format = "rawxml"
      value  = file("${path.module}/staged-policy.xml")
    }
  }

  depends_on = [azapi_resource.route]
}

resource "azapi_resource" "operation" {
  for_each  = var.operations
  type      = "Microsoft.ApiManagement/service/apis/operations@2024-05-01"
  name      = each.key
  parent_id = local.api_id

  body = {
    properties = {
      displayName = each.key
      method      = each.value.method
      urlTemplate = each.value.path
    }
  }

  depends_on = [azapi_resource.staged_policy]
}

output "api_id" {
  value = local.api_id
}
