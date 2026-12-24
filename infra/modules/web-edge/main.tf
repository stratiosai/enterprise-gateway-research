terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "endpoint_id" {
  type = string
  validation {
    condition     = can(regex("(?i)^/subscriptions/[0-9a-f-]{36}/resourceGroups/[^/]+/providers/Microsoft\\.Cdn/profiles/[^/]+/afdEndpoints/[^/]+$", var.endpoint_id))
    error_message = "Use the existing Azure Front Door endpoint ARM ID."
  }
}

variable "route" {
  type = object({
    name         = string
    path         = string
    domain_id    = string
    origin_group = string
  })

  validation {
    condition = (
      can(regex("^[a-z][a-z0-9-]{0,62}$", var.route.name)) &&
      can(regex("^/([a-z0-9_-]+(/[a-z0-9_-]+)*)?$", var.route.path))
    )
    error_message = "Use a reviewed route name and a static web path prefix."
  }
}

locals {
  profile = split("/afdendpoints/", lower(var.endpoint_id))[0]
  session_paths = [
    "/.auth/login/aad",
    "/.auth/login/aad/callback",
    "/.auth/logout",
  ]
  paths = var.route.path == "/" ? ["/*"] : concat([var.route.path, "${var.route.path}/*"], local.session_paths)
}

resource "azapi_resource" "staged_route" {
  type      = "Microsoft.Cdn/profiles/afdEndpoints/routes@2024-02-01"
  name      = var.route.name
  parent_id = var.endpoint_id

  body = {
    properties = {
      enabledState        = "Disabled"
      forwardingProtocol  = "HttpsOnly"
      httpsRedirect       = "Disabled"
      linkToDefaultDomain = "Disabled"
      supportedProtocols  = ["Https"]
      customDomains       = [{ id = var.route.domain_id }]
      originGroup         = { id = var.route.origin_group }
      patternsToMatch     = local.paths
      ruleSets            = []
    }
  }

  lifecycle {
    precondition {
      condition = (
        startswith(lower(var.route.domain_id), "${local.profile}/customdomains/") &&
        length(split("/", var.route.domain_id)) == 11 &&
        can(regex("/[A-Za-z0-9_-]{1,90}$", var.route.domain_id)) &&
        startswith(lower(var.route.origin_group), "${local.profile}/origingroups/") &&
        length(split("/", var.route.origin_group)) == 11 &&
        can(regex("/[A-Za-z0-9_-]{1,90}$", var.route.origin_group))
      )
      error_message = "Use an existing custom domain and origin group in this Front Door profile."
    }
  }
}
