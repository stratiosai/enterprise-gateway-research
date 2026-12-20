terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = ">= 4.53.0, < 5.0.0"
    }
  }
}

variable "firewall" {
  description = "Existing classic Azure Firewall and a reviewed unused application collection priority."
  type = object({
    name                = string
    resource_group_name = string
    collection_name     = string
    priority            = number
  })
}

variable "canary_cidr" {
  description = "One isolated workload subnet. Remove that subnet from any overlapping permissive web rules."
  type        = string

  validation {
    condition = try(
      can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/(1[6-9]|2[0-9]|3[0-2])$", var.canary_cidr)) &&
      cidrhost(var.canary_cidr, 0) == split("/", var.canary_cidr)[0],
      false,
    )
    error_message = "Use one canonical IPv4 workload CIDR with a prefix of /16 or narrower."
  }
}

variable "reviewed_rules" {
  description = "Exact approved HTTP or HTTPS hostnames grouped by protocol and rule owner review."
  type = map(object({
    protocol = string
    fqdns    = set(string)
  }))

  validation {
    condition = length(var.reviewed_rules) > 0 && alltrue([
      for name, rule in var.reviewed_rules :
      can(regex("^[a-z][a-z0-9-]{0,49}$", name)) &&
      contains(["Http", "Https"], rule.protocol) && length(rule.fqdns) > 0 &&
      alltrue([for fqdn in rule.fqdns : (
        length(fqdn) <= 253 &&
        can(regex("^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$", fqdn))
      )])
    ])
    error_message = "Use reviewed HTTP(S) rules with exact lowercase DNS names, without wildcard domains or URLs."
  }
}

resource "azurerm_firewall_application_rule_collection" "canary" {
  name                = var.firewall.collection_name
  azure_firewall_name = var.firewall.name
  resource_group_name = var.firewall.resource_group_name
  priority            = var.firewall.priority
  action              = "Allow"

  dynamic "rule" {
    for_each = var.reviewed_rules
    content {
      name             = rule.key
      source_addresses = [var.canary_cidr]
      target_fqdns     = rule.value.fqdns

      protocol {
        type = rule.value.protocol
        port = rule.value.protocol == "Https" ? 443 : 80
      }
    }
  }
}
