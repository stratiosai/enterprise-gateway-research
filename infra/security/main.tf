terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "tenant_id" { type = string }
variable "subscription_id" { type = string }
variable "workspace_region" { type = string }
variable "workspace_id" { type = string }
variable "source_components" {
  description = "Approved Application Insights resource IDs that already route into the target workspace."
  type        = set(string)
  validation {
    condition = length(var.source_components) > 0 && alltrue([
      for id in var.source_components : can(regex("^/subscriptions/[a-f0-9-]{36}/resourcegroups/[a-z0-9_.()-]+/providers/microsoft[.]insights/components/[a-z0-9_.()-]+$", lower(id)))
    ])
    error_message = "Provide the exact ARM IDs of the approved Application Insights components."
  }
}
variable "enabled" {
  description = "Enable the reviewed rule and its incident creation."
  type        = bool
  default     = false
}
variable "proof" {
  type = object({
    run          = string
    request_id   = string
    principal_id = string
    client_id    = string
    starts_utc   = string
    expires_utc  = string
  })
  default = null
  validation {
    condition = var.proof == null ? true : try(
      can(regex("^eg-[a-f0-9]{12}$", var.proof.run)) &&
      alltrue([for id in [var.proof.request_id, var.proof.principal_id, var.proof.client_id] :
        can(regex("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$", id))
      ]) &&
      alltrue([for time in [var.proof.starts_utc, var.proof.expires_utc] :
        can(regex("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$", time))
      ]) &&
      timecmp(var.proof.expires_utc, var.proof.starts_utc) > 0 &&
      timecmp(var.proof.expires_utc, timeadd(var.proof.starts_utc, "2h")) <= 0, false
    )
    error_message = "Provide a run alias, exact case identifiers, and a positive UTC proof window of at most two hours."
  }
}

provider "azapi" {
  tenant_id                  = var.tenant_id
  subscription_id            = var.subscription_id
  skip_provider_registration = true
}

data "azapi_resource" "workspace" {
  type                   = "Microsoft.OperationalInsights/workspaces@2023-09-01"
  resource_id            = var.workspace_id
  response_export_values = ["location"]
  lifecycle {
    precondition {
      condition = can(regex(
        "^/subscriptions/${lower(var.subscription_id)}/resourcegroups/[a-z0-9_.()-]+/providers/microsoft[.]operationalinsights/workspaces/[a-z0-9-]+$",
        lower(var.workspace_id)
      )) && can(regex("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$", lower(var.tenant_id)))
      error_message = "The target must be an explicit workspace within the bound tenant and subscription."
    }
    postcondition {
      condition     = try(lower(self.output.location), "") == lower(var.workspace_region)
      error_message = "The destination workspace does not match the approved region."
    }
  }
}

data "azapi_resource" "onboarding" {
  type      = "Microsoft.SecurityInsights/onboardingStates@2025-09-01"
  parent_id = data.azapi_resource.workspace.id
  name      = "default"
}

locals {
  suffix = var.proof == null ? "operational" : var.proof.request_id
  query = templatefile("${path.module}/gateway-denials.kql.tftpl", {
    source_resources = jsonencode(sort([for id in var.source_components : lower(id)]))
    tenant_id        = lower(var.tenant_id)
    proof            = var.proof
    minimum_denials  = var.proof == null ? 3 : 1
  })
}

resource "azapi_resource" "gateway_denials" {
  type      = "Microsoft.SecurityInsights/alertRules@2025-09-01"
  parent_id = data.azapi_resource.workspace.id
  name      = uuidv5("url", "${lower(var.workspace_id)}|enterprise-mcp-denials|${local.suffix}")
  body = {
    kind = "Scheduled"
    properties = {
      displayName           = var.proof == null ? "Enterprise MCP unapproved tool denials" : "Lab MCP denial | ${var.proof.run}"
      description           = "Authenticated gateway denials before upstream forwarding."
      enabled               = var.enabled
      severity              = "Low"
      query                 = local.query
      queryFrequency        = "PT5M"
      queryPeriod           = var.proof == null ? "PT5M" : "PT15M"
      suppressionDuration   = var.proof == null ? "PT5M" : "PT2H"
      suppressionEnabled    = var.proof != null
      triggerOperator       = "GreaterThan"
      triggerThreshold      = 0
      eventGroupingSettings = { aggregationKind = "AlertPerResult" }
      incidentConfiguration = {
        createIncident = var.enabled
        groupingConfiguration = {
          enabled              = false
          lookbackDuration     = "PT5M"
          matchingMethod       = "AllEntities"
          reopenClosedIncident = false
        }
      }
      customDetails = { for name in ["ClientId", "RequestId", "Gateway", "PolicyRevision", "ToolClass", "Denials"] : name => name }
      entityMappings = [{
        entityType    = "Account"
        fieldMappings = [for name in ["AadTenantId", "AadUserId"] : { identifier = name, columnName = name }]
      }]
    }
  }
  depends_on = [data.azapi_resource.onboarding]
  lifecycle {
    precondition {
      condition = var.proof == null ? true : length(var.source_components) == 1 && alltrue([
        for id in var.source_components :
        endswith(lower(id), "/resourcegroups/rg-${var.proof.run}/providers/microsoft.insights/components/${var.proof.run}-insights")
      ])
      error_message = "The exact proof must use only the Application Insights component bound to its disposable run."
    }
  }
}

output "rule_id" { value = azapi_resource.gateway_denials.id }
