terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

variable "tenant_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", var.tenant_id))
    error_message = "Supply the approved Azure tenant GUID."
  }
}

variable "subscription_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", var.subscription_id))
    error_message = "Supply the approved Azure subscription GUID."
  }
}

variable "plans" {
  description = "Owned Defender pilot settings. Keep an adopted plan in state and set its tier to Free to restore the lab baseline."
  type = map(object({
    tier               = string
    expected_live_tier = string
  }))
  default = {}
  validation {
    condition = alltrue([
      for name, plan in var.plans : contains(["AI", "Api"], name) &&
      contains(["Free", "Standard"], plan.tier) && contains(["Free", "Standard"], plan.expected_live_tier)
    ])
    error_message = "This pilot supports only the AI and Api plans at Free and Standard tiers."
  }
}

variable "paid_review" {
  description = "Exact reviewed cost and notification evidence supplied by the subscription security pipeline."
  type = object({
    cost_report_path         = string
    cost_report_sha256       = string
    billing_review_sha256    = string
    subscription_budget_name = string
  })
  default = null
}

variable "rest_api" {
  description = "One reviewed service-level REST API. Remove the collection before restoring the Api pricing plan."
  type = object({
    id                 = string
    eligibility_sha256 = string
  })
  default = null
}

provider "azapi" {
  tenant_id                  = var.tenant_id
  subscription_id            = var.subscription_id
  skip_provider_registration = true
}

locals {
  scope        = "/subscriptions/${var.subscription_id}"
  pricing_type = "Microsoft.Security/pricings@2024-01-01"
  cost         = try(jsondecode(file(var.paid_review.cost_report_path)), null)
  paid_review_valid = try(
    filesha256(var.paid_review.cost_report_path) == var.paid_review.cost_report_sha256 &&
    can(regex("^[a-f0-9]{64}$", var.paid_review.billing_review_sha256)) &&
    local.cost.currency == "USD" && tonumber(local.cost.campaign_ceiling_usd) == 50 &&
    local.cost.next_estimate.fits_ceiling == true && tonumber(local.cost.next_estimate.usd) > 0 &&
    tonumber(local.cost.reserved_usd) >= 0 &&
    tonumber(local.cost.reserved_usd) + tonumber(local.cost.next_estimate.usd) <= 50 &&
    timecmp(local.cost.observed_at, timeadd(plantimestamp(), "1s")) <= 0 &&
    timecmp(timeadd(local.cost.observed_at, "30m"), plantimestamp()) >= 0,
    false
  )
  api_parts = var.rest_api == null ? null : try(regex(
    "^(${local.scope}/resourcegroups/[a-z0-9_.()-]+/providers/microsoft[.]apimanagement/service/[a-z0-9-]+)/apis/([a-z0-9_.;-]+)$",
    lower(var.rest_api.id)
  ), null)
}

data "azapi_resource" "budget" {
  count                  = var.paid_review == null || !anytrue([for plan in var.plans : plan.tier == "Standard"]) ? 0 : 1
  type                   = "Microsoft.Consumption/budgets@2023-05-01"
  name                   = var.paid_review.subscription_budget_name
  parent_id              = local.scope
  response_export_values = ["properties"]

  lifecycle {
    precondition {
      condition     = can(regex("^[A-Za-z0-9_.-]{1,60}$", var.paid_review.subscription_budget_name))
      error_message = "Supply one existing subscription-level Azure budget name."
    }
    postcondition {
      condition = try(
        self.output.properties.amount == 50 && self.output.properties.timeGrain == "Monthly" &&
        self.output.properties.category == "Cost" && self.output.properties.currentSpend.unit == "USD" &&
        length(keys(try(self.output.properties.filter, {}))) == 0 &&
        toset([for item in values(self.output.properties.notifications) : item.threshold
          if item.enabled && item.thresholdType == "Actual" && item.operator == "GreaterThanOrEqualTo" &&
          length(try(item.contactEmails, [])) > 0
      ]) == toset([50, 100]), false)
      error_message = "The bound subscription requires an unfiltered monthly USD 50 budget with enabled actual-spend email alerts at USD 25 and USD 50."
    }
  }
}

data "azapi_resource" "pricing" {
  for_each               = var.plans
  type                   = local.pricing_type
  name                   = each.key
  parent_id              = local.scope
  response_export_values = ["properties"]
}

resource "azapi_resource" "pricing" {
  for_each   = var.plans
  type       = local.pricing_type
  name       = each.key
  parent_id  = local.scope
  depends_on = [data.azapi_resource.budget]
  body = {
    properties = merge(
      { pricingTier = each.value.tier },
      each.key == "AI" && each.value.tier == "Standard" ? {
        extensions = [{ name = "AIPromptEvidence", isEnabled = "False" }]
      } : {},
      each.key == "Api" && each.value.tier == "Standard" ? { subPlan = "P1" } : {}
    )
  }

  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = each.value.tier == "Free" || local.paid_review_valid
      error_message = "Paid Defender requires fresh cost headroom and reviewed billing and $25/$50 notification evidence."
    }
    precondition {
      condition = try(
        data.azapi_resource.pricing[each.key].output.properties.pricingTier == each.value.expected_live_tier &&
        alltrue([for extension in try(data.azapi_resource.pricing[each.key].output.properties.extensions, []) :
          each.key == "AI" && extension.name == "AIPromptEvidence" && extension.isEnabled == "False"
        ]) &&
        (each.value.expected_live_tier == "Free" || each.key != "Api" ||
      data.azapi_resource.pricing[each.key].output.properties.subPlan == "P1"), false)
      error_message = "The live plan differs from the reviewed pilot tier, subplan or extension state."
    }
  }
}

data "azapi_resource" "api" {
  count                  = var.rest_api == null ? 0 : 1
  type                   = "Microsoft.ApiManagement/service/apis@2024-05-01"
  resource_id            = var.rest_api.id
  response_export_values = ["properties"]

  lifecycle {
    precondition {
      condition = (
        local.api_parts != null && try(var.plans["Api"].tier == "Standard", false) &&
        can(regex("^[a-f0-9]{64}$", var.rest_api.eligibility_sha256))
      )
      error_message = "An approved service-level REST API in the bound subscription requires a reviewed Api P1 plan."
    }
    postcondition {
      condition     = try(self.output.properties.apiType, self.output.properties.type, "") == "http"
      error_message = "The selected APIM resource does not report an HTTP API type."
    }
  }
}

resource "azapi_resource" "api_collection" {
  count      = var.rest_api == null ? 0 : 1
  type       = "Microsoft.Security/apiCollections@2023-11-15"
  name       = try(local.api_parts[1], "invalid")
  parent_id  = try(local.api_parts[0], local.scope)
  depends_on = [azapi_resource.pricing, data.azapi_resource.api]
}
