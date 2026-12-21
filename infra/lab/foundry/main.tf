terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azapi = {
      source  = "azure/azapi"
      version = "= 2.8.0"
    }
  }
}

variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[a-f0-9]{12}$", var.run))
    error_message = "Use a disposable gateway run ID."
  }
}
variable "region" { type = string }
variable "subscription_id" { type = string }
variable "tenant_id" { type = string }
variable "operator" { type = string }
variable "users" { type = map(string) }
variable "operator_role" { type = string }
variable "consumer_role" { type = string }
variable "author_subjects" {
  type    = set(string)
  default = []
  validation {
    condition     = alltrue([for label in var.author_subjects : contains(["A", "B"], label)])
    error_message = "Only approved synthetic test subjects may receive the project author role."
  }
}
variable "expires_at" { type = string }

provider "azapi" {
  subscription_id            = var.subscription_id
  tenant_id                  = var.tenant_id
  skip_provider_registration = true
}

locals {
  group = "/subscriptions/${var.subscription_id}/resourceGroups/rg-${var.run}"
  tags  = { purpose = "enterprise-gateway-disposable-lab", run = var.run, expires_at = var.expires_at }
  roles = merge({ operator = { principal = var.operator, role = var.operator_role } }, {
    for label, user in var.users : label => { principal = user, role = contains(var.author_subjects, label) ? var.operator_role : var.consumer_role }
  })
}

resource "azapi_resource" "account" {
  type      = "Microsoft.CognitiveServices/accounts@2025-06-01"
  parent_id = local.group
  name      = "${var.run}-foundry"
  location  = var.region
  tags      = local.tags
  identity { type = "SystemAssigned" }
  body = {
    kind = "AIServices"
    sku  = { name = "S0" }
    properties = {
      customSubDomainName    = "${var.run}-foundry"
      allowProjectManagement = true
      disableLocalAuth       = true
    }
  }
}

resource "azapi_resource" "project" {
  type      = "Microsoft.CognitiveServices/accounts/projects@2025-06-01"
  parent_id = azapi_resource.account.id
  name      = "gateway-proof"
  location  = var.region
  tags      = local.tags
  identity { type = "SystemAssigned" }
  body       = { properties = { displayName = "Gateway proof" } }
  depends_on = [azapi_resource.model]
}

resource "azapi_resource" "model" {
  type      = "Microsoft.CognitiveServices/accounts/deployments@2025-06-01"
  parent_id = azapi_resource.account.id
  name      = "nano"
  body = {
    sku = { name = "GlobalStandard", capacity = 1 }
    properties = {
      model = { format = "OpenAI", name = "gpt-5-nano", version = "2025-08-07" }
    }
  }
}

resource "azapi_resource" "project_role" {
  for_each  = local.roles
  type      = "Microsoft.Authorization/roleAssignments@2022-04-01"
  parent_id = azapi_resource.project.id
  name      = uuidv5("url", "${azapi_resource.project.id}/${each.value.principal}/${each.value.role}")
  body = {
    properties = {
      principalId      = each.value.principal
      principalType    = "User"
      roleDefinitionId = "/subscriptions/${var.subscription_id}/providers/Microsoft.Authorization/roleDefinitions/${each.value.role}"
    }
  }
}

output "project_id" { value = azapi_resource.project.id }
output "endpoint" {
  value = "https://${azapi_resource.account.name}.services.ai.azure.com/api/projects/${azapi_resource.project.name}"
}
