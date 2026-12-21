variable "tenant_id" { type = string }
variable "subscription_id" { type = string }
variable "expires_at" { type = string }
variable "publisher_email" { type = string }
variable "catalog_app_id" {
  type    = string
  default = null
}
variable "catalog_principal_id" {
  type    = string
  default = null
}
variable "catalog_gateway_role_id" {
  type    = string
  default = null
}
variable "public_client_id" {
  type    = string
  default = null
}

variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Provide the disposable run ID."
  }
}

variable "catalog_origin" {
  type    = string
  default = null
  validation {
    condition     = var.catalog_origin == null || can(regex("^https://[a-z0-9-]+\\.[a-z0-9.-]+\\.azurecontainerapps\\.io$", var.catalog_origin))
    error_message = "Use the HTTPS origin of the run-owned Catalog container app."
  }
}

variable "hosted_client_id" {
  type    = string
  default = null
  validation {
    condition     = var.hosted_client_id == null || can(regex("^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$", var.hosted_client_id))
    error_message = "Use the approved confidential client application ID."
  }
}
