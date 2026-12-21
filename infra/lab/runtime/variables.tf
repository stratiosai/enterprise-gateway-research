variable "tenant_id" { type = string }
variable "subscription_id" { type = string }
variable "expires_at" { type = string }
variable "image_publisher_id" { type = string }
variable "audit_reviewer_id" { type = string }
variable "security_operator_id" {
  type    = string
  default = null
  validation {
    condition = var.security_operator_id == null ? true : (
      can(regex("^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$", var.security_operator_id))
    )
    error_message = "Use an approved Entra security operator object ID."
  }
}

variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Provide the disposable run alias."
  }
}

variable "workload" {
  type = object({
    digest                 = string
    audit_secret_version   = string
    catalog_secret_version = string
    catalog_app_id         = string
    records_app_id         = string
    public_client_id       = string
    hosted_client_id       = optional(string)
    gateway_client_id      = string
    gateway_principal_id   = string
    subject_a              = string
    subject_b              = string
  })
  nullable = true
  default  = null
  validation {
    condition = var.workload == null || try(
      can(regex("^sha256:[a-f0-9]{64}$", var.workload.digest)) &&
      var.workload.subject_a != var.workload.subject_b &&
      alltrue([for version in [var.workload.audit_secret_version, var.workload.catalog_secret_version] : can(regex("^[a-f0-9]{32}$", version))]), false
    )
    error_message = "The workload requires an immutable SHA-256 digest and separate test subjects."
  }
}
