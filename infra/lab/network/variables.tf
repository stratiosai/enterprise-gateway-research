variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Use an isolated lab run ID."
  }
}
variable "tenant_id" { type = string }
variable "subscription_id" { type = string }
variable "region" { type = string }
variable "expires_at" { type = string }
variable "publisher_email" { type = string }

variable "address_space" {
  type    = string
  default = "10.84.25.0/24"
  validation {
    condition     = try(cidrhost(var.address_space, 0) == split("/", var.address_space)[0] && can(regex("^10\\.[0-9]+\\.[0-9]+\\.0/24$", var.address_space)), false)
    error_message = "Choose a canonical, nonoverlapping RFC1918 /24 from 10.0.0.0/8 for this lab."
  }
}

variable "private_only" {
  type    = bool
  default = false
}

variable "publish_probe" {
  type    = bool
  default = false
}
