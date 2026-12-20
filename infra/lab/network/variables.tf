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

variable "runner" {
  type = object({
    nonce          = string
    image_version  = string
    ssh_public_key = string
    vm_size        = optional(string, "Standard_B2ats_v2")
  })
  default = null
  validation {
    condition = var.runner == null ? true : (
      can(regex("^[a-f0-9]{32}$", var.runner.nonce)) &&
      can(regex("^24\\.04\\.[0-9]+$", var.runner.image_version)) &&
      contains(["Standard_B2ats_v2", "Standard_D2ls_v6"], var.runner.vm_size) &&
      can(regex("^ssh-rsa [A-Za-z0-9+/=]+$", var.runner.ssh_public_key))
    )
    error_message = "Supply a fresh 128-bit hex nonce, exact Ubuntu image version, supported VM size and RSA public key without comments."
  }
}
