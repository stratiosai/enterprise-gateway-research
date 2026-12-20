variable "tenant_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", var.tenant_id)) && var.tenant_id != "00000000-0000-0000-0000-000000000000"
    error_message = "Provide the canonical lab Entra tenant ID."
  }
}

variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Provide the disposable run ID."
  }
}

variable "subjects" {
  type      = map(string)
  sensitive = false
  validation {
    condition = (
      toset(keys(var.subjects)) == toset(["A", "B"]) &&
      length(distinct(values(var.subjects))) == 2 &&
      alltrue([for id in values(var.subjects) : can(regex("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", id)) && id != "00000000-0000-0000-0000-000000000000"])
    )
    error_message = "Provide distinct canonical IDs for approved lab users A and B."
  }
}
