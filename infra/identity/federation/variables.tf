variable "run" {
  type = string
  validation {
    condition     = can(regex("^eg-[0-9a-f]{12}$", var.run))
    error_message = "Use a disposable lab run ID."
  }
}

variable "tenant_id" {
  type = string
  validation {
    condition     = can(regex("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", var.tenant_id)) && var.tenant_id != "00000000-0000-0000-0000-000000000000"
    error_message = "Use the approved Entra lab tenant object ID."
  }
}

variable "actors" {
  type = map(string)
  validation {
    condition = (
      toset(keys(var.actors)) == toset(["reader", "analyst"]) &&
      length(distinct(values(var.actors))) == 2 &&
      alltrue([for id in values(var.actors) :
        can(regex("^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$", id)) && id != "00000000-0000-0000-0000-000000000000"
      ])
    )
    error_message = "Supply different approved Entra user object IDs for reader and analyst."
  }
}

variable "clients" {
  type = map(object({
    kind         = string
    redirect_uri = optional(string)
  }))
  validation {
    condition = toset(keys(var.clients)) == toset(["foundry", "studio", "codex-desktop"]) && alltrue([
      for client in values(var.clients) : (
        client.kind == "web" ? (
          client.redirect_uri == null || can(regex("^https://[a-zA-Z0-9.-]+(:[0-9]+)?(/[^#*[:space:]]*)?$", client.redirect_uri))
          ) : (
          client.kind == "public" && can(regex("^http://localhost(:[0-9]+)?(/[^#*[:space:]]*)?$", client.redirect_uri))
        )
      )
    ])
    error_message = "Supply an exact HTTPS web callback when known, and an exact localhost callback for each public client."
  }
}
