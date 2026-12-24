variable "private_edge" {
  description = "Verified private employee listener and runtime bindings. Null selects the Developer profile."
  type = object({
    listener_host      = string
    workspace_id       = string
    environment_id     = string
    environment_domain = string
    integration_id     = string
  })
  default = null
  validation {
    condition = var.private_edge == null ? true : (
      can(regex("^[a-z0-9-]+(\\.[a-z0-9-]+)+$", var.private_edge.listener_host)) &&
      !endswith(var.private_edge.listener_host, ".azure-api.net") &&
      endswith(var.private_edge.environment_domain, ".azurecontainerapps.io")
    )
    error_message = "Supply the reviewed employee listener and the internal Container Apps domain."
  }
}

