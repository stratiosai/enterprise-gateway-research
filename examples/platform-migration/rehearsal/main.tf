terraform {
  required_providers {
    azuread = {
      source  = "hashicorp/azuread"
      version = "3.10.0"
    }
  }
}

locals {
  gateway_app_id = "10000000-0000-0000-0000-000000000003"
}
