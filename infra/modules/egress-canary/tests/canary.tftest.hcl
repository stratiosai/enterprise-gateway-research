mock_provider "azurerm" {}

variables {
  firewall = {
    name                = "existing-scr-firewall"
    resource_group_name = "rg-example"
    collection_name     = "canary-web-approved"
    priority            = 310
  }
  canary_cidr = "10.84.25.0/27"
  reviewed_rules = {
    model = { protocol = "Https", fqdns = ["inference.example.com"] }
  }
}

run "scopes_exact_https_to_one_canary" {
  command = plan

  assert {
    condition = (
      azurerm_firewall_application_rule_collection.canary.action == "Allow" &&
      toset(one(azurerm_firewall_application_rule_collection.canary.rule).source_addresses) ==
      toset(["10.84.25.0/27"]) &&
      toset(one(azurerm_firewall_application_rule_collection.canary.rule).target_fqdns) ==
      toset(["inference.example.com"]) &&
      one(one(azurerm_firewall_application_rule_collection.canary.rule).protocol).port == 443
    )
    error_message = "The canary rule must allow only the reviewed host and workload CIDR."
  }
}

run "requires_exact_hostname" {
  command = plan

  variables {
    reviewed_rules = { model = { protocol = "Https", fqdns = ["*.example.com"] } }
  }

  expect_failures = [var.reviewed_rules]
}

run "rejects_unbounded_ipv4_source" {
  command = plan

  variables {
    canary_cidr = "0.0.0.0/0"
  }

  expect_failures = [var.canary_cidr]
}
