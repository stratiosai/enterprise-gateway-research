mock_provider "azurerm" {}

variables {
  run             = "eg-123456789abc"
  tenant_id       = "11111111-1111-4111-8111-111111111111"
  subscription_id = "22222222-2222-4222-8222-222222222222"
  region          = "eastus"
  expires_at      = "2099-01-01T00:00:00Z"
  client = {
    address_space  = "10.216.225.0/24"
    listener_host  = "eg-123456789abc.employee.test"
    listener_ipv4  = "10.216.225.126"
    operator_ipv4  = "192.0.2.20"
    image_version  = "24.04.202612010"
    ssh_public_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCqAOJBUQY+Wf2jS9MCH4xWIVIiHSke4kGtd8YxBXbKfAX9C8nT7mrFgNtZWW1FSZeKGoEuSvtSx1AKHpXkVdyYrJDt96Tc3JKq98N5FyinJJYoTesNBhziEL6CX5MUx4ibx/ki4K3cJVTkCwYCNnw1J3SwVU+zhm/0+kycEsbgR7wuaSypWjJscLBXo1HF+paTjHuHpeX13bqWeozS/r87eZFyMF1+SdnzibpXhwrcNSVVgZ6nu+/nSCQsM/CLSMErBNnbxyqQBSzmb3NiZDLbJeCOb6LtjDp1kGhEKqdx+Ndm5mxnwzrTHBKGiDt/6NCNBEOTY068XenchUozbakx"
    vm_size        = "Standard_B2ats_v2"
  }
}

override_data {
  target = data.azurerm_resource_group.run
  values = {
    id       = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc"
    location = "eastus"
    tags     = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
  }
}

override_data {
  target = data.azurerm_virtual_network.run
  values = {
    id            = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.Network/virtualNetworks/eg-123456789abc-network"
    name          = "eg-123456789abc-network"
    address_space = ["10.216.225.0/24"]
    tags          = { purpose = "enterprise-gateway-disposable-lab", run = "eg-123456789abc", expires_at = "2099-01-01T00:00:00Z" }
  }
}

override_data {
  target = data.azurerm_subnet.client
  values = {
    id               = "/subscriptions/22222222-2222-4222-8222-222222222222/resourceGroups/rg-eg-123456789abc/providers/Microsoft.Network/virtualNetworks/eg-123456789abc-network/subnets/private-test-clients"
    address_prefixes = ["10.216.225.64/27"]
  }
}

run "leases_an_isolated_employee_client" {
  command = plan

  assert {
    condition = (
      azurerm_subnet.bastion.name == "AzureBastionSubnet" &&
      toset(azurerm_subnet.bastion.address_prefixes) == toset(["10.216.225.192/26"]) &&
      azurerm_bastion_host.client.sku == "Standard" &&
      azurerm_bastion_host.client.tunneling_enabled &&
      !azurerm_bastion_host.client.shareable_link_enabled &&
      one(azurerm_network_interface.client.ip_configuration).public_ip_address_id == null &&
      azurerm_linux_virtual_machine.client.disable_password_authentication &&
      !azurerm_linux_virtual_machine.client.allow_extension_operations &&
      toset(azurerm_private_dns_a_record.listener.records) == toset(["10.216.225.126"]) &&
      !azurerm_private_dns_zone_virtual_network_link.listener.registration_enabled
    )
    error_message = "Use Standard Bastion with one private VM and a scoped private DNS record."
  }

  assert {
    condition = (
      one([for rule in azurerm_network_security_group.isolation["bastion"].security_rule :
      rule if rule.name == "operator"]).source_address_prefix == "192.0.2.20" &&
      one([for rule in azurerm_network_security_group.isolation["bastion"].security_rule :
      rule if rule.name == "client"]).destination_address_prefix == "VirtualNetwork" &&
      one([for rule in azurerm_network_security_group.isolation["bastion"].security_rule :
      rule if rule.name == "internal"]).protocol == "*" &&
      one([for rule in azurerm_network_security_group.isolation["client"].security_rule :
      rule if rule.name == "waf"]).destination_address_prefix == "10.216.225.126" &&
      length([for rule in azurerm_network_security_group.isolation["client"].security_rule :
      rule if rule.access == "Allow"]) == 2
    )
    error_message = "Scope the Bastion listener to the operator and the guest traffic to SSH and the private WAF."
  }
}
