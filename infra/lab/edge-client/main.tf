terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
    }
  }
}

variable "run" { type = string }
variable "subscription_id" { type = string }
variable "tenant_id" { type = string }
variable "region" { type = string }
variable "expires_at" { type = string }

variable "client" {
  type = object({
    address_space  = string
    listener_host  = string
    listener_ipv4  = string
    operator_ipv4  = string
    image_version  = string
    ssh_public_key = string
    vm_size        = string
  })
}

provider "azurerm" {
  subscription_id                 = var.subscription_id
  tenant_id                       = var.tenant_id
  resource_provider_registrations = "none"
  features {
    virtual_machine {
      delete_os_disk_on_deletion = true
    }
  }
}

data "azurerm_resource_group" "run" {
  name = "rg-${var.run}"
  lifecycle {
    postcondition {
      condition     = self.location == var.region && self.tags == tomap(local.tags)
      error_message = "Use the disposable group and lease."
    }
  }
}

locals {
  group       = data.azurerm_resource_group.run.name
  name        = "${var.run}-employee-client"
  vnet_name   = "${var.run}-network"
  tags        = { purpose = "enterprise-gateway-disposable-lab", run = var.run, expires_at = var.expires_at }
  bastion_net = cidrsubnet(var.client.address_space, 2, 3)
  client_net  = cidrsubnet(var.client.address_space, 3, 2)
}

data "azurerm_virtual_network" "run" {
  name                = local.vnet_name
  resource_group_name = local.group
  lifecycle {
    postcondition {
      condition     = toset(self.address_space) == toset([var.client.address_space]) && self.tags == tomap(local.tags)
      error_message = "The private client must join the reviewed VNet."
    }
  }
}

data "azurerm_subnet" "client" {
  name                 = "private-test-clients"
  resource_group_name  = local.group
  virtual_network_name = data.azurerm_virtual_network.run.name
  lifecycle {
    postcondition {
      condition     = toset(self.address_prefixes) == toset([local.client_net])
      error_message = "Use the isolated test client subnet."
    }
  }
}

resource "azurerm_subnet" "bastion" {
  name                 = "AzureBastionSubnet"
  resource_group_name  = local.group
  virtual_network_name = data.azurerm_virtual_network.run.name
  address_prefixes     = [local.bastion_net]
}

resource "azurerm_public_ip" "bastion" {
  name                = "${var.run}-bastion"
  resource_group_name = local.group
  location            = var.region
  sku                 = "Standard"
  allocation_method   = "Static"
  tags                = local.tags
}

locals {
  bastion_rules = {
    operator    = { direction = "Inbound", rank = 100, source = var.client.operator_ipv4, destination = "*", ports = ["443"] }
    management  = { direction = "Inbound", rank = 110, source = "GatewayManager", destination = "*", ports = ["443"] }
    health      = { direction = "Inbound", rank = 120, source = "AzureLoadBalancer", destination = "*", ports = ["443"] }
    internal_in = { direction = "Inbound", rank = 130, source = "VirtualNetwork", destination = "VirtualNetwork", ports = ["8080", "5701"] }
    client      = { direction = "Outbound", rank = 100, source = "*", destination = "VirtualNetwork", ports = ["22", "3389"] }
    arm         = { direction = "Outbound", rank = 110, source = "*", destination = "AzureCloud", ports = ["443"] }
    internal    = { direction = "Outbound", rank = 120, source = "VirtualNetwork", destination = "VirtualNetwork", ports = ["8080", "5701"] }
    validation  = { direction = "Outbound", rank = 130, source = "*", destination = "Internet", ports = ["80"] }
  }
  client_rules = {
    ssh = { direction = "Inbound", rank = 100, source = local.bastion_net, destination = "*", ports = ["22"] }
    waf = { direction = "Outbound", rank = 100, source = "*", destination = var.client.listener_ipv4, ports = ["443"] }
  }
  rules = { bastion = local.bastion_rules, client = local.client_rules }
}

resource "azurerm_network_security_group" "isolation" {
  for_each            = local.rules
  name                = "${var.run}-edge-${each.key}"
  resource_group_name = local.group
  location            = var.region
  tags                = local.tags

  dynamic "security_rule" {
    for_each = each.value
    content {
      name                       = security_rule.key
      direction                  = security_rule.value.direction
      priority                   = security_rule.value.rank
      access                     = "Allow"
      protocol                   = contains(["internal_in", "internal", "client", "validation"], security_rule.key) && each.key == "bastion" ? "*" : "Tcp"
      source_port_range          = "*"
      source_address_prefix      = security_rule.value.source
      destination_address_prefix = security_rule.value.destination
      destination_port_ranges    = security_rule.value.ports
    }
  }
  dynamic "security_rule" {
    for_each = toset(["Inbound", "Outbound"])
    content {
      name                       = "deny-${lower(security_rule.value)}"
      direction                  = security_rule.value
      priority                   = 400
      access                     = "Deny"
      protocol                   = "*"
      source_port_range          = "*"
      destination_port_range     = "*"
      source_address_prefix      = "*"
      destination_address_prefix = "*"
    }
  }
}

resource "azurerm_subnet_network_security_group_association" "bastion" {
  subnet_id                 = azurerm_subnet.bastion.id
  network_security_group_id = azurerm_network_security_group.isolation["bastion"].id
}

resource "azurerm_bastion_host" "client" {
  name                   = "${var.run}-bastion"
  resource_group_name    = local.group
  location               = var.region
  sku                    = "Standard"
  scale_units            = 2
  tunneling_enabled      = true
  copy_paste_enabled     = false
  file_copy_enabled      = false
  ip_connect_enabled     = false
  shareable_link_enabled = false
  tags                   = local.tags

  ip_configuration {
    name                 = "native-tunnel"
    subnet_id            = azurerm_subnet.bastion.id
    public_ip_address_id = azurerm_public_ip.bastion.id
  }
  depends_on = [azurerm_subnet_network_security_group_association.bastion]
}

resource "azurerm_network_interface" "client" {
  name                = local.name
  resource_group_name = local.group
  location            = var.region
  tags                = local.tags
  ip_configuration {
    name                          = "private"
    subnet_id                     = data.azurerm_subnet.client.id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_network_interface_security_group_association" "client" {
  network_interface_id      = azurerm_network_interface.client.id
  network_security_group_id = azurerm_network_security_group.isolation["client"].id
}

resource "azurerm_linux_virtual_machine" "client" {
  name                            = local.name
  resource_group_name             = local.group
  location                        = var.region
  size                            = var.client.vm_size
  disk_controller_type            = var.client.vm_size == "Standard_D2ls_v6" ? "NVMe" : null
  admin_username                  = "labprobe"
  disable_password_authentication = true
  allow_extension_operations      = false
  network_interface_ids           = [azurerm_network_interface.client.id]
  tags                            = local.tags

  admin_ssh_key {
    username   = "labprobe"
    public_key = var.client.ssh_public_key
  }
  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }
  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = var.client.image_version
  }

  custom_data = base64encode("#cloud-config\n${yamlencode({
    package_update  = false
    package_upgrade = false
    runcmd          = [["/bin/sh", "-c", "{ printf 'LABHOSTKEY ${var.run} '; cat /etc/ssh/ssh_host_ed25519_key.pub; } > /dev/ttyS0"]]
  })}")
  boot_diagnostics {}
  depends_on = [azurerm_network_interface_security_group_association.client]
}

resource "azurerm_private_dns_zone" "listener" {
  name                = var.client.listener_host
  resource_group_name = local.group
  tags                = local.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "listener" {
  name                  = local.name
  resource_group_name   = local.group
  private_dns_zone_name = azurerm_private_dns_zone.listener.name
  virtual_network_id    = data.azurerm_virtual_network.run.id
  registration_enabled  = false
  tags                  = local.tags
}

resource "azurerm_private_dns_a_record" "listener" {
  name                = "@"
  zone_name           = azurerm_private_dns_zone.listener.name
  resource_group_name = local.group
  ttl                 = 60
  records             = [var.client.listener_ipv4]
  tags                = local.tags
}

output "client" {
  value = {
    bastion_name = azurerm_bastion_host.client.name
    vm_id        = azurerm_linux_virtual_machine.client.id
    client_ipv4  = azurerm_network_interface.client.private_ip_address
    listener     = azurerm_private_dns_zone.listener.name
  }
}
