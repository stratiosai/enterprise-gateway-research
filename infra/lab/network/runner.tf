locals {
  runner_target = var.runner == null ? null : {
    run                = var.run
    nonce              = var.runner.nonce
    gateway_host       = local.gateway_host
    gateway_private_ip = one(azurerm_private_endpoint.endpoint["gateway"].private_service_connection).private_ip_address
    storage_host       = local.storage_host
    storage_private_ip = one(azurerm_private_endpoint.endpoint["storage"].private_service_connection).private_ip_address
    probe_path         = "/network-proof/probe"
  }
}

resource "azurerm_network_security_group" "runner" {
  count               = var.runner == null ? 0 : 1
  name                = "${var.run}-network-client"
  location            = local.group.location
  resource_group_name = local.group.name
  tags                = local.tags

  security_rule {
    name                       = "deny-inbound"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }

  security_rule {
    name                       = "allow-private-gateway"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "*"
    destination_address_prefix = local.runner_target.gateway_private_ip
  }

  security_rule {
    name                       = "allow-platform-dns"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "53"
    source_address_prefix      = "*"
    destination_address_prefix = "AzurePlatformDNS"
  }

  security_rule {
    name                       = "deny-other-outbound"
    priority                   = 400
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "*"
  }
}

resource "azurerm_network_interface" "runner" {
  count               = var.runner == null ? 0 : 1
  name                = "${var.run}-network-client"
  location            = local.group.location
  resource_group_name = local.group.name
  tags                = local.tags

  ip_configuration {
    name                          = "private"
    subnet_id                     = azurerm_subnet.clients.id
    private_ip_address_allocation = "Dynamic"
  }
}

resource "azurerm_network_interface_security_group_association" "runner" {
  count                     = var.runner == null ? 0 : 1
  network_interface_id      = azurerm_network_interface.runner[0].id
  network_security_group_id = azurerm_network_security_group.runner[0].id
}

resource "azurerm_linux_virtual_machine" "runner" {
  count                           = var.runner == null ? 0 : 1
  name                            = "${var.run}-network-client"
  location                        = local.group.location
  resource_group_name             = local.group.name
  size                            = "Standard_B2ats_v2"
  admin_username                  = "labprobe"
  disable_password_authentication = true
  allow_extension_operations      = false
  network_interface_ids           = [azurerm_network_interface.runner[0].id]
  tags                            = local.tags

  admin_ssh_key {
    username   = "labprobe"
    public_key = var.runner.ssh_public_key
  }

  os_disk {
    caching              = "ReadWrite"
    storage_account_type = "Standard_LRS"
  }

  source_image_reference {
    publisher = "Canonical"
    offer     = "ubuntu-24_04-lts"
    sku       = "server"
    version   = var.runner.image_version
  }

  boot_diagnostics {}

  custom_data = base64encode("#cloud-config\n${yamlencode({
    package_update  = false
    package_upgrade = false
    write_files = [{
      path        = "/opt/network-proof.py"
      permissions = "0500"
      encoding    = "b64"
      content     = filebase64("${path.module}/private_probe.py")
    }]
    runcmd = [["/usr/bin/python3", "/opt/network-proof.py", jsonencode(local.runner_target)]]
  })}")

  lifecycle {
    precondition {
      condition     = var.private_only && var.publish_probe
      error_message = "Run the client only after private ingress and the synthetic route are ready."
    }
  }

  depends_on = [azurerm_network_interface_security_group_association.runner, azurerm_api_management_api_operation.probe]
}
