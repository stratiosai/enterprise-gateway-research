terraform {
  required_version = ">= 1.6.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "4.81.0"
    }
    azapi = {
      source  = "Azure/azapi"
      version = "2.8.0"
    }
  }
}

provider "azurerm" {
  tenant_id                       = var.tenant_id
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  features {
    virtual_machine {
      delete_os_disk_on_deletion = true
    }
  }
}

provider "azapi" {
  tenant_id                  = var.tenant_id
  subscription_id            = var.subscription_id
  skip_provider_registration = true
}

data "azurerm_resource_group" "run" {
  name = "rg-${var.run}"

  lifecycle {
    postcondition {
      condition     = self.location == var.region && self.tags == tomap(local.tags)
      error_message = "The network proof must use the disposable group, region and lease for this run."
    }
  }
}

locals {
  group        = data.azurerm_resource_group.run
  tags         = { purpose = "enterprise-gateway-disposable-lab", run = var.run, expires_at = var.expires_at }
  storage_name = "eg${trimprefix(var.run, "eg-")}net"
  gateway_name = "${var.run}-network-apim"
  gateway_host = "${local.gateway_name}.azure-api.net"
  storage_host = "${local.storage_name}.blob.core.windows.net"
  zones        = { gateway = "privatelink.azure-api.net", storage = "privatelink.blob.core.windows.net" }
}

resource "azurerm_virtual_network" "run" {
  name                = "${var.run}-network"
  address_space       = [var.address_space]
  location            = local.group.location
  resource_group_name = local.group.name
  tags                = local.tags
}

resource "azurerm_subnet" "integration" {
  name                 = "apim-integration"
  resource_group_name  = local.group.name
  virtual_network_name = azurerm_virtual_network.run.name
  address_prefixes     = [cidrsubnet(var.address_space, 3, 0)]

  delegation {
    name = "apim-standard-v2-outbound"
    service_delegation {
      name    = "Microsoft.Web/serverFarms"
      actions = ["Microsoft.Network/virtualNetworks/subnets/join/action"]
    }
  }
}

resource "azurerm_subnet" "endpoints" {
  name                              = "private-endpoints"
  resource_group_name               = local.group.name
  virtual_network_name              = azurerm_virtual_network.run.name
  address_prefixes                  = [cidrsubnet(var.address_space, 3, 1)]
  private_endpoint_network_policies = "Disabled"
}

resource "azurerm_subnet" "clients" {
  name                 = "private-test-clients"
  resource_group_name  = local.group.name
  virtual_network_name = azurerm_virtual_network.run.name
  address_prefixes     = [cidrsubnet(var.address_space, 3, 2)]
}

resource "azurerm_network_security_group" "integration" {
  name                = "${var.run}-apim-outbound"
  location            = local.group.location
  resource_group_name = local.group.name
  tags                = local.tags

  security_rule {
    name                       = "allow-key-vault"
    priority                   = 100
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = "AzureKeyVault"
  }

  security_rule {
    name                       = "allow-private-endpoints"
    priority                   = 110
    direction                  = "Outbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "443"
    source_address_prefix      = "VirtualNetwork"
    destination_address_prefix = one(azurerm_subnet.endpoints.address_prefixes)
  }

  security_rule {
    name                       = "deny-internet"
    priority                   = 400
    direction                  = "Outbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "*"
    destination_address_prefix = "Internet"
  }
}

resource "azurerm_subnet_network_security_group_association" "integration" {
  subnet_id                 = azurerm_subnet.integration.id
  network_security_group_id = azurerm_network_security_group.integration.id
}

resource "azurerm_private_dns_zone" "endpoint" {
  for_each            = local.zones
  name                = each.value
  resource_group_name = local.group.name
  tags                = local.tags
}

resource "azurerm_private_dns_zone_virtual_network_link" "endpoint" {
  for_each              = local.zones
  name                  = "${var.run}-${each.key}"
  resource_group_name   = local.group.name
  private_dns_zone_name = azurerm_private_dns_zone.endpoint[each.key].name
  virtual_network_id    = azurerm_virtual_network.run.id
  registration_enabled  = false
  tags                  = local.tags
}

resource "azurerm_user_assigned_identity" "gateway" {
  name                = "${var.run}-network-gateway"
  location            = local.group.location
  resource_group_name = local.group.name
  tags                = local.tags
}

resource "azapi_resource" "gateway" {
  type      = "Microsoft.ApiManagement/service@2024-05-01"
  name      = local.gateway_name
  parent_id = local.group.id
  location  = local.group.location
  tags      = local.tags

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.gateway.id]
  }

  body = {
    sku = { name = "StandardV2", capacity = 1 }
    properties = {
      publisherName      = "Disposable private-network validation"
      publisherEmail     = var.publisher_email
      virtualNetworkType = "External"
      virtualNetworkConfiguration = {
        subnetResourceId = azurerm_subnet.integration.id
      }
    }
  }

  lifecycle {
    precondition {
      condition     = !var.publish_probe || var.private_only
      error_message = "Close public gateway ingress before publishing the probe."
    }
  }

  depends_on = [
    azurerm_subnet_network_security_group_association.integration,
    azurerm_private_dns_zone_virtual_network_link.endpoint,
  ]
}

resource "azapi_resource" "deny" {
  type      = "Microsoft.ApiManagement/service/policies@2024-05-01"
  parent_id = azapi_resource.gateway.id
  name      = "policy"
  body = {
    properties = {
      format = "rawxml"
      value  = "<policies><inbound><return-response><set-status code='403' reason='Forbidden' /></return-response></inbound><backend /><outbound /><on-error /></policies>"
    }
  }
}

resource "azapi_resource" "storage" {
  type      = "Microsoft.Storage/storageAccounts@2023-05-01"
  name      = local.storage_name
  parent_id = local.group.id
  location  = local.group.location
  tags      = local.tags
  body = {
    kind = "StorageV2"
    sku  = { name = "Standard_LRS" }
    properties = {
      allowBlobPublicAccess    = false
      allowSharedKeyAccess     = false
      publicNetworkAccess      = "Disabled"
      minimumTlsVersion        = "TLS1_2"
      supportsHttpsTrafficOnly = true
      networkAcls              = { defaultAction = "Deny", bypass = "None" }
    }
  }
}

resource "azapi_resource" "container" {
  type      = "Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01"
  name      = "synthetic"
  parent_id = "${azapi_resource.storage.id}/blobServices/default"
  body      = { properties = { publicAccess = "None" } }
}

resource "azurerm_role_assignment" "private_origin" {
  scope                            = azapi_resource.container.id
  role_definition_name             = "Storage Blob Data Reader"
  principal_id                     = azurerm_user_assigned_identity.gateway.principal_id
  principal_type                   = "ServicePrincipal"
  skip_service_principal_aad_check = true
}

resource "azurerm_private_endpoint" "endpoint" {
  for_each            = local.zones
  name                = "${var.run}-${each.key}-private"
  location            = local.group.location
  resource_group_name = local.group.name
  subnet_id           = azurerm_subnet.endpoints.id
  tags                = local.tags

  private_service_connection {
    name                           = each.key
    private_connection_resource_id = each.key == "gateway" ? azapi_resource.gateway.id : azapi_resource.storage.id
    subresource_names              = each.key == "gateway" ? ["Gateway"] : ["blob"]
    is_manual_connection           = false
  }

  private_dns_zone_group {
    name                 = "endpoint"
    private_dns_zone_ids = [azurerm_private_dns_zone.endpoint[each.key].id]
  }
}

resource "azapi_update_resource" "disable_public_gateway" {
  count       = var.private_only ? 1 : 0
  type        = "Microsoft.ApiManagement/service@2024-05-01"
  resource_id = azapi_resource.gateway.id
  body        = { properties = { publicNetworkAccess = "Disabled" } }
  depends_on  = [data.azapi_resource.approved_endpoint, azapi_resource.deny]
}
