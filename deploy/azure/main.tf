terraform {
  required_version = ">= 1.5"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  subscription_id                 = var.subscription_id
  resource_provider_registrations = "none"
  features {}
}

locals {
  binary = "${path.module}/build/teledomain"
  vnet   = "10.77.0.0/24"
}

resource "azurerm_resource_group" "main" {
  name     = "rg-${var.name}"
  location = var.location
}

# --- Storage: holds the database, and the binary the VM installs at first boot

resource "random_string" "storage" {
  length  = 8
  upper   = false
  special = false
}

resource "azurerm_storage_account" "main" {
  name                            = "${var.name}${random_string.storage.result}"
  resource_group_name             = azurerm_resource_group.main.name
  location                        = azurerm_resource_group.main.location
  account_kind                    = "StorageV2"
  account_tier                    = "Standard"
  account_replication_type        = "LRS"
  min_tls_version                 = "TLS1_2"
  allow_nested_items_to_be_public = false
  large_file_share_enabled        = true

  network_rules {
    default_action             = "Deny"
    bypass                     = ["None"]
    ip_rules                   = [var.operator_ip]
    virtual_network_subnet_ids = [azurerm_subnet.main.id]
  }

  share_properties {
    retention_policy {
      days = 7
    }
  }
}

resource "azurerm_storage_share" "data" {
  name               = "data"
  storage_account_id = azurerm_storage_account.main.id
  quota              = var.share_quota_gb
}

resource "azurerm_storage_share_file" "binary" {
  name              = "teledomain"
  storage_share_url = azurerm_storage_share.data.url
  source            = local.binary
  content_md5       = filemd5(local.binary)
}

# --- Network: everything may reach the NIC; the VM's own firewall drops it
# after the collector has seen it

resource "azurerm_virtual_network" "main" {
  name                = "vnet-${var.name}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  address_space       = [local.vnet]
}

resource "azurerm_subnet" "main" {
  name                 = "sensor"
  resource_group_name  = azurerm_resource_group.main.name
  virtual_network_name = azurerm_virtual_network.main.name
  address_prefixes     = [local.vnet]
  service_endpoints    = ["Microsoft.Storage"]
}

resource "azurerm_network_security_group" "main" {
  name                = "nsg-${var.name}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location

  security_rule {
    name                       = "telescope"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "*"
    source_address_prefix      = "*"
    source_port_range          = "*"
    destination_address_prefix = "*"
    destination_port_range     = "*"
  }
}

resource "azurerm_public_ip" "main" {
  name                = "pip-${var.name}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location
  allocation_method   = "Static"
  domain_name_label   = "vmsensor"
  sku                 = "Standard"
}

resource "azurerm_network_interface" "main" {
  name                = "nic-${var.name}"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location

  ip_configuration {
    name                          = "telescope"
    subnet_id                     = azurerm_subnet.main.id
    private_ip_address_allocation = "Dynamic"
    public_ip_address_id          = azurerm_public_ip.main.id
  }
}

resource "azurerm_network_interface_security_group_association" "main" {
  network_interface_id      = azurerm_network_interface.main.id
  network_security_group_id = azurerm_network_security_group.main.id
}

# Replies from storage arrive on the captured interface. Storing them would
# generate more storage traffic, so the collector skips Azure Storage's ranges.
data "azurerm_network_service_tags" "storage" {
  location        = var.location
  service         = "Storage"
  location_filter = var.location
}

# --- Sensor: disposable. Changing the binary or cloud-init replaces the VM;
# the database stays in the storage account

resource "azurerm_linux_virtual_machine" "main" {
  name                  = "vm-${var.name}"
  resource_group_name   = azurerm_resource_group.main.name
  location              = azurerm_resource_group.main.location
  size                  = var.vm_size
  admin_username        = "azureuser"
  network_interface_ids = [azurerm_network_interface.main.id]

  admin_ssh_key {
    username   = "azureuser"
    public_key = file(pathexpand(var.ssh_public_key_path))
  }

  os_disk {
    caching              = "ReadOnly"
    storage_account_type = "Standard_LRS"
    diff_disk_settings {
      option    = "Local"
      placement = "CacheDisk"
    }
  }

  source_image_reference {
    publisher = "Debian"
    offer     = "debian-13"
    sku       = "13-gen2"
    version   = "latest"
  }

  boot_diagnostics {}

  custom_data = base64encode(templatefile("${path.module}/cloud-init.yaml.tftpl", {
    storage_account = azurerm_storage_account.main.name
    storage_host    = azurerm_storage_account.main.primary_file_host
    storage_key     = azurerm_storage_account.main.primary_access_key
    share           = azurerm_storage_share.data.name
    binary_sha256   = filesha256(local.binary)
    dns_ip          = azurerm_public_ip.main.ip_address
    dns_domains     = var.dns_domains
    # The last two are Azure's DNS/DHCP/agent endpoint and metadata service.
    exclude_nets = concat(data.azurerm_network_service_tags.storage.ipv4_cidrs,
    [local.vnet, "168.63.129.16", "169.254.169.254"])
  }))

  depends_on = [
    azurerm_storage_share_file.binary,
    azurerm_network_interface_security_group_association.main,
  ]
}
