output "sensor_ip" {
  value = azurerm_public_ip.main.ip_address
}

output "resource_group" {
  value = azurerm_resource_group.main.name
}

output "vm" {
  value = azurerm_linux_virtual_machine.main.name
}

output "storage_account" {
  value = azurerm_storage_account.main.name
}

output "storage_account_id" {
  value = azurerm_storage_account.main.id
}

output "database_url" {
  value = "${azurerm_storage_share.data.url}/telescope.duckdb"
}
