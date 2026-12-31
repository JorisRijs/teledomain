variable "subscription_id" {
  type = string
}

variable "operator_ip" {
  description = "Your public IPv4 address: the only one, besides the sensor, that may reach the storage account."
  type        = string
}

variable "ssh_public_key_path" {
  description = "Azure requires a key (RSA or ed25519), but SSH is disabled on the sensor."
  type        = string
}

variable "name" {
  description = "Prefix for resource names. Keep it neutral: the storage account name is public in DNS."
  type        = string
  default     = "sensor"

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{2,15}$", var.name))
    error_message = "Use 3-16 lowercase letters and digits, starting with a letter."
  }
}

variable "location" {
  type    = string
  default = "denmarkeast"
}

variable "vm_size" {
  description = "Standard_B1ls has 0.5 GB of memory; use Standard_B1s (1 GB) if loading runs out of memory."
  type        = string
  default     = "Standard_B1ls"
}

variable "share_quota_gb" {
  description = "Upper limit for the database. Only used space is billed."
  type        = number
  default     = 100
}

variable "dns_domains" {
  description = "Domains the sensor answers DNS queries for, including all subdomains. Other names are refused."
  type        = list(string)

  # An empty list would make the collector answer for every name.
  validation {
    condition     = length(var.dns_domains) > 0 && alltrue([for d in var.dns_domains : can(regex("^([a-z0-9]([a-z0-9-]*[a-z0-9])?\\.)+[a-z0-9-]+$", d))])
    error_message = "List at least one domain, in lower case and without a trailing dot, such as \"example.org\"."
  }
}
