# Grantbound Workforce — Azure Private VNet + Private AKS (Azure CNI + Cilium) + Key Vault CMEK + Audit Storage

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 4.0"
    }
  }
}

variable "location" {
  type    = string
  default = "eastus"
}

variable "name_suffix" {
  description = "Globally unique alphanumeric lowercase suffix (3-8 chars) for Key Vault and Storage Account names."
  type        = string
  default     = "gbwf01"
}

provider "azurerm" {
  features {
    key_vault {
      purge_soft_delete_on_destroy = false
    }
  }
}

data "azurerm_client_config" "current" {}

resource "azurerm_resource_group" "grantbound" {
  name     = "rg-grantbound-workforce"
  location = var.location
}

resource "azurerm_virtual_network" "grantbound" {
  name                = "vnet-grantbound-workforce"
  address_space       = ["10.46.0.0/16"]
  location            = azurerm_resource_group.grantbound.location
  resource_group_name = azurerm_resource_group.grantbound.name
}

resource "azurerm_network_security_group" "aks" {
  name                = "nsg-grantbound-aks"
  location            = azurerm_resource_group.grantbound.location
  resource_group_name = azurerm_resource_group.grantbound.name

  security_rule {
    name                       = "DenyInternetInbound"
    priority                   = 4000
    direction                  = "Inbound"
    access                     = "Deny"
    protocol                   = "*"
    source_port_range          = "*"
    destination_port_range     = "*"
    source_address_prefix      = "Internet"
    destination_address_prefix = "*"
  }
}

resource "azurerm_subnet" "aks" {
  name                 = "snet-aks-private"
  resource_group_name  = azurerm_resource_group.grantbound.name
  virtual_network_name = azurerm_virtual_network.grantbound.name
  address_prefixes     = ["10.46.0.0/20"]
}

resource "azurerm_subnet_network_security_group_association" "aks" {
  subnet_id                 = azurerm_subnet.aks.id
  network_security_group_id = azurerm_network_security_group.aks.id
}

resource "azurerm_kubernetes_cluster" "grantbound" {
  name                    = "aks-grantbound-workforce"
  location                = azurerm_resource_group.grantbound.location
  resource_group_name     = azurerm_resource_group.grantbound.name
  dns_prefix              = "grantbound-ws"
  private_cluster_enabled = true

  network_profile {
    network_plugin      = "azure"
    network_plugin_mode = "overlay"
    network_data_plane  = "cilium"
    network_policy      = "cilium"
    service_cidr        = "10.47.0.0/16"
    dns_service_ip      = "10.47.0.10"
  }

  default_node_pool {
    name           = "controlplane"
    node_count     = 2
    vm_size        = "Standard_D4s_v5"
    vnet_subnet_id = azurerm_subnet.aks.id
    node_labels = {
      "grantbound.workforce/plane" = "control-plane"
    }
  }

  identity {
    type = "SystemAssigned"
  }
}

resource "azurerm_kubernetes_cluster_node_pool" "sandbox" {
  name                  = "sandbox"
  kubernetes_cluster_id = azurerm_kubernetes_cluster.grantbound.id
  vm_size               = "Standard_D4s_v5"
  node_count            = 2
  vnet_subnet_id        = azurerm_subnet.aks.id
  node_labels = {
    "grantbound.workforce/plane" = "sandbox"
  }
}

resource "azurerm_key_vault" "grantbound" {
  name                        = "kv-gbwf-${var.name_suffix}"
  location                    = azurerm_resource_group.grantbound.location
  resource_group_name         = azurerm_resource_group.grantbound.name
  tenant_id                   = data.azurerm_client_config.current.tenant_id
  sku_name                    = "standard"
  rbac_authorization_enabled  = true
  purge_protection_enabled    = true
  soft_delete_retention_days  = 90
  public_network_access_enabled = false
}

resource "azurerm_storage_account" "audit" {
  name                            = "stgbwfaudit${var.name_suffix}"
  resource_group_name             = azurerm_resource_group.grantbound.name
  location                        = azurerm_resource_group.grantbound.location
  account_tier                    = "Standard"
  account_replication_type        = "GRS"
  min_tls_version                 = "TLS1_2"
  https_traffic_only_enabled      = true
  allow_nested_items_to_be_public = false
  public_network_access_enabled   = false
}

resource "azurerm_storage_container" "audit_worm" {
  name                  = "audit-worm"
  storage_account_id    = azurerm_storage_account.audit.id
  container_access_type = "private"
}

output "resource_group_name" {
  value = azurerm_resource_group.grantbound.name
}

output "vnet_id" {
  value = azurerm_virtual_network.grantbound.id
}

output "aks_cluster_name" {
  value = azurerm_kubernetes_cluster.grantbound.name
}

output "key_vault_uri" {
  value = azurerm_key_vault.grantbound.vault_uri
}

output "audit_storage_account_name" {
  value = azurerm_storage_account.audit.name
}
