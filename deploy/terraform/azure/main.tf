# Grantbound Workforce — Azure Private VNet + Private AKS + Key Vault CMEK + AI Foundry Private Link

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

provider "azurerm" {
  features {}
}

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

resource "azurerm_subnet" "aks" {
  name                 = "snet-aks-private"
  resource_group_name  = azurerm_resource_group.grantbound.name
  virtual_network_name = azurerm_virtual_network.grantbound.name
  address_prefixes     = ["10.46.1.0/24"]
}

resource "azurerm_kubernetes_cluster" "grantbound" {
  name                    = "aks-grantbound-workforce"
  location                = azurerm_resource_group.grantbound.location
  resource_group_name     = azurerm_resource_group.grantbound.name
  dns_prefix              = "grantbound-ws"
  private_cluster_enabled = true

  default_node_pool {
    name           = "controlplane"
    node_count     = 2
    vm_size        = "Standard_D4s_v5"
    vnet_subnet_id = azurerm_subnet.aks.id
  }

  identity {
    type = "SystemAssigned"
  }
}
