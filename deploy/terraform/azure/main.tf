# Grantbound Workforce — Azure Sovereign Private Reference Architecture (v0.2.0)
# Private VNet + Private Endpoints + Private AKS (Azure CNI + Cilium + Workload Identity) +
# Azure Database for PostgreSQL Flexible Server 16 + Key Vault (Purge Protection) +
# WORM Storage Account + User-Assigned Managed Identity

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
  description = "Globally unique alphanumeric lowercase suffix (3-8 chars) for Key Vault, PostgreSQL, and Storage Account names."
  type        = string
  default     = "gbwf01"
}

variable "db_admin_username" {
  type    = string
  default = "grantbound"
}

variable "db_admin_password" {
  description = "Administrator password for Azure Database for PostgreSQL Flexible Server."
  type        = string
  sensitive   = true
}

variable "audit_retention_days" {
  type    = number
  default = 365
}

variable "control_plane_namespace" {
  type    = string
  default = "grantbound"
}

variable "control_plane_service_account" {
  type    = string
  default = "grantbound-control-plane"
}

variable "sandbox_workload_runtime" {
  description = "AKS sandbox node pool workload runtime (KataMshvVmIsolation for Kata microVMs or OCIContainer)."
  type        = string
  default     = "KataMshvVmIsolation"
  validation {
    condition     = contains(["OCIContainer", "KataMshvVmIsolation"], var.sandbox_workload_runtime)
    error_message = "sandbox_workload_runtime must be OCIContainer or KataMshvVmIsolation."
  }
}

variable "audit_immutability_state" {
  description = "Storage account WORM immutability policy state: Unlocked (safe default for staging; pass Locked for irreversible production compliance)."
  type        = string
  default     = "Unlocked"
  validation {
    condition     = contains(["Unlocked", "Locked"], var.audit_immutability_state)
    error_message = "audit_immutability_state must be Unlocked or Locked."
  }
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

# ---------------------------------------------------------------------------
# Private VNet, Segmented Subnets & NSG
# ---------------------------------------------------------------------------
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

resource "azurerm_subnet" "postgres" {
  name                 = "snet-postgres-delegated"
  resource_group_name  = azurerm_resource_group.grantbound.name
  virtual_network_name = azurerm_virtual_network.grantbound.name
  address_prefixes     = ["10.46.16.0/24"]

  delegation {
    name = "fs"
    service_delegation {
      name = "Microsoft.DBforPostgreSQL/flexibleServers"
      actions = [
        "Microsoft.Network/virtualNetworks/subnets/join/action",
      ]
    }
  }
}

resource "azurerm_subnet_network_security_group_association" "postgres" {
  subnet_id                 = azurerm_subnet.postgres.id
  network_security_group_id = azurerm_network_security_group.aks.id
}

resource "azurerm_subnet" "private_endpoints" {
  name                              = "snet-private-endpoints"
  resource_group_name               = azurerm_resource_group.grantbound.name
  virtual_network_name              = azurerm_virtual_network.grantbound.name
  address_prefixes                  = ["10.46.17.0/24"]
  private_endpoint_network_policies = "Enabled"
}

resource "azurerm_subnet_network_security_group_association" "private_endpoints" {
  subnet_id                 = azurerm_subnet.private_endpoints.id
  network_security_group_id = azurerm_network_security_group.aks.id
}

# ---------------------------------------------------------------------------
# Private AKS Cluster (Azure CNI Overlay + Cilium + OIDC / Workload Identity)
# ---------------------------------------------------------------------------
resource "azurerm_kubernetes_cluster" "grantbound" {
  name                      = "aks-grantbound-workforce"
  location                  = azurerm_resource_group.grantbound.location
  resource_group_name       = azurerm_resource_group.grantbound.name
  dns_prefix                = "grantbound-ws"
  private_cluster_enabled   = true
  oidc_issuer_enabled       = true
  workload_identity_enabled = true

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
  os_sku                = "AzureLinux"
  workload_runtime      = var.sandbox_workload_runtime
  node_labels = {
    "grantbound.workforce/plane" = "sandbox"
  }
  node_taints = [
    "grantbound.workforce/plane=sandbox:NoSchedule",
  ]
}

# ---------------------------------------------------------------------------
# User-Assigned Managed Identity + Workload Identity Federation
# ---------------------------------------------------------------------------
resource "azurerm_user_assigned_identity" "control_plane" {
  name                = "id-grantbound-control-plane"
  location            = azurerm_resource_group.grantbound.location
  resource_group_name = azurerm_resource_group.grantbound.name
}

resource "azurerm_federated_identity_credential" "control_plane" {
  name                = "fic-grantbound-control-plane"
  resource_group_name = azurerm_resource_group.grantbound.name
  parent_id           = azurerm_user_assigned_identity.control_plane.id
  audience            = ["api://AzureADTokenExchange"]
  issuer              = azurerm_kubernetes_cluster.grantbound.oidc_issuer_url
  subject             = "system:serviceaccount:${var.control_plane_namespace}:${var.control_plane_service_account}"
}

# ---------------------------------------------------------------------------
# Azure Database for PostgreSQL Flexible Server 16 (Private VNet)
# ---------------------------------------------------------------------------
resource "azurerm_private_dns_zone" "postgres" {
  name                = "privatelink.postgres.database.azure.com"
  resource_group_name = azurerm_resource_group.grantbound.name
}

resource "azurerm_private_dns_zone_virtual_network_link" "postgres" {
  name                  = "link-postgres-vnet"
  private_dns_zone_name = azurerm_private_dns_zone.postgres.name
  virtual_network_id    = azurerm_virtual_network.grantbound.id
  resource_group_name   = azurerm_resource_group.grantbound.name
}

resource "azurerm_postgresql_flexible_server" "grantbound" {
  name                          = "psql-gbwf-${var.name_suffix}"
  resource_group_name           = azurerm_resource_group.grantbound.name
  location                      = azurerm_resource_group.grantbound.location
  version                       = "16"
  delegated_subnet_id           = azurerm_subnet.postgres.id
  private_dns_zone_id           = azurerm_private_dns_zone.postgres.id
  public_network_access_enabled = false
  administrator_login           = var.db_admin_username
  administrator_password        = var.db_admin_password
  sku_name                      = "GP_Standard_D2s_v3"
  storage_mb                    = 65536
  backup_retention_days         = 14
  zone                          = "1"

  depends_on = [azurerm_private_dns_zone_virtual_network_link.postgres]
}

resource "azurerm_postgresql_flexible_server_database" "workforce" {
  name      = "grantbound_workforce"
  server_id = azurerm_postgresql_flexible_server.grantbound.id
  charset   = "UTF8"
  collation = "en_US.utf8"
}

resource "azurerm_postgresql_flexible_server_configuration" "extensions" {
  name      = "azure.extensions"
  server_id = azurerm_postgresql_flexible_server.grantbound.id
  value     = "PGCRYPTO,VECTOR"
}

# ---------------------------------------------------------------------------
# Azure Key Vault (Purge Protection + RBAC + Private Endpoint)
# ---------------------------------------------------------------------------
resource "azurerm_key_vault" "grantbound" {
  name                          = "kv-gbwf-${var.name_suffix}"
  location                      = azurerm_resource_group.grantbound.location
  resource_group_name           = azurerm_resource_group.grantbound.name
  tenant_id                     = data.azurerm_client_config.current.tenant_id
  sku_name                      = "standard"
  rbac_authorization_enabled    = true
  purge_protection_enabled      = true
  soft_delete_retention_days    = 90
  public_network_access_enabled = false
}

resource "azurerm_role_assignment" "control_plane_kv_crypto" {
  scope                = azurerm_key_vault.grantbound.id
  role_definition_name = "Key Vault Crypto User"
  principal_id         = azurerm_user_assigned_identity.control_plane.principal_id
}

resource "azurerm_key_vault_key" "cmek" {
  name         = "grantbound-workforce-cmek"
  key_vault_id = azurerm_key_vault.grantbound.id
  key_type     = "RSA"
  key_size     = 3072
  key_opts     = ["wrapKey", "unwrapKey", "encrypt", "decrypt"]

  rotation_policy {
    automatic {
      time_before_expiry = "P30D"
    }
    expire_after         = "P180D"
    notify_before_expiry = "P29D"
  }
}

resource "azurerm_private_dns_zone" "key_vault" {
  name                = "privatelink.vaultcore.azure.net"
  resource_group_name = azurerm_resource_group.grantbound.name
}

resource "azurerm_private_dns_zone_virtual_network_link" "key_vault" {
  name                  = "link-kv-vnet"
  private_dns_zone_name = azurerm_private_dns_zone.key_vault.name
  virtual_network_id    = azurerm_virtual_network.grantbound.id
  resource_group_name   = azurerm_resource_group.grantbound.name
}

resource "azurerm_private_endpoint" "key_vault" {
  name                = "pe-grantbound-kv"
  location            = azurerm_resource_group.grantbound.location
  resource_group_name = azurerm_resource_group.grantbound.name
  subnet_id           = azurerm_subnet.private_endpoints.id

  private_service_connection {
    name                           = "psc-grantbound-kv"
    private_connection_resource_id = azurerm_key_vault.grantbound.id
    is_manual_connection           = false
    subresource_names              = ["vault"]
  }

  private_dns_zone_group {
    name                 = "kv-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.key_vault.id]
  }
}

# ---------------------------------------------------------------------------
# Storage Account with WORM Immutability Policy + Private Endpoint
# ---------------------------------------------------------------------------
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

  blob_properties {
    versioning_enabled = true
  }

  immutability_policy {
    allow_protected_append_writes = true
    state                         = var.audit_immutability_state
    period_since_creation_in_days = var.audit_retention_days
  }
}

resource "azurerm_storage_container" "audit_worm" {
  name                  = "audit-worm"
  storage_account_id    = azurerm_storage_account.audit.id
  container_access_type = "private"
}

resource "azurerm_role_assignment" "control_plane_storage" {
  scope                = azurerm_storage_account.audit.id
  role_definition_name = "Storage Blob Data Contributor"
  principal_id         = azurerm_user_assigned_identity.control_plane.principal_id
}

resource "azurerm_private_dns_zone" "blob" {
  name                = "privatelink.blob.core.windows.net"
  resource_group_name = azurerm_resource_group.grantbound.name
}

resource "azurerm_private_dns_zone_virtual_network_link" "blob" {
  name                  = "link-blob-vnet"
  private_dns_zone_name = azurerm_private_dns_zone.blob.name
  virtual_network_id    = azurerm_virtual_network.grantbound.id
  resource_group_name   = azurerm_resource_group.grantbound.name
}

resource "azurerm_private_endpoint" "storage_blob" {
  name                = "pe-grantbound-audit-blob"
  location            = azurerm_resource_group.grantbound.location
  resource_group_name = azurerm_resource_group.grantbound.name
  subnet_id           = azurerm_subnet.private_endpoints.id

  private_service_connection {
    name                           = "psc-grantbound-audit-blob"
    private_connection_resource_id = azurerm_storage_account.audit.id
    is_manual_connection           = false
    subresource_names              = ["blob"]
  }

  private_dns_zone_group {
    name                 = "blob-dns-zone-group"
    private_dns_zone_ids = [azurerm_private_dns_zone.blob.id]
  }
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------
output "resource_group_name" {
  value = azurerm_resource_group.grantbound.name
}

output "vnet_id" {
  value = azurerm_virtual_network.grantbound.id
}

output "aks_cluster_name" {
  value = azurerm_kubernetes_cluster.grantbound.name
}

output "control_plane_managed_identity_client_id" {
  value = azurerm_user_assigned_identity.control_plane.client_id
}

output "postgres_fqdn" {
  value = azurerm_postgresql_flexible_server.grantbound.fqdn
}

output "key_vault_uri" {
  value = azurerm_key_vault.grantbound.vault_uri
}

output "audit_storage_account_name" {
  value = azurerm_storage_account.audit.name
}
