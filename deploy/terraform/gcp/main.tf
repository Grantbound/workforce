# Grantbound Workforce — GCP Sovereign Private Reference Architecture (v0.2.0)
# Private VPC + Private Service Connect + Private GKE (gVisor Sandbox) +
# Cloud SQL PostgreSQL 16 Private IP + Cloud KMS CMEK + GCS Bucket Lock WORM +
# Workload Identity Service Account + VPC Service Controls Perimeter

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
    google-beta = {
      source  = "hashicorp/google-beta"
      version = "~> 6.0"
    }
  }
}

variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "us-central1"
}

variable "master_authorized_cidrs" {
  description = "Private CIDRs permitted to reach the GKE private control plane endpoint."
  type = list(object({
    cidr_block   = string
    display_name = string
  }))
  default = [
    {
      cidr_block   = "10.44.0.0/20"
      display_name = "grantbound-private-subnet"
    }
  ]
}

variable "db_password" {
  description = "Password for the Cloud SQL PostgreSQL 16 grantbound user."
  type        = string
  sensitive   = true
}

variable "lock_audit_bucket_retention" {
  description = "Set true to permanently lock the GCS Bucket Lock WORM retention policy."
  type        = bool
  default     = false
}

variable "control_plane_namespace" {
  type    = string
  default = "grantbound"
}

variable "control_plane_k8s_sa" {
  type    = string
  default = "grantbound-control-plane"
}

variable "access_policy_id" {
  description = "Optional GCP Organization Access Context Manager policy numeric ID to enforce VPC Service Controls perimeter."
  type        = string
  default     = ""
}

provider "google" {
  project = var.project_id
  region  = var.region
}

provider "google-beta" {
  project = var.project_id
  region  = var.region
}

data "google_project" "current" {}

# ---------------------------------------------------------------------------
# Private VPC + Private Service Connect / Private Services Access
# ---------------------------------------------------------------------------
resource "google_compute_network" "grantbound" {
  name                    = "grantbound-workforce-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_subnetwork" "private" {
  name                     = "grantbound-private-subnet"
  ip_cidr_range            = "10.44.0.0/20"
  region                   = var.region
  network                  = google_compute_network.grantbound.id
  private_ip_google_access = true

  secondary_ip_range {
    range_name    = "gke-pods"
    ip_cidr_range = "10.44.64.0/18"
  }

  secondary_ip_range {
    range_name    = "gke-services"
    ip_cidr_range = "10.44.128.0/20"
  }
}

resource "google_compute_global_address" "private_service_access" {
  name          = "grantbound-workforce-psa-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 20
  network       = google_compute_network.grantbound.id
}

resource "google_service_networking_connection" "private_vpc_connection" {
  network                 = google_compute_network.grantbound.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.private_service_access.name]
}

# Private Service Connect endpoint for Google APIs (Vertex AI, KMS, Storage)
resource "google_compute_global_address" "psc_google_apis" {
  name         = "grantbound-psc-google-apis"
  purpose      = "PRIVATE_SERVICE_CONNECT"
  address_type = "INTERNAL"
  network      = google_compute_network.grantbound.id
  address      = "10.44.240.10"
}

resource "google_compute_global_forwarding_rule" "psc_google_apis" {
  name                  = "grantboundpscgoogleapis"
  target                = "all-apis"
  network               = google_compute_network.grantbound.id
  ip_address            = google_compute_global_address.psc_google_apis.id
  load_balancing_scheme = ""
}

resource "google_dns_managed_zone" "psc_googleapis" {
  name        = "grantbound-psc-googleapis"
  dns_name    = "googleapis.com."
  description = "Route Google APIs over Private Service Connect inside Grantbound private VPC"
  visibility  = "private"

  private_visibility_config {
    networks {
      network_url = google_compute_network.grantbound.id
    }
  }
}

resource "google_dns_record_set" "psc_googleapis_wildcard" {
  name         = "*.googleapis.com."
  type         = "A"
  ttl          = 300
  managed_zone = google_dns_managed_zone.psc_googleapis.name
  rrdatas      = [google_compute_global_address.psc_google_apis.address]
}

resource "google_compute_router" "grantbound" {
  name    = "grantbound-workforce-router"
  region  = var.region
  network = google_compute_network.grantbound.id
}

resource "google_compute_router_nat" "grantbound" {
  name                               = "grantbound-workforce-nat"
  router                             = google_compute_router.grantbound.name
  region                             = var.region
  nat_ip_allocate_option             = "AUTO_ONLY"
  source_subnetwork_ip_ranges_to_nat = "LIST_OF_SUBNETWORKS"

  subnetwork {
    name                    = google_compute_subnetwork.private.id
    source_ip_ranges_to_nat = ["ALL_IP_RANGES"]
  }
}

# ---------------------------------------------------------------------------
# Cloud KMS Key Ring & CMEK Crypto Key
# ---------------------------------------------------------------------------
resource "google_kms_key_ring" "grantbound" {
  name     = "grantbound-workforce-ring"
  location = var.region
}

resource "google_kms_crypto_key" "cmek" {
  name            = "grantbound-cmek"
  key_ring        = google_kms_key_ring.grantbound.id
  rotation_period = "7776000s" # 90 days
}

resource "google_kms_crypto_key_iam_member" "gcs_cmek" {
  crypto_key_id = google_kms_crypto_key.cmek.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.current.number}@gs-project-accounts.iam.gserviceaccount.com"
}

resource "google_kms_crypto_key_iam_member" "gke_etcd_cmek" {
  crypto_key_id = google_kms_crypto_key.cmek.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.current.number}@container-engine-robot.iam.gserviceaccount.com"
}

resource "google_project_service_identity" "cloudsql" {
  provider = google-beta
  project  = var.project_id
  service  = "sqladmin.googleapis.com"
}

resource "google_kms_crypto_key_iam_member" "sql_cmek" {
  crypto_key_id = google_kms_crypto_key.cmek.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${google_project_service_identity.cloudsql.email}"
}

# ---------------------------------------------------------------------------
# GCS WORM Audit Bucket (Bucket Lock Retention Policy + CMEK)
# ---------------------------------------------------------------------------
resource "google_storage_bucket" "audit_worm" {
  name                        = "grantbound-workforce-audit-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  encryption {
    default_kms_key_name = google_kms_crypto_key.cmek.id
  }

  retention_policy {
    is_locked        = var.lock_audit_bucket_retention
    retention_period = 31536000 # 365 days
  }

  depends_on = [google_kms_crypto_key_iam_member.gcs_cmek]
}

# ---------------------------------------------------------------------------
# Cloud SQL PostgreSQL 16 (Private IP Only + CMEK)
# ---------------------------------------------------------------------------
resource "google_sql_database_instance" "postgres" {
  name                = "grantbound-workforce-pg16"
  region              = var.region
  database_version    = "POSTGRES_16"
  encryption_key_name = google_kms_crypto_key.cmek.id
  deletion_protection = true

  settings {
    tier              = "db-custom-2-8192"
    availability_type = "REGIONAL"
    disk_autoresize   = true
    disk_size         = 100

    ip_configuration {
      ipv4_enabled                                  = false
      private_network                               = google_compute_network.grantbound.id
      enable_private_path_for_google_cloud_services = true
      ssl_mode                                      = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }
  }

  depends_on = [
    google_service_networking_connection.private_vpc_connection,
    google_kms_crypto_key_iam_member.sql_cmek,
  ]
}

resource "google_sql_database" "workforce" {
  name     = "grantbound_workforce"
  instance = google_sql_database_instance.postgres.name
}

resource "google_sql_user" "grantbound" {
  name     = "grantbound"
  instance = google_sql_database_instance.postgres.name
  password = var.db_password
}

# ---------------------------------------------------------------------------
# Private GKE Cluster (Dataplane V2 + Workload Identity + gVisor Sandbox Pool)
# ---------------------------------------------------------------------------
resource "google_service_account" "gke_nodes" {
  account_id   = "grantbound-gke-nodes"
  display_name = "Grantbound Workforce GKE Least-Privilege Node SA"
}

resource "google_project_iam_member" "gke_nodes_log_writer" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.gke_nodes.email}"
}

resource "google_project_iam_member" "gke_nodes_metric_writer" {
  project = var.project_id
  role    = "roles/monitoring.metricWriter"
  member  = "serviceAccount:${google_service_account.gke_nodes.email}"
}

resource "google_project_iam_member" "gke_nodes_ar_reader" {
  project = var.project_id
  role    = "roles/artifactregistry.reader"
  member  = "serviceAccount:${google_service_account.gke_nodes.email}"
}

resource "google_container_cluster" "grantbound" {
  name                     = "grantbound-workforce-gke"
  location                 = var.region
  network                  = google_compute_network.grantbound.id
  subnetwork               = google_compute_subnetwork.private.id
  remove_default_node_pool = true
  initial_node_count       = 1

  ip_allocation_policy {
    cluster_secondary_range_name  = "gke-pods"
    services_secondary_range_name = "gke-services"
  }

  workload_identity_config {
    workload_pool = "${var.project_id}.svc.id.goog"
  }

  database_encryption {
    state    = "ENCRYPTED"
    key_name = google_kms_crypto_key.cmek.id
  }

  datapath_provider = "ADVANCED_DATAPATH" # Dataplane V2 (Cilium NetworkPolicy enforcement)

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }

  master_authorized_networks_config {
    dynamic "cidr_blocks" {
      for_each = var.master_authorized_cidrs
      content {
        cidr_block   = cidr_blocks.value.cidr_block
        display_name = cidr_blocks.value.display_name
      }
    }
  }

  depends_on = [google_kms_crypto_key_iam_member.gke_etcd_cmek]
}

resource "google_container_node_pool" "control_plane" {
  name       = "control-plane"
  location   = var.region
  cluster    = google_container_cluster.grantbound.name
  node_count = 1

  node_config {
    machine_type    = "n2-standard-4"
    service_account = google_service_account.gke_nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
    labels = {
      "grantbound.workforce/plane" = "control-plane"
    }
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
  }
}

resource "google_container_node_pool" "sandbox_gvisor" {
  name       = "bot-sandboxes-gvisor"
  location   = var.region
  cluster    = google_container_cluster.grantbound.name
  node_count = 2

  node_config {
    machine_type    = "n2-standard-4"
    service_account = google_service_account.gke_nodes.email
    oauth_scopes    = ["https://www.googleapis.com/auth/cloud-platform"]
    labels = {
      "grantbound.workforce/plane" = "sandbox"
    }
    taint {
      key    = "grantbound.workforce/plane"
      value  = "sandbox"
      effect = "NO_SCHEDULE"
    }
    sandbox_config {
      sandbox_type = "gvisor"
    }
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
    shielded_instance_config {
      enable_secure_boot          = true
      enable_integrity_monitoring = true
    }
  }
}

# ---------------------------------------------------------------------------
# Workload Identity Service Account for Grantbound Control Plane
# ---------------------------------------------------------------------------
resource "google_service_account" "control_plane" {
  account_id   = "grantbound-control-plane"
  display_name = "Grantbound Workforce Control Plane (Workload Identity)"
}

resource "google_service_account_iam_member" "workload_identity" {
  service_account_id = google_service_account.control_plane.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "serviceAccount:${var.project_id}.svc.id.goog[${var.control_plane_namespace}/${var.control_plane_k8s_sa}]"
  depends_on         = [google_container_cluster.grantbound]
}

resource "google_kms_crypto_key_iam_member" "control_plane_kms" {
  crypto_key_id = google_kms_crypto_key.cmek.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:${google_service_account.control_plane.email}"
}

resource "google_storage_bucket_iam_member" "control_plane_audit" {
  bucket = google_storage_bucket.audit_worm.name
  role   = "roles/storage.objectUser"
  member = "serviceAccount:${google_service_account.control_plane.email}"
}

resource "google_project_iam_member" "control_plane_vertex" {
  project = var.project_id
  role    = "roles/aiplatform.user"
  member  = "serviceAccount:${google_service_account.control_plane.email}"
}

# ---------------------------------------------------------------------------
# VPC Service Controls Perimeter (enabled when var.access_policy_id is set)
# ---------------------------------------------------------------------------
resource "google_access_context_manager_service_perimeter" "grantbound" {
  count  = var.access_policy_id != "" ? 1 : 0
  parent = "accessPolicies/${var.access_policy_id}"
  name   = "accessPolicies/${var.access_policy_id}/servicePerimeters/grantbound_workforce_perimeter"
  title  = "Grantbound Workforce Sovereign Perimeter"

  status {
    resources = ["projects/${data.google_project.current.number}"]
    restricted_services = [
      "aiplatform.googleapis.com",
      "artifactregistry.googleapis.com",
      "cloudkms.googleapis.com",
      "container.googleapis.com",
      "iamcredentials.googleapis.com",
      "logging.googleapis.com",
      "monitoring.googleapis.com",
      "sqladmin.googleapis.com",
      "storage.googleapis.com",
      "sts.googleapis.com",
    ]
    vpc_accessible_services {
      enable_restriction = true
      allowed_services   = ["RESTRICTED-SERVICES"]
    }
  }
}

# ---------------------------------------------------------------------------
# Outputs
# ---------------------------------------------------------------------------
output "network_id" {
  value = google_compute_network.grantbound.id
}

output "subnetwork_id" {
  value = google_compute_subnetwork.private.id
}

output "psc_google_apis_ip" {
  value = google_compute_global_address.psc_google_apis.address
}

output "gke_cluster_name" {
  value = google_container_cluster.grantbound.name
}

output "cloudsql_private_ip" {
  value = google_sql_database_instance.postgres.private_ip_address
}

output "control_plane_gsa_email" {
  value = google_service_account.control_plane.email
}

output "cmek_key_id" {
  value = google_kms_crypto_key.cmek.id
}

output "audit_bucket_name" {
  value = google_storage_bucket.audit_worm.name
}
