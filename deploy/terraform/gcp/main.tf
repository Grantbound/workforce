# Grantbound Workforce — GCP Private VPC + VPC-Native Private GKE (Control Plane + gVisor Sandbox) + Cloud KMS CMEK + GCS Audit WORM

terraform {
  required_version = ">= 1.7.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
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

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "current" {}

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

resource "google_storage_bucket" "audit_worm" {
  name                        = "grantbound-workforce-audit-${var.project_id}"
  location                    = var.region
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  encryption {
    default_kms_key_name = google_kms_crypto_key.cmek.id
  }

  retention_policy {
    retention_period = 31536000 # 365 days
  }

  depends_on = [google_kms_crypto_key_iam_member.gcs_cmek]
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
}

# Standard node pool for Grantbound Control Plane pods
resource "google_container_node_pool" "control_plane" {
  name       = "control-plane"
  location   = var.region
  cluster    = google_container_cluster.grantbound.name
  node_count = 1

  node_config {
    machine_type = "n2-standard-4"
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

# Dedicated gVisor GKE Sandbox node pool for isolated Bot Computers
resource "google_container_node_pool" "sandbox_gvisor" {
  name       = "bot-sandboxes-gvisor"
  location   = var.region
  cluster    = google_container_cluster.grantbound.name
  node_count = 2

  node_config {
    machine_type = "n2-standard-4"
    labels = {
      "grantbound.workforce/plane" = "sandbox"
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

output "network_id" {
  value = google_compute_network.grantbound.id
}

output "subnetwork_id" {
  value = google_compute_subnetwork.private.id
}

output "gke_cluster_name" {
  value = google_container_cluster.grantbound.name
}

output "cmek_key_id" {
  value = google_kms_crypto_key.cmek.id
}

output "audit_bucket_name" {
  value = google_storage_bucket.audit_worm.name
}
