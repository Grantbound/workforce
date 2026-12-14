# Grantbound Workforce — GCP Private VPC + GKE Sandbox (gVisor) + Cloud KMS CMEK + Vertex AI PSC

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

provider "google" {
  project = var.project_id
  region  = var.region
}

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

resource "google_container_cluster" "grantbound" {
  name                     = "grantbound-workforce-gke"
  location                 = var.region
  network                  = google_compute_network.grantbound.id
  subnetwork               = google_compute_subnetwork.private.id
  remove_default_node_pool = true
  initial_node_count       = 1

  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
    master_ipv4_cidr_block  = "172.16.0.0/28"
  }
}

resource "google_container_node_pool" "sandbox_gvisor" {
  name       = "bot-sandboxes-gvisor"
  location   = var.region
  cluster    = google_container_cluster.grantbound.name
  node_count = 2

  node_config {
    machine_type = "n2-standard-4"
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
