# infra/main.tf — PayFlow GCP Infrastructure (hardened)

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. GCS buckets: merchant invoices + access logs
resource "google_storage_bucket" "access_logs" {
  # checkov:skip=CKV_GCP_62:Bucket de destination des logs ; le journaliser dans lui-même créerait une boucle.
  name                        = "payflow-fintech-access-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }

  logging {
    log_bucket = google_storage_bucket.access_logs.name
  }
}

# L'ancien binding "allUsers" est supprimé : les factures ne sont jamais publiques.

# 2. Dedicated VPC (no more "default" network)
resource "google_compute_network" "payflow" {
  name                    = "payflow-vpc"
  auto_create_subnetworks = false
}

# SSH only through Identity-Aware Proxy. No VPC rule for 5432: the database is private.
resource "google_compute_firewall" "allow_ssh_from_iap" {
  name          = "payflow-allow-ssh-iap"
  network       = google_compute_network.payflow.name
  direction     = "INGRESS"
  source_ranges = ["35.235.240.0/20"] # plage officielle Google IAP

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# Private Services Access: lets Cloud SQL get a private IP inside the VPC
resource "google_compute_global_address" "sql_private_range" {
  name          = "payflow-sql-private-range"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = 16
  network       = google_compute_network.payflow.id
}

resource "google_service_networking_connection" "sql_private_vpc" {
  network                 = google_compute_network.payflow.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.sql_private_range.name]
}

# 3. Cloud SQL PostgreSQL instance for PayFlow transactions
resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true
  depends_on          = [google_service_networking_connection.sql_private_vpc]

  settings {
    edition = "ENTERPRISE" # requis pour garder un tier f1-micro a partir de PostgreSQL 16
    tier    = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false # pas d'IP publique
      private_network = google_compute_network.payflow.id
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED"
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
    }

    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
  }
}