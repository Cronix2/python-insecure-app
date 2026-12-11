# infra/main.tf - CONFIGURATION VULNERABLE (A CORRIGER)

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
  project = "esiea-python-insecure-app"
  region  = "europe-west1"
}

# -----------------------------------------------------------------------------
# 1. BUCKET DE STOCKAGE POUR LES EXPORTS DE L'APPLICATION
# ERREUR 1 : acces uniforme au niveau du bucket desactive (ACL permissives)
# ERREUR 2 : versioning desactive (aucune protection contre ransomware / suppression)
# ERREUR 3 : bucket expose publiquement a tout Internet (allUsers)
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "app_uploads" {
  name          = "esiea-python-insecure-app-uploads"
  location      = "EU"
  force_destroy = true

  uniform_bucket_level_access = false
}

resource "google_storage_bucket_iam_member" "public_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "allUsers"
}

# -----------------------------------------------------------------------------
# 2. REGLE DE PARE-FEU RESEAU (VPC)
# ERREUR 4 : port SSH (22) ouvert a tout Internet (0.0.0.0/0)
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_world" {
  name    = "python-app-allow-ssh"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["0.0.0.0/0"]
}

# -----------------------------------------------------------------------------
# 3. BASE DE DONNEES POSTGRESQL (CLOUD SQL)
# ERREUR 5 : base accessible publiquement sur Internet, sans TLS obligatoire, sans backup
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  name             = "python-app-postgres-prod"
  database_version = "POSTGRES_15"
  region           = "europe-west1"

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled = true
      require_ssl  = false

      authorized_networks {
        name  = "all-internet"
        value = "0.0.0.0/0"
      }
    }

    backup_configuration {
      enabled = false
    }
  }
}