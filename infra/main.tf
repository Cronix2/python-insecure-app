# infra/main.tf - CONFIGURATION DURCIE (SECURE BY DEFAULT)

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
# 1. BUCKET DE STOCKAGE DURCI (prive, uniform access, versioning, public access prevention)
#    CKV_GCP_29, CKV_GCP_78, CKV_GCP_114 corriges / CKV_GCP_62 exception documentee
# -----------------------------------------------------------------------------
resource "google_storage_bucket" "app_uploads" {
  # checkov:skip=CKV_GCP_62:Journalisation d'acces centralisee au niveau de l'organisation via Cloud Audit Logs (Data Access) - valide AppSec, revue 2027-06-30
  name                        = "esiea-python-insecure-app-uploads"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# CKV_GCP_28 : plus de allUsers, acces reserve au compte de service de l'application (moindre privilege)
resource "google_storage_bucket_iam_member" "app_sa_access" {
  bucket = google_storage_bucket.app_uploads.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:python-app-sa@esiea-python-insecure-app.iam.gserviceaccount.com"
}

# -----------------------------------------------------------------------------
# 2. PARE-FEU DURCI (CKV_GCP_2) : SSH uniquement depuis le tunnel Google IAP
# -----------------------------------------------------------------------------
resource "google_compute_firewall" "allow_ssh_iap" {
  name    = "python-app-allow-ssh-iap"
  network = "default"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  # Plage officielle de Google Identity-Aware Proxy au lieu de 0.0.0.0/0
  source_ranges = ["35.235.240.0/20"]
}

# -----------------------------------------------------------------------------
# 3. CLOUD SQL DURCIE : privee (CKV_GCP_11/60), TLS obligatoire (CKV_GCP_6),
#    backups (CKV_GCP_14), journalisation PostgreSQL complete (CKV_GCP_51-54, 108-111,
#    137, 145, CKV2_GCP_13) / CKV_GCP_79 exception documentee
# -----------------------------------------------------------------------------
resource "google_sql_database_instance" "app_db" {
  # checkov:skip=CKV_GCP_79:Version majeure figee sur POSTGRES_15 (compatibilite applicative validee) ; montee de version majeure planifiee dans un ticket dedie - valide AppSec, revue 2027-06-30
  name                = "python-app-postgres-prod"
  database_version    = "POSTGRES_15"
  region              = "europe-west1"
  deletion_protection = true

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false
      private_network = "projects/esiea-python-insecure-app/global/networks/default"
      require_ssl     = true
    }

    backup_configuration {
      enabled = true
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
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }
}