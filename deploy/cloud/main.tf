# Canopy cloud deployment topology (OPS-03 / R48 / R51).
# Defines separately scalable component pools, private Spanner + Cloud Storage
# persistence with CMEK encryption, least-privilege IAM identities, regional
# network isolation, and plan-time rejections for bypasses, public objects,
# unbounded queues, and emulator flags.

terraform {
  required_version = ">= 1.6.0, < 2.0.0"

  required_providers {
    google = {
      source  = "hashicorp/google"
      version = ">= 5.0.0, < 7.0.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

data "google_project" "current" {
  project_id = var.project_id
}

variable "project_id" {
  type    = string
  default = "canopy-cloud-isolated"
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id)) && !can(regex("(?i)emulator|localtest", var.project_id))
    error_message = "project_id must be a valid non-emulator GCP project ID."
  }
}

variable "region" {
  type    = string
  default = "us-central1"
  validation {
    condition     = contains(["us-central1", "us-east1", "us-west1", "europe-west1", "asia-east1"], var.region)
    error_message = "region must be an explicitly approved Canopy cloud region."
  }
}

variable "environment" {
  type    = string
  default = "production"
  validation {
    condition     = contains(["staging", "production"], var.environment)
    error_message = "environment must be staging or production (never local/emulator)."
  }
}

variable "security_guards" {
  type = object({
    allow_node_to_authority_bypass = bool
    allow_cache_bypass_on_failure  = bool
    allow_projection_bypass        = bool
    allow_unauthenticated_access   = bool
    allow_debug_raw_endpoint       = bool
    allow_public_objects           = bool
    allow_unbounded_queues         = bool
    enable_emulator_mode           = bool
    spanner_emulator_host          = string
    storage_emulator_host          = string
    spanner_endpoint               = string
    gcs_endpoint                   = string
    public_access_prevention       = string
    uniform_bucket_level_access    = bool
    revocation_freshness_max_sec   = number
  })
  default = {
    allow_node_to_authority_bypass = false
    allow_cache_bypass_on_failure  = false
    allow_projection_bypass        = false
    allow_unauthenticated_access   = false
    allow_debug_raw_endpoint       = false
    allow_public_objects           = false
    allow_unbounded_queues         = false
    enable_emulator_mode           = false
    spanner_emulator_host          = ""
    storage_emulator_host          = ""
    spanner_endpoint               = "https://spanner.googleapis.com"
    gcs_endpoint                   = "https://storage.googleapis.com"
    public_access_prevention       = "enforced"
    uniform_bucket_level_access    = true
    revocation_freshness_max_sec   = 30
  }
  validation {
    condition = (
      !var.security_guards.allow_node_to_authority_bypass &&
      !var.security_guards.allow_cache_bypass_on_failure &&
      !var.security_guards.allow_projection_bypass &&
      !var.security_guards.allow_unauthenticated_access &&
      !var.security_guards.allow_debug_raw_endpoint
    )
    error_message = "Forbidden bypass detected: tier, projection, debug, and auth bypass flags must all be false."
  }
  validation {
    condition     = !var.security_guards.allow_public_objects && var.security_guards.public_access_prevention == "enforced" && var.security_guards.uniform_bucket_level_access
    error_message = "Public objects forbidden: public_access_prevention must be 'enforced', uniform_bucket_level_access true, and allow_public_objects false."
  }
  validation {
    condition     = !var.security_guards.allow_unbounded_queues
    error_message = "Unbounded queues forbidden: allow_unbounded_queues must remain false."
  }
  validation {
    condition = (
      !var.security_guards.enable_emulator_mode &&
      trimspace(var.security_guards.spanner_emulator_host) == "" &&
      trimspace(var.security_guards.storage_emulator_host) == "" &&
      var.security_guards.spanner_endpoint == "https://spanner.googleapis.com" &&
      var.security_guards.gcs_endpoint == "https://storage.googleapis.com"
    )
    error_message = "Emulator flags forbidden: enable_emulator_mode must be false, emulator hosts empty, and endpoints pinned to official HTTPS Google APIs."
  }
  validation {
    condition     = floor(var.security_guards.revocation_freshness_max_sec) == var.security_guards.revocation_freshness_max_sec && var.security_guards.revocation_freshness_max_sec >= 1 && var.security_guards.revocation_freshness_max_sec <= 30
    error_message = "revocation_freshness_max_sec must be an integer in [1, 30] per security-v1 / ADR-007."
  }
}

variable "pool_specs" {
  type = map(object({
    tier            = string
    min_replicas    = number
    max_replicas    = number
    cpu             = string
    memory          = string
    max_concurrency = number
    queue_limit     = number
    subnet_cidr     = string
    audience        = string
    image           = string
  }))
  default = {
    authority = {
      tier = "authority", min_replicas = 2, max_replicas = 32, cpu = "4", memory = "4Gi", max_concurrency = 64, queue_limit = 64, subnet_cidr = "10.40.1.0/24", audience = "canopy://authority.internal/v1", image = "us-central1-docker.pkg.dev/canopy-cloud-isolated/canopy/authority@sha256:0000000000000000000000000000000000000000000000000000000000000001"
    }
    regional_cache = {
      tier = "regional", min_replicas = 3, max_replicas = 64, cpu = "4", memory = "8Gi", max_concurrency = 256, queue_limit = 64, subnet_cidr = "10.40.2.0/24", audience = "canopy://regional-cache.internal/v1", image = "us-central1-docker.pkg.dev/canopy-cloud-isolated/canopy/regional-cache@sha256:0000000000000000000000000000000000000000000000000000000000000002"
    }
    node_daemon = {
      tier = "node", min_replicas = 2, max_replicas = 128, cpu = "2", memory = "2Gi", max_concurrency = 128, queue_limit = 32, subnet_cidr = "10.40.3.0/24", audience = "canopy://node-daemon.internal/v1", image = "us-central1-docker.pkg.dev/canopy-cloud-isolated/canopy/node-daemon@sha256:0000000000000000000000000000000000000000000000000000000000000003"
    }
    query = {
      tier = "authority", min_replicas = 2, max_replicas = 48, cpu = "4", memory = "4Gi", max_concurrency = 128, queue_limit = 64, subnet_cidr = "10.40.4.0/24", audience = "canopy://query.internal/v1", image = "us-central1-docker.pkg.dev/canopy-cloud-isolated/canopy/query@sha256:0000000000000000000000000000000000000000000000000000000000000004"
    }
    derived = {
      tier = "authority", min_replicas = 2, max_replicas = 32, cpu = "4", memory = "8Gi", max_concurrency = 32, queue_limit = 32, subnet_cidr = "10.40.5.0/24", audience = "canopy://derived.internal/v1", image = "us-central1-docker.pkg.dev/canopy-cloud-isolated/canopy/derived@sha256:0000000000000000000000000000000000000000000000000000000000000005"
    }
    ingestion = {
      tier = "authority", min_replicas = 1, max_replicas = 16, cpu = "2", memory = "4Gi", max_concurrency = 16, queue_limit = 16, subnet_cidr = "10.40.6.0/24", audience = "canopy://ingestion.internal/v1", image = "us-central1-docker.pkg.dev/canopy-cloud-isolated/canopy/ingestion@sha256:0000000000000000000000000000000000000000000000000000000000000006"
    }
  }
  validation {
    condition     = toset(keys(var.pool_specs)) == toset(["authority", "regional_cache", "node_daemon", "query", "derived", "ingestion"])
    error_message = "pool_specs must declare all 6 independently scalable component pools."
  }
  validation {
    condition = (
      var.pool_specs["node_daemon"].tier == "node" &&
      var.pool_specs["regional_cache"].tier == "regional" &&
      var.pool_specs["authority"].tier == "authority" &&
      var.pool_specs["query"].tier == "authority" &&
      var.pool_specs["derived"].tier == "authority" &&
      var.pool_specs["ingestion"].tier == "authority"
    )
    error_message = "Each pool must bind strictly to its designated Canopy tier (node_daemon=node, regional_cache=regional, control/authority pools=authority)."
  }
  validation {
    condition = alltrue([for p in values(var.pool_specs) : (
      contains(["authority", "regional", "node"], p.tier) &&
      floor(p.min_replicas) == p.min_replicas && floor(p.max_replicas) == p.max_replicas &&
      p.min_replicas >= 1 && p.max_replicas >= p.min_replicas && p.max_replicas <= 128 &&
      floor(p.max_concurrency) == p.max_concurrency && p.max_concurrency >= 1 && p.max_concurrency <= 1024 &&
      floor(p.queue_limit) == p.queue_limit && p.queue_limit >= 1 && p.queue_limit <= 64 &&
      contains(["1", "2", "4", "8"], p.cpu) && contains(["1Gi", "2Gi", "4Gi", "8Gi", "16Gi"], p.memory) &&
      can(cidrnetmask(p.subnet_cidr)) && can(regex("^(10\\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|172\\.(1[6-9]|2[0-9]|3[01])\\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)|192\\.168\\.(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?))\\.0/24$", p.subnet_cidr)) &&
      length(p.audience) >= 1 && length(p.audience) <= 256 &&
      can(regex("@sha256:[0-9a-f]{64}$", p.image)) && !can(regex("(?i)(localhost|127\\.0\\.0\\.1|emulator)", p.image))
    )])
    error_message = "Every pool requires integer bounded replicas (1..128), concurrency (1..1024), finite queue_limit (1..64), bounded CPU/RAM, RFC1918 /24 subnet, 1..256B audience, and non-emulator digest-pinned image."
  }
  validation {
    condition     = length(distinct([for p in values(var.pool_specs) : p.audience])) == 6 && length(distinct([for p in values(var.pool_specs) : p.subnet_cidr])) == 6
    error_message = "Each component pool must own a distinct serving audience and non-overlapping regional /24 subnet CIDR."
  }
}

variable "network_limits" {
  type = object({
    max_topology_inflight           = number
    max_endpoint_inflight           = number
    max_concurrent_misses           = number
    max_waiters_per_miss            = number
    max_total_pending_waiters       = number
    max_upstream_requests_per_win   = number
    max_upstream_bytes_per_win      = number
    max_inflight_upstream_bytes     = number
    budget_window_seconds           = number
    upstream_timeout_seconds        = number
    admission_in_flight             = number
    admission_per_principal         = number
    admission_waiters               = number
    admission_per_principal_waiters = number
    admission_deadline_ms           = number
    admission_retries               = number
    regional_rate_limit_rps         = number
    allowed_egress_cidrs            = list(string)
  })
  default = {
    max_topology_inflight = 4096, max_endpoint_inflight = 1024, max_concurrent_misses = 64, max_waiters_per_miss = 16, max_total_pending_waiters = 128,
    max_upstream_requests_per_win = 2000, max_upstream_bytes_per_win = 536870912, max_inflight_upstream_bytes = 67108864, budget_window_seconds = 10, upstream_timeout_seconds = 15,
    admission_in_flight = 8, admission_per_principal = 8, admission_waiters = 64, admission_per_principal_waiters = 8, admission_deadline_ms = 30000, admission_retries = 3,
    regional_rate_limit_rps = 2000, allowed_egress_cidrs = ["199.36.153.4/30"]
  }
  validation {
    condition = (
      floor(var.network_limits.max_topology_inflight) == var.network_limits.max_topology_inflight && var.network_limits.max_topology_inflight >= 1 && var.network_limits.max_topology_inflight <= 4096 &&
      floor(var.network_limits.max_endpoint_inflight) == var.network_limits.max_endpoint_inflight && var.network_limits.max_endpoint_inflight >= 1 && var.network_limits.max_endpoint_inflight <= 1024 &&
      floor(var.network_limits.max_concurrent_misses) == var.network_limits.max_concurrent_misses && var.network_limits.max_concurrent_misses >= 1 && var.network_limits.max_concurrent_misses <= 256 &&
      floor(var.network_limits.max_waiters_per_miss) == var.network_limits.max_waiters_per_miss && var.network_limits.max_waiters_per_miss >= 1 && var.network_limits.max_waiters_per_miss <= 64 &&
      floor(var.network_limits.max_total_pending_waiters) == var.network_limits.max_total_pending_waiters && var.network_limits.max_total_pending_waiters >= var.network_limits.max_waiters_per_miss && var.network_limits.max_total_pending_waiters <= 256 &&
      floor(var.network_limits.max_upstream_requests_per_win) == var.network_limits.max_upstream_requests_per_win && var.network_limits.max_upstream_requests_per_win >= 1 && var.network_limits.max_upstream_requests_per_win <= 10000 &&
      floor(var.network_limits.max_upstream_bytes_per_win) == var.network_limits.max_upstream_bytes_per_win && var.network_limits.max_upstream_bytes_per_win >= 1 && var.network_limits.max_upstream_bytes_per_win <= 1073741824 &&
      floor(var.network_limits.max_inflight_upstream_bytes) == var.network_limits.max_inflight_upstream_bytes && var.network_limits.max_inflight_upstream_bytes >= 1 && var.network_limits.max_inflight_upstream_bytes <= 134217728 &&
      floor(var.network_limits.budget_window_seconds) == var.network_limits.budget_window_seconds && var.network_limits.budget_window_seconds >= 1 && var.network_limits.budget_window_seconds <= 60 &&
      floor(var.network_limits.upstream_timeout_seconds) == var.network_limits.upstream_timeout_seconds && var.network_limits.upstream_timeout_seconds >= 1 && var.network_limits.upstream_timeout_seconds <= 15 &&
      floor(var.network_limits.admission_in_flight) == var.network_limits.admission_in_flight && var.network_limits.admission_in_flight >= 1 && var.network_limits.admission_in_flight <= 8 &&
      floor(var.network_limits.admission_per_principal) == var.network_limits.admission_per_principal && var.network_limits.admission_per_principal >= 1 && var.network_limits.admission_per_principal <= 8 &&
      floor(var.network_limits.admission_waiters) == var.network_limits.admission_waiters && var.network_limits.admission_waiters >= 1 && var.network_limits.admission_waiters <= 64 &&
      floor(var.network_limits.admission_per_principal_waiters) == var.network_limits.admission_per_principal_waiters && var.network_limits.admission_per_principal_waiters >= 1 && var.network_limits.admission_per_principal_waiters <= 8 &&
      floor(var.network_limits.admission_deadline_ms) == var.network_limits.admission_deadline_ms && var.network_limits.admission_deadline_ms >= 1000 && var.network_limits.admission_deadline_ms <= 30000 && var.network_limits.admission_deadline_ms % 1000 == 0 &&
      floor(var.network_limits.admission_retries) == var.network_limits.admission_retries && var.network_limits.admission_retries >= 0 && var.network_limits.admission_retries <= 3 &&
      floor(var.network_limits.regional_rate_limit_rps) == var.network_limits.regional_rate_limit_rps && var.network_limits.regional_rate_limit_rps >= 1 && var.network_limits.regional_rate_limit_rps <= 10000 &&
      length(var.network_limits.allowed_egress_cidrs) > 0 && alltrue([for c in var.network_limits.allowed_egress_cidrs : can(cidrnetmask(c)) && contains(["199.36.153.4/30", "199.36.153.8/30"], c)])
    )
    error_message = "Queues, bulkheads, budgets, whole-second deadlines, and egress CIDRs must be strictly integer-bounded and restricted to Private/Restricted Google APIs."
  }
}

variable "storage_config" {
  type = object({
    spanner_processing_units = number
    spanner_max_concurrent   = number
    spanner_session_pool     = number
    spanner_max_retries      = number
    gcs_max_concurrent       = number
    gcs_max_attempts         = number
    blob_retention_days      = number
    kms_rotation_seconds     = string
  })
  default = {
    spanner_processing_units = 1000, spanner_max_concurrent = 32, spanner_session_pool = 8, spanner_max_retries = 8,
    gcs_max_concurrent = 64, gcs_max_attempts = 4, blob_retention_days = 30, kms_rotation_seconds = "7776000s"
  }
  validation {
    condition = (
      floor(var.storage_config.spanner_processing_units) == var.storage_config.spanner_processing_units &&
      ((var.storage_config.spanner_processing_units >= 100 && var.storage_config.spanner_processing_units <= 1000 && var.storage_config.spanner_processing_units % 100 == 0) ||
       (var.storage_config.spanner_processing_units > 1000 && var.storage_config.spanner_processing_units <= 10000 && var.storage_config.spanner_processing_units % 1000 == 0)) &&
      floor(var.storage_config.spanner_max_concurrent) == var.storage_config.spanner_max_concurrent && var.storage_config.spanner_max_concurrent >= 1 && var.storage_config.spanner_max_concurrent <= 256 &&
      floor(var.storage_config.spanner_session_pool) == var.storage_config.spanner_session_pool && var.storage_config.spanner_session_pool >= 1 && var.storage_config.spanner_session_pool <= 64 &&
      floor(var.storage_config.spanner_max_retries) == var.storage_config.spanner_max_retries && var.storage_config.spanner_max_retries >= 1 && var.storage_config.spanner_max_retries <= 32 &&
      floor(var.storage_config.gcs_max_concurrent) == var.storage_config.gcs_max_concurrent && var.storage_config.gcs_max_concurrent >= 1 && var.storage_config.gcs_max_concurrent <= 1024 &&
      floor(var.storage_config.gcs_max_attempts) == var.storage_config.gcs_max_attempts && var.storage_config.gcs_max_attempts >= 1 && var.storage_config.gcs_max_attempts <= 10 &&
      floor(var.storage_config.blob_retention_days) == var.storage_config.blob_retention_days && var.storage_config.blob_retention_days >= 1 && var.storage_config.blob_retention_days <= 3650 &&
      can(regex("^[0-9]+s$", var.storage_config.kms_rotation_seconds)) &&
      tonumber(trimsuffix(var.storage_config.kms_rotation_seconds, "s")) >= 86400 &&
      tonumber(trimsuffix(var.storage_config.kms_rotation_seconds, "s")) <= 7776000
    )
    error_message = "Spanner processing_units, adapter concurrency/retry ceilings, retention days, and KMS rotation must satisfy valid integer GCP/Canopy bounds."
  }
}

locals {
  service_invokers = {
    regional_to_authority  = { caller = "regional_cache", target = "authority" }
    ingestion_to_authority = { caller = "ingestion", target = "authority" }
    node_to_regional       = { caller = "node_daemon", target = "regional_cache" }
    query_to_regional      = { caller = "query", target = "regional_cache" }
    derived_to_regional    = { caller = "derived", target = "regional_cache" }
  }
  pool_env_common = {
    CANOPY_STRICT_TIER_ROUTING    = "true"
    CANOPY_ADMISSION_IN_FLIGHT    = tostring(var.network_limits.admission_in_flight)
    CANOPY_ADMISSION_WAITERS      = tostring(var.network_limits.admission_waiters)
    CANOPY_TOPOLOGY_INFLIGHT      = tostring(var.network_limits.max_topology_inflight)
    CANOPY_REVOCATION_MAX_SECONDS = tostring(var.security_guards.revocation_freshness_max_sec)
  }
}

# --- Least-Privilege Workload Identities & Isolated Policy Admin ---

resource "google_service_account" "pool" {
  for_each     = var.pool_specs
  account_id   = "canopy-${replace(each.key, "_", "-")}"
  display_name = "Canopy ${each.key} pool workload identity"
}

resource "google_service_account" "policy_admin" {
  account_id   = "canopy-policy-admin"
  display_name = "Canopy isolated policy administrator (non-serving)"
}

# --- Private CMEK Storage: KMS + Spanner + Cloud Storage ---

resource "google_kms_key_ring" "canopy" {
  name     = "canopy-${var.environment}-ring"
  location = var.region
}

resource "google_kms_crypto_key" "storage" {
  name            = "canopy-${var.environment}-storage-cmek"
  key_ring        = google_kms_key_ring.canopy.id
  rotation_period = var.storage_config.kms_rotation_seconds
  purpose         = "ENCRYPT_DECRYPT"
}

resource "google_kms_crypto_key_iam_member" "spanner_cmek" {
  crypto_key_id = google_kms_crypto_key.storage.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.current.number}@gcp-sa-spanner.iam.gserviceaccount.com"
}

resource "google_kms_crypto_key_iam_member" "gcs_cmek" {
  crypto_key_id = google_kms_crypto_key.storage.id
  role          = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
  member        = "serviceAccount:service-${data.google_project.current.number}@gs-project-accounts.iam.gserviceaccount.com"
}

resource "google_spanner_instance" "metadata" {
  name                         = "canopy-${var.environment}-meta"
  config                       = "regional-${var.region}"
  display_name                 = "Canopy Metadata Authority (${var.region})"
  processing_units             = var.storage_config.spanner_processing_units
  default_backup_schedule_type = "AUTOMATIC"
}

resource "google_spanner_database" "metadata" {
  instance                 = google_spanner_instance.metadata.name
  name                     = "canopy_metadata"
  version_retention_period = "7d"
  deletion_protection      = true
  enable_drop_protection   = true
  encryption_config { kms_key_name = google_kms_crypto_key.storage.id }
  depends_on = [google_kms_crypto_key_iam_member.spanner_cmek]
}

resource "google_storage_bucket" "blobs" {
  name                        = "${var.project_id}-${var.environment}-blobs-${var.region}"
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = var.security_guards.uniform_bucket_level_access
  public_access_prevention    = var.security_guards.public_access_prevention
  force_destroy               = false
  versioning { enabled = true }
  retention_policy { retention_period = var.storage_config.blob_retention_days * 86400 }
  encryption { default_kms_key_name = google_kms_crypto_key.storage.id }
  lifecycle {
    precondition {
      condition     = !var.security_guards.allow_public_objects && var.security_guards.public_access_prevention == "enforced" && var.security_guards.uniform_bucket_level_access
      error_message = "Private storage violation: bucket must enforce public_access_prevention and uniform IAM."
    }
  }
  depends_on = [google_kms_crypto_key_iam_member.gcs_cmek]
}

resource "google_spanner_database_iam_member" "authority_db" {
  instance = google_spanner_instance.metadata.name
  database = google_spanner_database.metadata.name
  role     = "roles/spanner.databaseUser"
  member   = "serviceAccount:${google_service_account.pool["authority"].email}"
}

resource "google_spanner_database_iam_member" "derived_db" {
  instance = google_spanner_instance.metadata.name
  database = google_spanner_database.metadata.name
  role     = "roles/spanner.databaseUser"
  member   = "serviceAccount:${google_service_account.pool["derived"].email}"
}

resource "google_spanner_database_iam_member" "query_db_readonly" {
  instance = google_spanner_instance.metadata.name
  database = google_spanner_database.metadata.name
  role     = "roles/spanner.databaseReader"
  member   = "serviceAccount:${google_service_account.pool["query"].email}"
}

resource "google_storage_bucket_iam_binding" "authority_blobs" {
  bucket  = google_storage_bucket.blobs.name
  role    = "roles/storage.objectUser"
  members = ["serviceAccount:${google_service_account.pool["authority"].email}"]
  lifecycle {
    postcondition {
      condition     = !contains(self.members, "allUsers") && !contains(self.members, "allAuthenticatedUsers")
      error_message = "Public IAM principals (allUsers/allAuthenticatedUsers) are forbidden on blob storage."
    }
  }
}

# --- Regional VPC Isolation, Tier Firewalls & Edge Rate Limits ---

resource "google_compute_network" "canopy" {
  name                    = "canopy-${var.environment}-vpc"
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
}

resource "google_compute_subnetwork" "tier" {
  for_each                 = var.pool_specs
  name                     = "canopy-${var.environment}-${replace(each.key, "_", "-")}"
  ip_cidr_range            = each.value.subnet_cidr
  region                   = var.region
  network                  = google_compute_network.canopy.id
  private_ip_google_access = true
}

resource "google_compute_firewall" "deny_public_ingress" {
  name          = "canopy-deny-public-ingress"
  network       = google_compute_network.canopy.name
  direction     = "INGRESS"
  priority      = 65530
  source_ranges = ["0.0.0.0/0"]
  deny { protocol = "all" }
}

resource "google_compute_firewall" "deny_default_egress" {
  name               = "canopy-deny-default-egress"
  network            = google_compute_network.canopy.name
  direction          = "EGRESS"
  priority           = 65530
  destination_ranges = ["0.0.0.0/0"]
  deny { protocol = "all" }
}

resource "google_compute_firewall" "deny_node_to_authority_bypass" {
  name               = "canopy-deny-node-to-authority-bypass"
  network            = google_compute_network.canopy.name
  direction          = "EGRESS"
  priority           = 900
  target_tags        = ["canopy-pool-node-daemon"]
  destination_ranges = concat([var.pool_specs["authority"].subnet_cidr, var.pool_specs["query"].subnet_cidr, var.pool_specs["derived"].subnet_cidr, var.pool_specs["ingestion"].subnet_cidr], var.network_limits.allowed_egress_cidrs)
  deny { protocol = "all" }
  lifecycle {
    precondition {
      condition     = !var.security_guards.allow_node_to_authority_bypass
      error_message = "Forbidden node->authority bypass cannot be enabled."
    }
  }
}

resource "google_compute_firewall" "allow_to_regional_ingress" {
  name          = "canopy-allow-to-regional-ingress"
  network       = google_compute_network.canopy.name
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = [var.pool_specs["node_daemon"].subnet_cidr, var.pool_specs["query"].subnet_cidr, var.pool_specs["derived"].subnet_cidr]
  target_tags   = ["canopy-pool-regional-cache"]
  allow {
    protocol = "tcp"
    ports    = ["443", "9443"]
  }
}

resource "google_compute_firewall" "allow_to_regional_egress" {
  name               = "canopy-allow-to-regional-egress"
  network            = google_compute_network.canopy.name
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = [var.pool_specs["regional_cache"].subnet_cidr]
  target_tags        = ["canopy-pool-node-daemon", "canopy-pool-query", "canopy-pool-derived"]
  allow {
    protocol = "tcp"
    ports    = ["443", "9443"]
  }
}

resource "google_compute_firewall" "allow_to_authority_ingress" {
  name          = "canopy-allow-to-authority-ingress"
  network       = google_compute_network.canopy.name
  direction     = "INGRESS"
  priority      = 1000
  source_ranges = [var.pool_specs["regional_cache"].subnet_cidr, var.pool_specs["ingestion"].subnet_cidr]
  target_tags   = ["canopy-pool-authority"]
  allow {
    protocol = "tcp"
    ports    = ["443", "9443"]
  }
}

resource "google_compute_firewall" "allow_to_authority_egress" {
  name               = "canopy-allow-to-authority-egress"
  network            = google_compute_network.canopy.name
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = [var.pool_specs["authority"].subnet_cidr]
  target_tags        = ["canopy-pool-regional-cache", "canopy-pool-ingestion"]
  allow {
    protocol = "tcp"
    ports    = ["443", "9443"]
  }
}

resource "google_compute_firewall" "allow_private_google_apis" {
  name               = "canopy-allow-private-google-apis"
  network            = google_compute_network.canopy.name
  direction          = "EGRESS"
  priority           = 1000
  destination_ranges = var.network_limits.allowed_egress_cidrs
  target_tags        = ["canopy-pool-authority", "canopy-pool-query", "canopy-pool-derived"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_region_security_policy" "regional_limits" {
  name        = "canopy-${var.environment}-regional-limits"
  region      = var.region
  description = "Regional rate limiting and default-deny edge limits."
  type        = "CLOUD_ARMOR"

  rule {
    action   = "throttle"
    priority = 1000
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = [for s in values(var.pool_specs) : s.subnet_cidr] }
    }
    rate_limit_options {
      conform_action = "allow"
      exceed_action  = "deny(429)"
      enforce_on_key = "IP"
      rate_limit_threshold {
        count        = var.network_limits.regional_rate_limit_rps * 60
        interval_sec = 60
      }
    }
  }

  rule {
    action   = "deny(403)"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config { src_ip_ranges = ["*"] }
    }
  }
}

# --- Separately Scalable Component Pools ---

resource "google_cloud_run_v2_service" "pool" {
  for_each = var.pool_specs
  name     = "canopy-${var.environment}-${replace(each.key, "_", "-")}"
  location = var.region
  ingress  = "INGRESS_TRAFFIC_INTERNAL_ONLY"

  template {
    service_account                  = google_service_account.pool[each.key].email
    max_instance_request_concurrency = each.value.max_concurrency
    timeout                          = "${floor(var.network_limits.admission_deadline_ms / 1000)}s"
    scaling {
      min_instance_count = each.value.min_replicas
      max_instance_count = each.value.max_replicas
    }
    vpc_access {
      egress = "ALL_TRAFFIC"
      network_interfaces {
        network    = google_compute_network.canopy.id
        subnetwork = google_compute_subnetwork.tier[each.key].id
        tags       = ["canopy-pool-${replace(each.key, "_", "-")}"]
      }
    }
    containers {
      image = each.value.image
      resources {
        limits = { cpu = each.value.cpu, memory = each.value.memory }
      }
      dynamic "env" {
        for_each = merge(
          local.pool_env_common,
          {
            CANOPY_POOL_NAME         = each.key
            CANOPY_TIER              = each.value.tier
            CANOPY_AUDIENCE          = each.value.audience
            CANOPY_QUEUE_LIMIT       = tostring(each.value.queue_limit)
            CANOPY_ENDPOINT_INFLIGHT = tostring(var.network_limits.max_endpoint_inflight)
          },
          each.key == "regional_cache" ? {
            CANOPY_REGIONAL_MISSES         = tostring(var.network_limits.max_concurrent_misses)
            CANOPY_REGIONAL_WAITERS        = tostring(var.network_limits.max_total_pending_waiters)
            CANOPY_REGIONAL_UPSTREAM_REQS  = tostring(var.network_limits.max_upstream_requests_per_win)
            CANOPY_REGIONAL_UPSTREAM_BYTES = tostring(var.network_limits.max_upstream_bytes_per_win)
          } : {},
          contains(["authority", "query", "derived"], each.key) ? {
            CANOPY_SPANNER_DATABASE     = google_spanner_database.metadata.id
            CANOPY_SPANNER_ENDPOINT     = var.security_guards.spanner_endpoint
            CANOPY_SPANNER_MAX_OPS      = tostring(var.storage_config.spanner_max_concurrent)
            CANOPY_SPANNER_SESSION_POOL = tostring(var.storage_config.spanner_session_pool)
          } : {},
          each.key == "authority" ? {
            CANOPY_GCS_BUCKET   = google_storage_bucket.blobs.name
            CANOPY_GCS_ENDPOINT = var.security_guards.gcs_endpoint
            CANOPY_GCS_MAX_OPS  = tostring(var.storage_config.gcs_max_concurrent)
          } : {}
        )
        content {
          name  = env.key
          value = env.value
        }
      }
    }
  }

  lifecycle {
    precondition {
      condition     = !var.security_guards.enable_emulator_mode && var.security_guards.spanner_emulator_host == "" && var.security_guards.storage_emulator_host == ""
      error_message = "Pool containers must never run with emulator mode or emulator host overrides."
    }
    precondition {
      condition     = each.value.queue_limit >= 1 && each.value.queue_limit <= 64 && !var.security_guards.allow_unbounded_queues
      error_message = "Pool queue_limit must be finite and bounded in [1, 64]."
    }
    precondition {
      condition     = !var.security_guards.allow_projection_bypass && !var.security_guards.allow_cache_bypass_on_failure && !var.security_guards.allow_unauthenticated_access && !var.security_guards.allow_debug_raw_endpoint
      error_message = "Pool runtime guards must prohibit projection, cache, debug, and auth bypasses."
    }
  }
}

resource "google_cloud_run_v2_service_iam_member" "invoker" {
  for_each = local.service_invokers
  project  = google_cloud_run_v2_service.pool[each.value.target].project
  location = google_cloud_run_v2_service.pool[each.value.target].location
  name     = google_cloud_run_v2_service.pool[each.value.target].name
  role     = "roles/run.invoker"
  member   = "serviceAccount:${google_service_account.pool[each.value.caller].email}"
}

resource "google_compute_region_network_endpoint_group" "pool" {
  for_each              = toset(["authority", "regional_cache"])
  name                  = "canopy-${var.environment}-${replace(each.key, "_", "-")}-neg"
  region                = var.region
  network_endpoint_type = "SERVERLESS"

  cloud_run {
    service = google_cloud_run_v2_service.pool[each.key].name
  }
}

resource "google_compute_region_backend_service" "internal_tier" {
  for_each              = toset(["authority", "regional_cache"])
  name                  = "canopy-${var.environment}-${replace(each.key, "_", "-")}-be"
  region                = var.region
  protocol              = "HTTP2"
  load_balancing_scheme = "INTERNAL_MANAGED"
  security_policy       = google_compute_region_security_policy.regional_limits.id

  backend {
    group = google_compute_region_network_endpoint_group.pool[each.key].id
  }
}

check "cloud_deployment_invariants" {
  assert {
    condition     = google_storage_bucket.blobs.public_access_prevention == "enforced" && google_storage_bucket.blobs.uniform_bucket_level_access && !var.security_guards.allow_public_objects
    error_message = "Private storage check failed: public blob access is not strictly prevented."
  }
  assert {
    condition     = !var.security_guards.allow_node_to_authority_bypass && !var.security_guards.allow_cache_bypass_on_failure && !var.security_guards.allow_projection_bypass && !var.security_guards.allow_unauthenticated_access && !var.security_guards.allow_debug_raw_endpoint && !contains([for v in values(local.service_invokers) : "${v.caller}->${v.target}"], "node_daemon->authority")
    error_message = "Security bypass check failed: strict tier and authorization enforcement required."
  }
  assert {
    condition     = !var.security_guards.enable_emulator_mode && var.security_guards.spanner_emulator_host == "" && var.security_guards.storage_emulator_host == ""
    error_message = "Emulator check failed: cloud deployment must not enable emulator flags."
  }
  assert {
    condition = alltrue([for k, svc in google_cloud_run_v2_service.pool : (
      svc.ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY" &&
      svc.template[0].service_account != google_service_account.policy_admin.email &&
      !contains([for e in svc.template[0].containers[0].env : e.name], "SPANNER_EMULATOR_HOST") &&
      !contains([for e in svc.template[0].containers[0].env : e.name], "STORAGE_EMULATOR_HOST") &&
      (contains(["node_daemon", "regional_cache", "ingestion"], k) ? length([for e in svc.template[0].containers[0].env : e.name if startswith(e.name, "CANOPY_SPANNER_") || startswith(e.name, "CANOPY_GCS_")]) == 0 : true) &&
      (k != "regional_cache" ? length([for e in svc.template[0].containers[0].env : e.name if startswith(e.name, "CANOPY_REGIONAL_")]) == 0 : true)
    )])
    error_message = "Pool runtime check failed: internal-only ingress, isolated policy_admin SA, zero emulator vars, and per-pool env scoping violated."
  }
  assert {
    condition     = alltrue([for k in ["authority", "regional_cache"] : google_compute_region_backend_service.internal_tier[k].security_policy == google_compute_region_security_policy.regional_limits.id])
    error_message = "Regional security policy must be attached to authority and regional_cache internal backend services."
  }
}

output "pool_service_accounts" {
  description = "Least-privilege service accounts per independently scalable pool."
  value       = { for k, sa in google_service_account.pool : k => sa.email }
}

output "private_storage" {
  description = "Private CMEK-encrypted Spanner database and Cloud Storage bucket identifiers."
  value = {
    spanner_instance = google_spanner_instance.metadata.name
    spanner_database = google_spanner_database.metadata.id
    gcs_bucket       = google_storage_bucket.blobs.name
    kms_key          = google_kms_crypto_key.storage.id
  }
}

output "regional_network_limits" {
  description = "Regional VPC, Cloud Armor rate-limit policy, and internal tier backend bindings."
  value = {
    vpc_network       = google_compute_network.canopy.id
    security_policy   = google_compute_region_security_policy.regional_limits.id
    internal_backends = { for k, be in google_compute_region_backend_service.internal_tier : k => be.id }
  }
}
