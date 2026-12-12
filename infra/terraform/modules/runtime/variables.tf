variable "name_prefix" {
  description = "Normalized name prefix for runtime resources (e.g. cna-dev-use1). Also the secret namespace: $${name_prefix}/<secret>."
  type        = string
}

variable "tags" {
  description = "Tags applied to runtime resources"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "environment" {
  description = "Deployment environment (dev or prod). Controls the secret recovery window (0 in dev, 30 in prod)."
  type        = string
}

variable "db_endpoint" {
  description = "RDS endpoint in host:port form (from the database module) used to build the DATABASE_URL connection string."
  type        = string
}

variable "db_username" {
  description = "Database master username used in the DATABASE_URL connection string."
  type        = string
}

variable "db_password" {
  description = "Database master password used in the DATABASE_URL connection string."
  type        = string
  sensitive   = true
}

variable "db_name" {
  description = "Database name used in the DATABASE_URL connection string."
  type        = string
}

variable "nextauth_secret" {
  description = "Auth.js JWT signing secret."
  type        = string
  sensitive   = true
}

variable "entra_client_secret" {
  description = "Entra ID OAuth client secret."
  type        = string
  sensitive   = true
}

variable "credential_encryption_key" {
  description = "Base64-encoded AES-256 key for encrypting stored credentials."
  type        = string
  sensitive   = true
}

variable "dockerhub_username" {
  description = "Docker Hub username for private image pulls. Empty string disables the Docker Hub secret."
  type        = string
  default     = ""
}

variable "dockerhub_token" {
  description = "Docker Hub access token for private image pulls."
  type        = string
  sensitive   = true
  default     = ""
}

# ─── CloudFront → ALB origin-verify secret (AWS ARCH-13) ──────────────────────
variable "origin_verify_secret_length" {
  description = "Character length of each generated origin-verify secret. Capped at 128, the maximum length of one ALB listener-rule http-header condition value."
  type        = number
  default     = 64

  validation {
    condition     = var.origin_verify_secret_length >= 32 && var.origin_verify_secret_length <= 128
    error_message = "origin_verify_secret_length must be between 32 and 128."
  }
}

variable "origin_verify_slot_rotation_ids" {
  description = "Rotation id per origin-verify slot (\"a\" and \"b\"). Changing a slot's id regenerates that slot's secret on the next apply. The secret VALUE is never supplied here — only an opaque id that says \"make a new one\"."
  type        = map(string)
  default     = { a = "1", b = "1" }
  nullable    = false

  validation {
    condition     = alltrue([for slot in ["a", "b"] : try(var.origin_verify_slot_rotation_ids[slot], "") != ""])
    error_message = "origin_verify_slot_rotation_ids must define a non-empty id for both the \"a\" and \"b\" slots."
  }
}
