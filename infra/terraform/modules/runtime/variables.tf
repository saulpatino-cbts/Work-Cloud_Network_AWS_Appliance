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

variable "credential_encryption_keys_previous" {
  description = "Comma-separated retired (decrypt-only) Base64 32-byte credential keys, already validated by the workload root (AWS #181). Empty means none."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false
}

variable "byo_keyring_enabled" {
  description = "Create the BYO key encryption keyring secrets (AWS #231). True in byo-api mode only."
  type        = bool
  default     = false
  nullable    = false
}

variable "byo_key_encryption_key" {
  description = "Base64-encoded AES-256 key for encrypting the BYO AI API keys, already validated by the workload root (AWS #231). Required when byo_keyring_enabled; ignored otherwise."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false
}

variable "byo_key_encryption_keys_previous" {
  description = "Comma-separated retired (decrypt-only) Base64 32-byte BYO keys, already validated by the workload root (AWS #231). Empty means none."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false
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

variable "kms_key_arn" {
  description = "ARN of the customer-managed KMS key (modules/identity). Encrypts every Secrets Manager secret this module creates. No default: the key is a required part of the stack, and falling back to the AWS-managed aws/secretsmanager key must never happen silently (board AWS ARCH-05)."
  type        = string

  # Anchored on `:key/` as well as the prefix: an ALIAS arn is also
  # arn:<partition>:kms:…, and arn:aws:kms:<region>:<account>:alias/aws/secretsmanager
  # is precisely the AWS-managed key this input exists to stop reaching the
  # secrets. The message and the condition must keep saying the same thing.
  validation {
    condition     = can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/", var.kms_key_arn))
    error_message = "kms_key_arn must be a KMS KEY ARN (arn:<partition>:kms:<region>:<account>:key/<id>), not an alias ARN, an alias name, a bare key id or an empty string."
  }
}
