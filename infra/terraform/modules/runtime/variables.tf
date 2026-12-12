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
