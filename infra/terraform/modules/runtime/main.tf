# =============================================================================
# Runtime — Secrets Manager secrets + versions (source: migrate/secrets.tf).
# Mirrors the Azure runtime module (Key Vault secret writes after identity /
# database exist). secret_string is ignored after creation so rotation outside
# Terraform does not trigger drift.
#
# Every secret here is encrypted with the stack's customer-managed key
# (var.kms_key_arn, produced by modules/identity) rather than the AWS-managed
# aws/secretsmanager key — board AWS ARCH-05. Both keys encrypt; only the CMK
# puts the grant under a key policy this repository owns, gives the key's own
# CloudTrail record of every Decrypt, and lets the key be disabled to revoke
# access to all six secrets at once. The AWS-managed key's policy cannot be read
# or changed, so none of that is available on it.
#
# scripts/ci/test_kms_key_policy.py fails if any aws_secretsmanager_secret in
# the tree omits kms_key_id, and pins the principals that must be able to use
# the key. Secrets Manager performs KMS calls as the CALLING principal (not
# under a service principal of its own), so what authorises the ECS roles is
# their IAM policy plus the key policy's account-root delegation statement —
# see the comment on data.aws_iam_policy_document.kms_key in modules/identity.
# =============================================================================

# ─── DATABASE_URL ─────────────────────────────────────────────────────────────
resource "aws_secretsmanager_secret" "database_url" {
  name                    = "${var.name_prefix}/database-url"
  description             = "PostgreSQL connection string for Prisma"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-database-url" })
}

resource "aws_secretsmanager_secret_version" "database_url" {
  secret_id     = aws_secretsmanager_secret.database_url.id
  secret_string = "postgresql://${var.db_username}:${urlencode(var.db_password)}@${var.db_endpoint}/${var.db_name}?sslmode=require"

  lifecycle {
    ignore_changes = [secret_string]
  }
}

# ─── Auth.js signing secret ───────────────────────────────────────────────────
resource "aws_secretsmanager_secret" "nextauth_secret" {
  name                    = "${var.name_prefix}/nextauth-secret"
  description             = "Auth.js JWT signing secret"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-nextauth-secret" })
}

resource "aws_secretsmanager_secret_version" "nextauth_secret" {
  secret_id     = aws_secretsmanager_secret.nextauth_secret.id
  secret_string = var.nextauth_secret

  lifecycle {
    ignore_changes = [secret_string]
  }
}

# ─── Entra ID client secret ───────────────────────────────────────────────────
resource "aws_secretsmanager_secret" "entra_client_secret" {
  name                    = "${var.name_prefix}/entra-client-secret"
  description             = "Entra ID OAuth client secret"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-entra-client-secret" })
}

resource "aws_secretsmanager_secret_version" "entra_client_secret" {
  secret_id     = aws_secretsmanager_secret.entra_client_secret.id
  secret_string = var.entra_client_secret

  lifecycle {
    ignore_changes = [secret_string]
  }
}

# ─── Credential encryption key ────────────────────────────────────────────────
resource "aws_secretsmanager_secret" "credential_encryption_key" {
  name                    = "${var.name_prefix}/credential-encryption-key"
  description             = "AES-256 key for encrypting stored credentials"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-credential-encryption-key" })
}

resource "aws_secretsmanager_secret_version" "credential_encryption_key" {
  secret_id     = aws_secretsmanager_secret.credential_encryption_key.id
  secret_string = var.credential_encryption_key

  lifecycle {
    ignore_changes = [secret_string]
  }
}

# ─── API bearer token ─────────────────────────────────────────────────────────
# Shared secret the web tier presents as `Authorization: Bearer` on every call
# to the api over the private Service Connect path; the api refuses requests
# without it (core contract: CNA_API_TOKEN on both containers). Generated here,
# never supplied by a human, never leaves Secrets Manager except as a task
# secret. Rotation = taint the random_password and roll both services.
resource "random_password" "api_token" {
  length  = 48
  special = false
}

resource "aws_secretsmanager_secret" "api_token" {
  name                    = "${var.name_prefix}/api-token"
  description             = "Bearer token the web tier uses to call the api (CNA_API_TOKEN)"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-api-token" })
}

resource "aws_secretsmanager_secret_version" "api_token" {
  secret_id     = aws_secretsmanager_secret.api_token.id
  secret_string = random_password.api_token.result
}

# ─── Docker Hub credentials (optional) ────────────────────────────────────────
resource "aws_secretsmanager_secret" "dockerhub" {
  count                   = local.dockerhub_enabled ? 1 : 0
  name                    = "${var.name_prefix}/dockerhub-credentials"
  description             = "Docker Hub credentials for private image pulls"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-dockerhub-credentials" })
}

resource "aws_secretsmanager_secret_version" "dockerhub" {
  count     = local.dockerhub_enabled ? 1 : 0
  secret_id = aws_secretsmanager_secret.dockerhub[0].id
  secret_string = jsonencode({
    username = var.dockerhub_username
    password = var.dockerhub_token
  })

  lifecycle {
    ignore_changes = [secret_string]
  }
}
