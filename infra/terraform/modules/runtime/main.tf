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

# ─── CloudFront → ALB origin-verify secret (AWS ARCH-13) ─────────────────────
# The ALB security group admits the AWS-managed CloudFront origin-facing prefix
# list, which covers EVERY CloudFront distribution in every AWS account — so it
# narrows the direct-to-ALB path without closing it. These secrets close it:
# CloudFront stamps the active one onto every origin request, and the ALB's
# HTTPS listener forwards to a target group only when it is present (see
# modules/compute, aws_lb_listener_rule.origin_verify).
#
# TWO SLOTS, BOTH ALWAYS VALID. The ALB accepts both values at all times;
# CloudFront sends the slot the root marks active. That is what makes rotation
# safe: the new value is already accepted before anything starts sending it, so
# no apply ordering between the ALB rule and the distribution can drop a
# request. Rotation needs no window and no human holding a value — bump the
# IDLE slot's rotation id, apply, flip the active slot, apply.
#
# Generated here, never typed by a human, never on a command line, never in a
# workflow input, never committed. It does land in Terraform state (as every
# generated secret does) and in Secrets Manager, which is the operator's
# read-path when a direct-to-origin request has to be reproduced by hand.
resource "random_password" "origin_verify" {
  for_each = local.origin_verify_slots

  length = var.origin_verify_secret_length
  # Alphanumeric only: an ALB http-header condition matches case-insensitively
  # and treats `*` and `?` as wildcards, so punctuation would buy nothing and a
  # wildcard character would widen what the rule accepts.
  special = false

  keepers = {
    rotation = var.origin_verify_slot_rotation_ids[each.key]
  }
}

resource "aws_secretsmanager_secret" "origin_verify" {
  for_each = local.origin_verify_slots

  name                    = "${var.name_prefix}/alb-origin-verify-${each.key}"
  description             = "Slot ${each.key} of the CloudFront-to-ALB origin-verify header secret (AWS ARCH-13)"
  kms_key_id              = var.kms_key_arn
  recovery_window_in_days = local.recovery_window

  tags = merge(var.tags, { Name = "${var.name_prefix}-alb-origin-verify-${each.key}" })
}

# No ignore_changes: regenerating a slot must reach Secrets Manager, or the
# operator's read-path would hand out a value the ALB no longer accepts. Like
# every other secret in this module it is encrypted with the platform CMK from
# modules/identity, not the AWS-managed aws/secretsmanager key (board AWS
# ARCH-05, #74). ARCH-13 was written before ARCH-05 landed and its first draft
# said the opposite; the guard in scripts/ci is what keeps the two in step.
resource "aws_secretsmanager_secret_version" "origin_verify" {
  for_each = local.origin_verify_slots

  secret_id     = aws_secretsmanager_secret.origin_verify[each.key].id
  secret_string = random_password.origin_verify[each.key].result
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
