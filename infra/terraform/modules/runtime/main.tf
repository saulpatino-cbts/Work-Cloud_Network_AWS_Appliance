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

# The current key is managed (no ignore_changes, AWS #181): the workload root's
# value -- the CNA_CREDENTIAL_ENCRYPTION_KEY override, or the generated key when
# it is unset -- is the only source, so a rotation is a GitHub secret edit plus a
# 210 deploy, never an out-of-band put-secret-value. Overwriting a key that still
# protects stored data would make that data unreadable, so 210 runs
# scripts/ci/refuse_credential_keyring_plan.py on every workload plan: a change
# of this value must keep the outgoing key in the previous-keys list, and the
# incoming key must already be staged there by an earlier deploy.
resource "aws_secretsmanager_secret_version" "credential_encryption_key" {
  secret_id     = aws_secretsmanager_secret.credential_encryption_key.id
  secret_string = var.credential_encryption_key
}

# Retired, decrypt-only credential keys (AWS #181, CORE #165): the app reads
# CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS as a comma-separated list of Base64 32-byte
# keys. The secret always exists, even with no previous keys, so retiring the
# last key never schedules a deletion: a secret pending deletion blocks the next
# rotation from re-creating the name for the recovery window, and a task
# definition revision that still names it keeps resolving. With no previous keys
# it holds the sentinel below and the workload root injects nothing.
resource "aws_secretsmanager_secret" "credential_encryption_keys_previous" {
  name                    = "${var.name_prefix}/credential-encryption-keys-previous"
  description             = "Comma-separated retired AES-256 credential keys (decrypt-only); '${local.credential_keys_previous_none}' when there are none"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-credential-encryption-keys-previous" })
}

resource "aws_secretsmanager_secret_version" "credential_encryption_keys_previous" {
  secret_id     = aws_secretsmanager_secret.credential_encryption_keys_previous.id
  secret_string = var.credential_encryption_keys_previous == "" ? local.credential_keys_previous_none : var.credential_encryption_keys_previous

  lifecycle {
    # Repeats the workload root's check at the module boundary: a list holding
    # the current key makes the app refuse the keyring.
    precondition {
      condition     = !contains(split(",", var.credential_encryption_keys_previous), var.credential_encryption_key)
      error_message = "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS contains the current credential key. The previous-keys list holds only retired keys; see README 'Credential encryption key rotation'."
    }
  }
}

# ─── BYO key encryption keyring (AWS #231, core #346) ─────────────────────────
# The BYO AI API keys a user enters on the AI Engine page are encrypted under a
# keyring of their own, independent of the cloud credential keyring above: the
# api reads the BYO keys but must never hold the cloud ring (core #346). The
# secrets exist in every AI mode, like the previous-keys list above: a
# byo-api -> saas change must not delete (or, in prod, lock for the 30-day
# recovery window) the key that still protects BYO rows in RDS, and switching
# back must find it unchanged. Only byo-api injects them, and only byo-api
# grants the ECS roles read access (modules/identity). The current key is
# managed exactly like the credential key: the workload root's value -- the
# CNA_BYO_KEY_ENCRYPTION_KEY override, or the generated key when it is unset --
# is the only source. A rotation stages the incoming key in the previous list
# first, and the web image's `--check-keyrings` job
# (scripts/ci/run_ecs_keyring_check.sh, run by the compute module before
# either service rolls) refuses a ring it cannot load.
resource "aws_secretsmanager_secret" "byo_key_encryption_key" {
  name                    = "${var.name_prefix}/byo-key-encryption-key"
  description             = "AES-256 key for encrypting the BYO AI API keys (injected in byo-api only)"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-byo-key-encryption-key" })
}

resource "aws_secretsmanager_secret_version" "byo_key_encryption_key" {
  secret_id     = aws_secretsmanager_secret.byo_key_encryption_key.id
  secret_string = var.byo_key_encryption_key

  lifecycle {
    # Repeats the workload root's checks at the module boundary, and the web
    # image's `--check-keyrings` rule: a key in both rings would let a holder of
    # one ring read data the other protects. Values are never printed.
    precondition {
      condition     = var.byo_key_encryption_key != ""
      error_message = "byo_key_encryption_key is empty; the workload root generates one when CNA_BYO_KEY_ENCRYPTION_KEY is unset."
    }
    precondition {
      condition = length(setintersection(
        toset(concat([var.byo_key_encryption_key], compact(split(",", var.byo_key_encryption_keys_previous)))),
        toset(concat([local.credential_encryption_key_canonical], compact(split(",", var.credential_encryption_keys_previous)))),
      )) == 0
      error_message = "Cloud and BYO keyrings must not overlap: a key in CNA_BYO_KEY_ENCRYPTION_KEY or CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS is also in the credential keyring. Generate a fresh BYO key; see README 'BYO key encryption keyring'."
    }
  }
}

# Retired, decrypt-only BYO keys. Always present (the sentinel when empty) for
# the same reason as the credential list above.
resource "aws_secretsmanager_secret" "byo_key_encryption_keys_previous" {
  name                    = "${var.name_prefix}/byo-key-encryption-keys-previous"
  description             = "Comma-separated retired AES-256 BYO keys (decrypt-only); '${local.credential_keys_previous_none}' when there are none"
  recovery_window_in_days = local.recovery_window
  kms_key_id              = var.kms_key_arn

  tags = merge(var.tags, { Name = "${var.name_prefix}-byo-key-encryption-keys-previous" })
}

resource "aws_secretsmanager_secret_version" "byo_key_encryption_keys_previous" {
  secret_id     = aws_secretsmanager_secret.byo_key_encryption_keys_previous.id
  secret_string = var.byo_key_encryption_keys_previous == "" ? local.credential_keys_previous_none : var.byo_key_encryption_keys_previous

  lifecycle {
    precondition {
      condition     = !contains(split(",", var.byo_key_encryption_keys_previous), var.byo_key_encryption_key)
      error_message = "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS contains the current BYO key. The previous-keys list holds only retired keys; see README 'BYO key encryption keyring'."
    }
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
