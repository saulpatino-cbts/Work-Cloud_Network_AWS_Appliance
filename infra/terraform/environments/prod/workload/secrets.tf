# ─── Runtime secrets generated inside the deployment (board AWS R-008) ────────
# Nobody has to invent, paste or hold these three values. Each workload root
# generates its own with the hashicorp/random provider, and modules/runtime
# writes them to AWS Secrets Manager under the stack's own KMS key, where ECS
# injects them into the containers. The matching GitHub environment secrets are
# optional overrides: a non-empty CNA_POSTGRES_ADMIN_PASSWORD,
# CNA_NEXTAUTH_SECRET or CNA_CREDENTIAL_ENCRYPTION_KEY still wins, so an
# environment that was first applied with supplied values keeps them.
#
# Only externally issued secrets (the Entra client secret and the Docker Hub
# token) still come from GitHub, because AWS cannot mint them.
#
# Replacement semantics: none of these resources has a keeper, so a value is
# generated once and stays stable for the life of the state. Downstream, the RDS
# master password and the other Secrets Manager secret_strings carry
# ignore_changes, so switching an environment between a supplied and a
# generated value never rewrites those live secrets on its own. The credential
# encryption key is the exception (AWS #181): its secret follows this value, so
# a rotation is a deploy, and 210's refuse_credential_keyring_plan.py refuses
# any plan that changes it without the outgoing key in
# CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS. Unsetting a supplied
# CNA_CREDENTIAL_ENCRYPTION_KEY is such a change. Rotation remains the owner
# procedure in README "Credential rotation and BYO-AI".
#
# The BYO key encryption key (AWS #231, core #346) is generated the same way,
# only in byo-api mode, and likewise follows this value: the optional
# CNA_BYO_KEY_ENCRYPTION_KEY environment secret overrides it. It is a second,
# independent keyring: modules/runtime refuses any overlap with the credential
# keyring, and 210's apply runs the web image's --check-keyrings before either
# service rolls. README "BYO key encryption keyring" is the owner procedure.
#
# The values live in Terraform state, exactly as the supplied TF_VAR_* values
# always have. The state bucket is SSE-KMS encrypted and versioned and the saved
# plan never leaves the runner (board AWS R-010).

# RDS master password. Alphanumeric only: RDS rejects '/', '@', '"' and space in
# a master password, and the value is also embedded in the DATABASE_URL
# connection string. 32 alphanumerics are ~190 bits of entropy.
resource "random_password" "db_admin" {
  length  = 32
  special = false
}

# Auth.js signing secret: 32 random bytes, standard Base64, the same shape as
# the documented `openssl rand -base64 32`.
resource "random_bytes" "nextauth_secret" {
  length = 32
}

# AES-256-GCM key for credentials the core stores in Postgres. The core requires
# standard Base64 that decodes to exactly 32 bytes (CREDENTIAL_ENCRYPTION_KEY).
resource "random_bytes" "credential_encryption_key" {
  length = 32
}

# AES-256-GCM key for the admin-entered BYO AI keys (core #346,
# CNA_BYO_KEY_ENCRYPTION_KEY): byo-api mode only, same shape as above.
resource "random_bytes" "byo_key_encryption_key" {
  count  = local.ai_saas ? 0 : 1
  length = 32
}

locals {
  db_admin_password         = var.db_admin_password != "" ? var.db_admin_password : random_password.db_admin.result
  nextauth_secret           = var.nextauth_secret != "" ? var.nextauth_secret : random_bytes.nextauth_secret.base64
  credential_encryption_key = var.credential_encryption_key != "" ? var.credential_encryption_key : random_bytes.credential_encryption_key.base64
  # Empty in saas mode, where modules/runtime creates no BYO secret.
  byo_key_encryption_key = var.byo_key_encryption_key != "" ? var.byo_key_encryption_key : try(random_bytes.byo_key_encryption_key[0].base64, "")
}
