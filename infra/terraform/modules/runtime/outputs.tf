output "database_url_secret_arn" {
  description = "ARN of the DATABASE_URL secret."
  value       = aws_secretsmanager_secret.database_url.arn
}

output "database_url_secret_name" {
  description = "Name of the DATABASE_URL secret."
  value       = aws_secretsmanager_secret.database_url.name
}

output "nextauth_secret_arn" {
  description = "ARN of the Auth.js signing-secret secret."
  value       = aws_secretsmanager_secret.nextauth_secret.arn
}

output "nextauth_secret_name" {
  description = "Name of the Auth.js signing-secret secret."
  value       = aws_secretsmanager_secret.nextauth_secret.name
}

output "entra_client_secret_arn" {
  description = "ARN of the Entra ID client-secret secret."
  value       = aws_secretsmanager_secret.entra_client_secret.arn
}

output "entra_client_secret_name" {
  description = "Name of the Entra ID client-secret secret."
  value       = aws_secretsmanager_secret.entra_client_secret.name
}

output "credential_encryption_key_secret_arn" {
  description = "ARN of the credential-encryption-key secret."
  value       = aws_secretsmanager_secret.credential_encryption_key.arn
}

output "credential_encryption_key_secret_name" {
  description = "Name of the credential-encryption-key secret."
  value       = aws_secretsmanager_secret.credential_encryption_key.name
}

output "credential_encryption_keys_previous_secret_arn" {
  description = "ARN of the retired (decrypt-only) credential keys secret (AWS #181)."
  value       = aws_secretsmanager_secret.credential_encryption_keys_previous.arn
}

output "credential_encryption_keys_previous_secret_name" {
  description = "Name of the retired (decrypt-only) credential keys secret (AWS #181)."
  value       = aws_secretsmanager_secret.credential_encryption_keys_previous.name
}

# Version IDs, never values. The keyring version is what an operator confirms
# in CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION before a deploy may drop a
# previous key; scripts/ci/refuse_credential_keyring_plan.py builds the same
# string from the plan.
output "credential_keyring_version" {
  description = "Secrets Manager version IDs of the current key and the previous keys, as <current>+<previous> (identifiers, not values)."
  value       = "${aws_secretsmanager_secret_version.credential_encryption_key.version_id}+${aws_secretsmanager_secret_version.credential_encryption_keys_previous.version_id}"
}

# BYO keyring (AWS #231). Exists in every AI mode; only byo-api injects it.
output "byo_key_encryption_key_secret_arn" {
  description = "ARN of the BYO key encryption key secret."
  value       = aws_secretsmanager_secret.byo_key_encryption_key.arn
}

output "byo_key_encryption_key_secret_name" {
  description = "Name of the BYO key encryption key secret."
  value       = aws_secretsmanager_secret.byo_key_encryption_key.name
}

output "byo_key_encryption_keys_previous_secret_arn" {
  description = "ARN of the retired (decrypt-only) BYO keys secret."
  value       = aws_secretsmanager_secret.byo_key_encryption_keys_previous.arn
}

output "byo_key_encryption_keys_previous_secret_name" {
  description = "Name of the retired (decrypt-only) BYO keys secret."
  value       = aws_secretsmanager_secret.byo_key_encryption_keys_previous.name
}

output "byo_keyring_version" {
  description = "Secrets Manager version IDs of the current and previous BYO keys, as <current>+<previous> (identifiers, not values)."
  value       = "${aws_secretsmanager_secret_version.byo_key_encryption_key.version_id}+${aws_secretsmanager_secret_version.byo_key_encryption_keys_previous.version_id}"
}

# Version-pinned ECS `valueFrom` references for both keyrings (AWS #231):
# <secret ARN>:<json-key>:<version-stage>:<version-id> with the version ID
# set. A task definition that names one of these keeps resolving the exact
# version the 210 keyring gate checked, even after a later apply moves
# AWSCURRENT, so a refused release, a scale-out or a task replacement never
# loads an unchecked or mixed current/previous pair. A key change therefore
# registers new task definition revisions.
output "keyring_secret_value_from" {
  description = "Version-pinned ECS secret references, keyed by container variable name, for both keyrings (identifiers, not values)."
  value = {
    CREDENTIAL_ENCRYPTION_KEY            = "${aws_secretsmanager_secret.credential_encryption_key.arn}:::${aws_secretsmanager_secret_version.credential_encryption_key.version_id}"
    CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS  = "${aws_secretsmanager_secret.credential_encryption_keys_previous.arn}:::${aws_secretsmanager_secret_version.credential_encryption_keys_previous.version_id}"
    CNA_BYO_KEY_ENCRYPTION_KEY           = "${aws_secretsmanager_secret.byo_key_encryption_key.arn}:::${aws_secretsmanager_secret_version.byo_key_encryption_key.version_id}"
    CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS = "${aws_secretsmanager_secret.byo_key_encryption_keys_previous.arn}:::${aws_secretsmanager_secret_version.byo_key_encryption_keys_previous.version_id}"
  }
}

output "api_token_secret_arn" {
  description = "ARN of the api bearer-token secret (CNA_API_TOKEN for the api and web containers)."
  value       = aws_secretsmanager_secret.api_token.arn
}

output "api_token_secret_name" {
  description = "Name of the api bearer-token secret."
  value       = aws_secretsmanager_secret.api_token.name
}

output "dockerhub_secret_arn" {
  description = "ARN of the Docker Hub credentials secret, or null when Docker Hub is not configured."
  value       = one(aws_secretsmanager_secret.dockerhub[*].arn)
}

output "dockerhub_secret_name" {
  description = "Name of the Docker Hub credentials secret, or null when Docker Hub is not configured."
  value       = one(aws_secretsmanager_secret.dockerhub[*].name)
}

# ─── CloudFront → ALB origin-verify secret (AWS ARCH-13) ──────────────────────
output "origin_verify_secret_values" {
  description = "Generated origin-verify secret per slot. Sensitive: the root hands the ACTIVE slot to the CloudFront origin and every slot to the ALB listener rule."
  value       = { for slot, password in random_password.origin_verify : slot => password.result }
  sensitive   = true
}

output "origin_verify_accepted_values" {
  description = "Every origin-verify value the ALB must accept — both slots, always. Sensitive."
  value       = [for slot in sort(tolist(local.origin_verify_slots)) : random_password.origin_verify[slot].result]
  sensitive   = true
}

output "origin_verify_secret_arns" {
  description = "Secrets Manager ARN per origin-verify slot. Not sensitive: an ARN is a name, not a value."
  value       = { for slot, secret in aws_secretsmanager_secret.origin_verify : slot => secret.arn }
}

output "origin_verify_secret_names" {
  description = "Secrets Manager name per origin-verify slot, for the operator read-path described in README."
  value       = { for slot, secret in aws_secretsmanager_secret.origin_verify : slot => secret.name }
}

output "migration_secret_versions" {
  description = "Managed version IDs the migrator must wait for before the ECS task reads DATABASE_URL and the optional pull credentials."
  value = {
    database_url = aws_secretsmanager_secret_version.database_url.version_id
    dockerhub    = one(aws_secretsmanager_secret_version.dockerhub[*].version_id)
  }
}
