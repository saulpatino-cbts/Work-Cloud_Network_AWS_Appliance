output "ecs_cluster_name" {
  description = "ECS cluster name."
  value       = module.compute.cluster_name
}

output "alb_dns_name" {
  description = "ALB DNS name."
  value       = module.compute.alb_dns_name
}

output "cloudfront_domain_name" {
  description = "CloudFront distribution domain name."
  value       = module.security.cloudfront_domain_name
}

output "cloudfront_distribution_id" {
  description = "CloudFront distribution ID."
  value       = module.security.cloudfront_distribution_id
}

output "kms_key_arn" {
  description = "Customer-managed KMS key ARN."
  value       = module.identity.kms_key_arn
}

output "task_role_arn" {
  description = "Original ECS task role ARN (web and non-discovery tasks)."
  value       = module.identity.task_role_arn
}

output "api_task_role_arn" {
  description = "API task role ARN to give the customer for keyless AWS scanner trust."
  value       = module.identity.api_task_role_arn
}

output "github_deploy_role_arn" {
  description = "GitHub Actions OIDC deploy role ARN."
  value       = module.identity.github_deploy_role_arn
}

output "db_address" {
  description = "RDS instance hostname."
  value       = module.database.address
}

output "db_name" {
  description = "Initial database name."
  value       = module.database.db_name
}

output "artifacts_bucket" {
  description = "Artifacts S3 bucket name."
  value       = module.storage.artifacts_bucket_id
}

output "ai_mode" {
  description = "AI provisioning mode this workload was applied with (saas | byo-api). Recorded in the deployment manifest so image updates preserve it."
  value       = var.ai_mode
}

output "bedrock_processing_scope" {
  description = "Where SaaS Bedrock requests can be processed: regional, geography or global (AWS #177). null in byo-api, which provisions no cloud AI."
  value       = one(module.ai[*].processing_scope)
}

output "logs_bucket" {
  description = "Edge access-log S3 bucket name (CloudFront standard logging v2). Emptied by 330 before destroy."
  value       = module.storage.logs_bucket_id
}

output "waf_log_group_name" {
  description = "WAF web-ACL CloudWatch log group (us-east-1), or null when edge logging is disabled."
  value       = module.security.waf_log_group_name
}

# AWS ARCH-13. Names and the active slot only — never the values. An operator
# who has to reproduce an origin request by hand reads the active slot's secret
# from Secrets Manager with their own credentials; nothing in this repository
# or in a workflow log ever prints it.
output "alb_origin_verify_header_name" {
  description = "Header CloudFront stamps on origin requests and the ALB requires."
  value       = var.alb_origin_verify_header_name
}

output "alb_origin_verify_active_slot" {
  description = "Origin-verify slot the distribution is currently sending (\"a\" or \"b\"). Both slots are accepted at the ALB."
  value       = var.alb_origin_verify_active_slot
}

output "alb_origin_verify_secret_names" {
  description = "Secrets Manager secret name per origin-verify slot. The value lives there, not here."
  value       = module.runtime.origin_verify_secret_names
}

# AWS #156. Consumed by 210's "Verify Service Connect TLS on the live services"
# step; see modules/compute/outputs.tf.
output "service_connect_tls" {
  description = "Expected live Service Connect TLS (enabled flag, issuer CA ARN, services to read)."
  value       = module.compute.service_connect_tls
}

# AWS #180: the web target group's name depends on web_tls_mode (`-web` or
# `-tls`), so 210's target-health gate reads the ARN from here and never
# reconstructs the name.
output "web_target_group_arn" {
  description = "Web target group ARN (its name depends on web_tls_mode)."
  value       = module.compute.web_target_group_arn
}

# AWS #181. Secrets Manager version IDs (not values) of the current credential
# key and the retired-keys list. CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION
# must equal this before a deploy may drop a previous key.
output "credential_keyring_version" {
  description = "Current credential keyring version: <current key version id>+<previous keys version id>."
  value       = module.runtime.credential_keyring_version
}

output "credential_encryption_key_secret_name" {
  description = "Secrets Manager name of the current credential encryption key."
  value       = module.runtime.credential_encryption_key_secret_name
}

output "credential_encryption_keys_previous_secret_name" {
  description = "Secrets Manager name of the retired (decrypt-only) credential keys list."
  value       = module.runtime.credential_encryption_keys_previous_secret_name
}

# AWS #231. Version IDs and names only, never values, of the BYO keyring.
# The secrets exist in every AI mode; only byo-api injects them.
output "byo_keyring_version" {
  description = "Current BYO keyring version: <current key version id>+<previous keys version id>. Present in every AI mode; injected only in byo-api."
  value       = module.runtime.byo_keyring_version
}

output "byo_key_encryption_key_secret_name" {
  description = "Secrets Manager name of the current BYO key encryption key. Present in every AI mode; injected only in byo-api."
  value       = module.runtime.byo_key_encryption_key_secret_name
}

output "byo_key_encryption_keys_previous_secret_name" {
  description = "Secrets Manager name of the retired (decrypt-only) BYO keys list. Present in every AI mode; injected only in byo-api."
  value       = module.runtime.byo_key_encryption_keys_previous_secret_name
}

# The one-off re-encryption task (README 'Credential encryption key rotation')
# runs on this service's task definition and network configuration.
output "web_service_name" {
  description = "Web ECS service name."
  value       = module.compute.web_service_name
}
