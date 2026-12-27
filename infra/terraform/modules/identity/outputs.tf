output "kms_key_arn" {
  description = "ARN of the customer-managed KMS key (consumed by storage, database, observability for encryption)."
  value       = aws_kms_key.this.arn
}

output "kms_key_id" {
  description = "Key ID of the customer-managed KMS key."
  value       = aws_kms_key.this.key_id
}

output "kms_key_alias" {
  description = "Alias name of the customer-managed KMS key."
  value       = aws_kms_alias.this.name
}

output "task_execution_role_arn" {
  description = "ARN of the ECS task execution role (image pull, log write, secret fetch). Passed to the compute module."
  value       = aws_iam_role.ecs_task_execution.arn
  depends_on = [
    aws_iam_role_policy.ecs_task_execution_pull,
    aws_iam_role_policy.ecs_task_execution_secrets,
  ]
}

output "task_execution_role_name" {
  description = "Name of the ECS task execution role."
  value       = aws_iam_role.ecs_task_execution.name
}

output "task_role_arn" {
  description = "ARN of the original ECS task role (web and non-discovery tasks)."
  value       = aws_iam_role.ecs_task.arn
}

output "api_task_execution_role_arn" {
  description = "ARN of the api tier's ECS task execution role (AWS #231): the shared role's pull and log grants, every container secret but the cloud credential keyring. Passed to the compute module."
  value       = aws_iam_role.ecs_api_task_execution.arn
  depends_on = [
    aws_iam_role_policy.ecs_api_task_execution_pull,
    aws_iam_role_policy.ecs_api_task_execution_secrets,
  ]
}

output "api_task_role_arn" {
  description = "Stable API task role ARN for client scanner trust policies."
  value       = aws_iam_role.ecs_api_task.arn
  depends_on = [
    aws_iam_role_policy.ecs_api_task_app,
    aws_iam_role_policy.ecs_api_task_bedrock,
    aws_iam_role_policy.ecs_api_task_xray,
    aws_iam_role_policy.ecs_api_task_discovery,
  ]
}

output "task_role_name" {
  description = "Name of the ECS task role."
  value       = aws_iam_role.ecs_task.name
}

output "github_deploy_role_arn" {
  description = "ARN of the GitHub Actions OIDC deploy role."
  value       = aws_iam_role.github_deploy.arn
}

output "permissions_boundary_arn" {
  description = "ARN of the deploy-role permissions boundary every IAM role in this stack must carry (board AWS ARCH-10). Created by scripts/Initialize-CnaAwsGitHubSecrets.ps1, never by Terraform."
  value       = local.permissions_boundary_arn
}
