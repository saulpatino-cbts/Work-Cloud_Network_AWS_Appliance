variable "name_prefix" {
  description = "Normalized name prefix for identity resources (e.g. cna-dev-use1)"
  type        = string
}

variable "tags" {
  description = "Tags applied to identity resources"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "environment" {
  description = "Deployment environment (dev or prod)"
  type        = string

  validation {
    condition     = contains(["dev", "prod"], var.environment)
    error_message = "environment must be dev or prod."
  }
}

variable "project_name" {
  description = "Project name used for tag-scoped deploy permissions (matches the Project default tag)"
  type        = string
}

variable "kms_deletion_window_days" {
  description = "Waiting period, in days, before the customer-managed KMS key is deleted after destroy (7-30)."
  type        = number
  default     = 30

  validation {
    condition     = var.kms_deletion_window_days >= 7 && var.kms_deletion_window_days <= 30
    error_message = "kms_deletion_window_days must be between 7 and 30."
  }
}

variable "github_owner" {
  description = "GitHub organization or user that owns the repository allowed to assume the deploy role via OIDC."
  type        = string
}

variable "github_repository" {
  description = "GitHub repository name (without owner) allowed to assume the deploy role via OIDC."
  type        = string
}

variable "tfstate_bucket_name" {
  description = "Exact S3 bucket name used by this environment's Terraform backend."
  type        = string
}

variable "tfstate_lock_table_name" {
  description = "Exact DynamoDB lock table name used by this environment's Terraform backend."
  type        = string
}

variable "task_bedrock_policy_json" {
  description = "Optional IAM policy JSON (produced by the ai module) granting the ECS task role Bedrock InvokeModel access. Required when attach_task_bedrock_policy is true."
  type        = string
  default     = null

  validation {
    condition     = !var.attach_task_bedrock_policy || var.task_bedrock_policy_json != null
    error_message = "task_bedrock_policy_json must be set when attach_task_bedrock_policy is true."
  }
}

# AWS #58. The attachment is counted on this plan-time boolean, not on the
# policy JSON being non-null: the JSON names the application inference
# profile's generated ARN, which is unknown until apply, and an unknown count
# fails the plan.
variable "attach_task_bedrock_policy" {
  description = "Attach task_bedrock_policy_json to the ECS task role. The workload root sets this from ai_mode (true only for saas)."
  type        = bool
  default     = false
  nullable    = false
}

variable "enable_xray" {
  description = "Attach X-Ray write permissions to the ECS task role. Mirrors Azure Application Insights auto-instrumentation."
  type        = bool
  default     = true
}
