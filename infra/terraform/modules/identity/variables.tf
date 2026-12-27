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

  # AWS #200: DeploymentBuckets grants s3:* on <name_prefix>-artifacts-* and
  # -logs-*, and 330 sweeps every version from those and -static-*. A backend
  # named inside any of them, or whose name is a prefix of one, is refused.
  validation {
    condition = alltrue([
      for family in ["artifacts", "logs", "static"] :
      !startswith(var.tfstate_bucket_name, "${var.name_prefix}-${family}-") && !startswith("${var.name_prefix}-${family}-", var.tfstate_bucket_name)
    ])
    error_message = "tfstate_bucket_name must not start with, or be a prefix of, <name_prefix>-artifacts-, -logs- or -static-: those application-bucket families are swept by 330 (and artifacts/logs carry s3:*)."
  }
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

# AWS #231 (core #346). Plan-time mode, like attach_task_bedrock_policy above.
variable "byo_keyring_enabled" {
  description = "Let the api ECS roles read the BYO key encryption keyring secrets (the web roles always may: the keyring gates run on them in every AI mode). The workload root sets this from ai_mode (true only for byo-api)."
  type        = bool
  default     = false
  nullable    = false
}

variable "enable_xray" {
  description = "Attach X-Ray write permissions to the ECS task role. Mirrors Azure Application Insights auto-instrumentation."
  type        = bool
  default     = true
}

variable "route53_zone_id" {
  description = "Optional (AWS #51). The Route 53 hosted zone the security module writes ACM's validation CNAME into. When set, deploy_write gains route53:ChangeResourceRecordSets on that zone only, for _*.<custom_domain_name> CNAMEs; when null (the default) the deploy role holds no Route 53 write at all. Pass the workload root's route53_zone_id."
  type        = string
  default     = null

  validation {
    condition     = var.route53_zone_id == null || can(regex("^[A-Z0-9]{1,32}$", var.route53_zone_id))
    error_message = "route53_zone_id must be a bare hosted zone ID such as Z0123456789ABCDEFGHIJ, without the /hostedzone/ prefix."
  }
}

variable "custom_domain_name" {
  description = "The CloudFront custom domain (AWS #51). Read only when route53_zone_id is set, to confine the validation-record grant to _*.<custom_domain_name>. Pass the workload root's custom_domain_name."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.route53_zone_id == null || var.custom_domain_name != ""
    error_message = "custom_domain_name is required when route53_zone_id is set: without it the Route 53 grant could not be confined to the certificate's validation record."
  }
}
variable "aws_discovery_vendor_hosted" {
  description = "Deny keyless AWS discovery into the hosting organization. Only enable for vendor hosting in an organization separate from every assessed customer."
  type        = bool
  default     = false
  nullable    = false
}

variable "aws_discovery_role_name" {
  description = "Exact root-path role name for keyless AWS discovery. Keep in sync with the bootstrap boundary and the customer setup script."
  type        = string
  default     = "CNA-Assessment-Scanner"
  nullable    = false

  validation {
    condition     = var.aws_discovery_role_name == "CNA-Assessment-Scanner"
    error_message = "Keyless AWS discovery requires the root-path CNA-Assessment-Scanner role."
  }
}

variable "image_repository" {
  description = "The core's catalog v2 vendor ECR repository (<12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>) the images are pulled from by digest, or \"\" for Docker Hub (AWS #174). Set by 210 from VENDOR_ECR_REPOSITORY, or from the release record on a rollback."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.image_repository == "" || can(regex("^[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com/[a-z0-9._/-]+$", var.image_repository))
    error_message = "image_repository must be \"\" (Docker Hub) or an ECR repository URL: <12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>."
  }
}

variable "vendor_image_repository" {
  description = "The vendor ECR repository CI verifies images in before a deploy (<12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>), or \"\" when none is configured (AWS #174). Scopes the deploy role's ECR read. Set by every workload plan from the VENDOR_ECR_REPOSITORY variable, not from the release record, so a Docker Hub rollback or fallback run does not withdraw the read the next ECR deploy's verification needs."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition     = var.vendor_image_repository == "" || can(regex("^[0-9]{12}\\.dkr\\.ecr\\.[a-z0-9-]+\\.amazonaws\\.com/[a-z0-9._/-]+$", var.vendor_image_repository))
    error_message = "vendor_image_repository must be \"\" (none) or an ECR repository URL: <12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>."
  }
}
