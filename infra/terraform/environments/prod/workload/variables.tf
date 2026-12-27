variable "project_name" {
  description = "Project name used in resource naming (mirrors Azure's var.project_name)"
  type        = string
  default     = "cna"
}

variable "environment" {
  description = "Deployment environment (dev or prod)"
  type        = string
  default     = "prod"
}

variable "region" {
  description = "AWS region for the CNA Platform deployment, e.g. us-east-1 or eu-west-1. You must set this; there is no default so no region is ever assumed for you. See the AWS Regions list: https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html"
  type        = string

  validation {
    condition     = length(trimspace(var.region)) > 0
    error_message = "Set region to your chosen AWS region (for example us-east-1). It has no default on purpose."
  }
}

variable "region_short" {
  description = "Short code for your region, used in resource naming so names stay readable and unique (mirrors Azure's var.region_short), e.g. use1 for us-east-1. You choose it; there is no default."
  type        = string

  validation {
    condition     = can(regex("^[a-z0-9]{2,8}$", var.region_short))
    error_message = "Set region_short to a short lowercase code (2-8 letters/digits), for example use1 for us-east-1."
  }
}

# ─── GitHub ───────────────────────────────────────────────────────────────────
variable "github_owner" {
  description = "GitHub organization/owner for the github provider and the OIDC deploy role."
  type        = string
}

variable "github_repository" {
  description = "GitHub repository name (without owner) for the OIDC deploy role trust policy."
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

variable "github_token" {
  description = "GitHub token for the github provider."
  type        = string
  sensitive   = true
  default     = ""
}

# ─── Platform networking (consumed from the platform state) ───────────────────
variable "vpc_id" {
  description = "VPC ID from the platform environment."
  type        = string
}

variable "public_subnet_ids" {
  description = "Public subnet IDs from the platform environment (for the ALB)."
  type        = list(string)
  nullable    = false
}

variable "app_subnet_ids" {
  description = "Application subnet IDs from the platform environment (for the ECS tasks)."
  type        = list(string)
  nullable    = false
}

variable "database_subnet_ids" {
  description = "Database subnet IDs from the platform environment (for the RDS subnet group)."
  type        = list(string)
  nullable    = false
}

variable "alb_security_group_id" {
  description = "ALB security group ID from the platform environment."
  type        = string
}

variable "app_security_group_id" {
  description = "Application security group ID from the platform environment."
  type        = string
}

variable "database_security_group_id" {
  description = "Database security group ID from the platform environment."
  type        = string
}

# ─── Container images ─────────────────────────────────────────────────────────
# Pinned references validated by the deploy workflow (230 · Image Update or the
# core's latest-build.json) and passed with -var. No default: a placeholder
# would plan cleanly and fail at pull time.
variable "api_image" {
  description = "Container image for CNA API, pinned: docker.io/<namespace>/cna:api-sha-<7>@sha256:<digest>"
  type        = string
}

variable "web_image" {
  description = "Container image for CNA Web, pinned: docker.io/<namespace>/cna:web-sha-<7>@sha256:<digest>"
  type        = string
}

variable "migrator_image" {
  description = "Digest-pinned Core migrator image for the same build as web_image. The compute precondition requires it except on destroy plans."
  type        = string
  default     = null
}

variable "migration_run_id" {
  description = "GitHub run ID that creates the migration attempt in 210; use the catalog workflow_run_id for drift and omit for destroy."
  type        = string
  default     = null
}

# ─── Database ─────────────────────────────────────────────────────────────────
variable "db_admin_username" {
  description = "RDS master username."
  type        = string
  default     = "cnaadmin"
}

variable "db_admin_password" {
  description = "Optional RDS master password override. Empty (the default) uses the password generated in secrets.tf, so no person handles it (board AWS R-008)."
  type        = string
  sensitive   = true
  default     = ""

  validation {
    condition     = var.db_admin_password == "" || (length(var.db_admin_password) >= 8 && !can(regex("placeholder|change[-_]me|replace[-_]me|^your-secret$", lower(var.db_admin_password))))
    error_message = "db_admin_password, when supplied, must be at least 8 characters and not a placeholder. Leave it empty to use the generated password."
  }
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.small"
}

variable "db_allocated_storage_gb" {
  description = "RDS initial allocated storage in GB."
  type        = number
  default     = 20
}

variable "postgres_major_version" {
  description = "PostgreSQL major version (e.g. \"16\")."
  type        = string
  default     = "16"
}

variable "db_multi_az" {
  description = "Enable Multi-AZ for RDS. Disabled in dev, enabled in prod."
  type        = bool
  default     = true
}

variable "db_backup_retention_days" {
  description = "RDS automated backup retention in days."
  type        = number
  default     = 7
}

variable "db_deletion_protection" {
  description = "Prevent accidental RDS deletion. Disabled in dev, enabled in prod."
  type        = bool
  default     = true
}

variable "db_skip_final_snapshot" {
  description = "Skip the final RDS snapshot on destroy. True in dev, false in prod."
  type        = bool
  default     = false
}

# ─── Secrets (Secrets Manager) ────────────────────────────────────────────────
variable "db_performance_insights_enabled" {
  description = "Enable RDS Performance Insights on the PostgreSQL instance (encrypted with the platform KMS key, 7-day free retention)."
  type        = bool
  default     = true
}

variable "db_monitoring_interval" {
  description = "RDS enhanced-monitoring interval in seconds; 0 disables it (and its monitoring role)."
  type        = number
  default     = 60
}

variable "db_iam_authentication_enabled" {
  description = "Allow IAM-token authentication to PostgreSQL alongside the password. Off: the application uses DATABASE_URL."
  type        = bool
  default     = false
}

variable "enable_edge_logging" {
  description = "CloudFront access logs (standard logging v2, without the path, query, Referer or cookie fields) to the edge log bucket and WAF web-ACL logs to CloudWatch (us-east-1). The WAF log group keeps log_retention_days; the edge log bucket keeps edge_access_log_retention_days. WAF records of client portal requests (/api/portal/<token>) are dropped (AWS #167)."
  type        = bool
  default     = true
}

variable "edge_access_log_retention_days" {
  description = "Days before CloudFront standard access logs in the edge log bucket expire. Short, and separate from log_retention_days, because a CloudFront log line records the request path and the client portal link GET /api/portal/<token> carries a bearer token in it (AWS #167). Whole days, 1 to 30; the storage module enforces the range."
  type        = number
  default     = 7
  nullable    = false
}

variable "nextauth_secret" {
  description = "Optional Auth.js JWT signing secret override. Empty (the default) uses the value generated in secrets.tf (board AWS R-008)."
  type        = string
  sensitive   = true
  default     = ""

  validation {
    condition     = var.nextauth_secret == "" || (length(var.nextauth_secret) >= 32 && !can(regex("placeholder|change[-_]me|replace[-_]me|^your-secret$", lower(var.nextauth_secret))))
    error_message = "nextauth_secret, when supplied, must be at least 32 characters and not a placeholder. Leave it empty to use the generated secret."
  }
}

variable "entra_client_secret" {
  description = "Entra ID OAuth client secret."
  type        = string
  sensitive   = true
}

variable "credential_encryption_key" {
  description = "Optional override for the canonical Base64-encoded AES-256 key that encrypts stored credentials. Empty (the default) uses the key generated in secrets.tf (board AWS R-008)."
  type        = string
  sensitive   = true
  default     = ""

  # Standard Base64 of exactly 32 bytes is 43 characters plus one '=' pad.
  validation {
    condition     = var.credential_encryption_key == "" || (can(regex("^[A-Za-z0-9+/]{43}=$", var.credential_encryption_key)) && !can(regex("placeholder|change[-_]me|replace[-_]me|^your-secret$", lower(var.credential_encryption_key))))
    error_message = "credential_encryption_key, when supplied, must be standard Base64 of exactly 32 bytes and not a placeholder. Leave it empty to use the generated key."
  }
}

variable "credential_encryption_keys_previous" {
  description = "Retired, decrypt-only credential keys (AWS #181, CORE #165): comma-separated canonical standard Base64 of exactly 32 bytes each, no spaces. Empty (the default) means none. Set from the optional CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS environment secret; see README 'Credential encryption key rotation'."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false

  # Canonical: 42 free characters, then one whose two low bits are zero (the
  # unused padding bits of a 32-byte value), then the single '=' pad. A
  # non-canonical spelling decodes to the same bytes, so it would be a second
  # name for one key that duplicate detection cannot see.
  validation {
    condition     = var.credential_encryption_keys_previous == "" || alltrue([for k in split(",", var.credential_encryption_keys_previous) : can(regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$", k))])
    error_message = "credential_encryption_keys_previous must be empty or a comma-separated list (no spaces, no empty entries) of canonical standard Base64 keys of exactly 32 bytes each."
  }

  validation {
    condition     = length(distinct(split(",", var.credential_encryption_keys_previous))) == length(split(",", var.credential_encryption_keys_previous))
    error_message = "credential_encryption_keys_previous lists the same key more than once."
  }

  # The generated current key is checked by modules/runtime's precondition;
  # this catches the supplied one before any plan work.
  validation {
    condition     = var.credential_encryption_key == "" || !contains(split(",", var.credential_encryption_keys_previous), var.credential_encryption_key)
    error_message = "credential_encryption_keys_previous contains the current credential key (credential_encryption_key). The list holds only retired keys."
  }
}

variable "byo_key_encryption_key" {
  description = "Optional override for the canonical Base64-encoded AES-256 key that encrypts the admin-entered BYO AI keys (core #346, CNA_BYO_KEY_ENCRYPTION_KEY). Used only in byo-api mode. Empty (the default) uses the key generated in secrets.tf. Must not be any key of the credential keyring."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false

  validation {
    condition     = var.byo_key_encryption_key == "" || (can(regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$", var.byo_key_encryption_key)) && !can(regex("placeholder|change[-_]me|replace[-_]me|^your-secret$", lower(var.byo_key_encryption_key))))
    error_message = "byo_key_encryption_key, when supplied, must be canonical standard Base64 of exactly 32 bytes (the core rejects any other spelling) and not a placeholder. Leave it empty to use the generated key."
  }

  # Core #346: the two keyrings are disjoint. Compares the supplied values only
  # (modules/runtime's precondition covers generated keys); never prints one.
  # The cloud current key may be a legacy noncanonical spelling of the same 32
  # bytes, so it is compared in canonical form (last character's two unused
  # low bits cleared); every BYO key and previous-list entry is canonical.
  validation {
    condition     = var.byo_key_encryption_key == "" || !contains(concat(compact([try(format("%s%s=", substr(var.credential_encryption_key, 0, 42), split("", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")[floor(index(split("", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"), substr(var.credential_encryption_key, 42, 1)) / 4) * 4]), var.credential_encryption_key)]), compact(split(",", var.credential_encryption_keys_previous))), var.byo_key_encryption_key)
    error_message = "Cloud and BYO keyrings must not overlap: byo_key_encryption_key repeats a credential keyring key."
  }
}

variable "byo_key_encryption_keys_previous" {
  description = "Retired, decrypt-only BYO key encryption keys (core #346, CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS): comma-separated canonical standard Base64 of exactly 32 bytes each, no spaces. Empty (the default) means none. Used only in byo-api mode; set from the optional CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS environment secret."
  type        = string
  sensitive   = true
  default     = ""
  nullable    = false

  validation {
    condition     = var.byo_key_encryption_keys_previous == "" || alltrue([for k in split(",", var.byo_key_encryption_keys_previous) : can(regex("^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$", k))])
    error_message = "byo_key_encryption_keys_previous must be empty or a comma-separated list (no spaces, no empty entries) of canonical standard Base64 keys of exactly 32 bytes each."
  }

  validation {
    condition     = length(distinct(split(",", var.byo_key_encryption_keys_previous))) == length(split(",", var.byo_key_encryption_keys_previous))
    error_message = "byo_key_encryption_keys_previous lists the same key more than once."
  }

  validation {
    condition     = var.byo_key_encryption_key == "" || !contains(split(",", var.byo_key_encryption_keys_previous), var.byo_key_encryption_key)
    error_message = "byo_key_encryption_keys_previous contains the current BYO key (byo_key_encryption_key). The list holds only retired keys."
  }

  validation {
    condition = length(setintersection(
      toset(compact(split(",", var.byo_key_encryption_keys_previous))),
      toset(concat(compact([try(format("%s%s=", substr(var.credential_encryption_key, 0, 42), split("", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")[floor(index(split("", "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"), substr(var.credential_encryption_key, 42, 1)) / 4) * 4]), var.credential_encryption_key)]), compact(split(",", var.credential_encryption_keys_previous)))),
    )) == 0
    error_message = "Cloud and BYO keyrings must not overlap: byo_key_encryption_keys_previous repeats a credential keyring key."
  }
}

variable "dockerhub_username" {
  description = "Docker Hub username for private image pulls. Empty disables the Docker Hub secret."
  type        = string
  default     = ""
}

variable "dockerhub_token" {
  description = "Docker Hub access token."
  type        = string
  sensitive   = true
  default     = ""
}

# ─── Application configuration (plain env) ────────────────────────────────────
variable "nextauth_url" {
  description = "Canonical URL for Auth.js callbacks (typically the CloudFront domain)."
  type        = string
  default     = ""
}

variable "entra_tenant_id" {
  description = "Entra ID tenant ID for SSO."
  type        = string
  default     = ""
}

variable "entra_client_id" {
  description = "Entra ID application client ID."
  type        = string
  default     = ""
}

# ─── AI Engine ────────────────────────────────────────────────────────────────
variable "ai_mode" {
  description = "AI provisioning mode, selected in the deploy workflow's Run-workflow dialog. saas = provision the Bedrock invoke policy and inference profile and inject CNA_BEDROCK_*; byo-api = provision NO cloud AI resources — admins enter Anthropic/OpenAI API keys on /admin/ai-engine (stored AES-256-GCM encrypted in Postgres). Flipping a live environment between modes is destructive for the AI resources."
  type        = string
  default     = "saas"
  nullable    = false

  validation {
    condition     = contains(["saas", "byo-api"], var.ai_mode)
    error_message = "ai_mode must be \"saas\" or \"byo-api\"."
  }
}
variable "enable_byo_api" {
  description = "Deploy-time gate for ai_mode = byo-api (AWS #217, AWS R-021; mirror of Azure #173). Set from the repository variable CNA_ENABLE_BYO_API by 210-deploy, which must be exactly true or false. A byo-api plan is refused unless it is true; drift workflows derive it from the recorded catalog mode."
  type        = bool
  default     = false
  nullable    = false

  validation {
    condition     = var.enable_byo_api || var.ai_mode != "byo-api"
    error_message = "ai_mode = \"byo-api\" requires enable_byo_api = true. Set the repository variable CNA_ENABLE_BYO_API to true only once a byo-api customer is approved (AWS #217)."
  }
}

variable "bedrock_model_id" {
  description = "Customer-selected Bedrock foundation model ID or source ARN for saas. Use an ID supported for on-demand inference in the target Region (regional processing), or a system-defined inference profile ID or ARN when that model is profile-only: a geographic prefix keeps processing inside that geography, and a global. profile also needs bedrock_allow_global_inference = true. No model is assumed."
  type        = string
  default     = ""
  nullable    = false

  validation {
    condition = var.ai_mode != "saas" || (
      length(trimspace(var.bedrock_model_id)) > 0 &&
      (
        can(regex("^[A-Za-z0-9][A-Za-z0-9._:-]*$", trimspace(var.bedrock_model_id))) ||
        can(regex("^arn:[a-z0-9-]+:bedrock:[a-z0-9-]+:(|[0-9]{12}|aws):(foundation-model|inference-profile)/[A-Za-z0-9._:/-]+$", trimspace(var.bedrock_model_id)))
      )
    )
    error_message = "For saas, set bedrock_model_id to a customer-selected Bedrock model ID or foundation-model/inference-profile ARN; the appliance has no assumed model default."
  }
}

variable "ai_engine_default" {
  description = "Default global GenAI engine when no ai.activeEngine database setting exists. Must match ai_mode: saas on AWS => bedrock; byo-api => anthropic or openai (only consulted as the tie-break when both BYO keys are present)."
  type        = string
  default     = "bedrock"

  validation {
    condition     = contains(["azure-openai", "bedrock", "anthropic", "openai"], var.ai_engine_default)
    error_message = "ai_engine_default must be one of azure-openai, bedrock, anthropic, openai."
  }

  validation {
    condition = (
      var.ai_mode == "saas"
      ? var.ai_engine_default == "bedrock"
      : contains(["anthropic", "openai"], var.ai_engine_default)
    )
    error_message = "ai_engine_default is incompatible with ai_mode: saas on AWS requires bedrock; byo-api requires anthropic or openai."
  }
}

variable "byo_ai_providers" {
  description = "Explicit allowlist of BYO AI providers passed as JSON CNA_BYO_AI_PROVIDERS to web and api. Empty by default; byo-api requires a non-empty allowlist containing ai_engine_default."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition     = alltrue([for provider in var.byo_ai_providers : contains(["anthropic", "openai"], provider)]) && length(distinct(var.byo_ai_providers)) == length(var.byo_ai_providers)
    error_message = "byo_ai_providers must contain only unique values from anthropic and openai."
  }

  validation {
    condition     = var.ai_mode != "byo-api" || length(var.byo_ai_providers) > 0
    error_message = "byo-api requires an explicit non-empty byo_ai_providers allowlist; configure CNA_BYO_AI_PROVIDERS before planning."
  }

  validation {
    condition     = var.ai_mode != "byo-api" || contains(var.byo_ai_providers, var.ai_engine_default)
    error_message = "For byo-api, byo_ai_providers must include ai_engine_default."
  }
}

# ─── MCP endpoints (surfaced in cna-web) ──────────────────────────────────────
# Same five variables as the Azure sibling's workload roots; all optional, so an
# unset value leaves the app on its code defaults (offline library, localhost).
variable "azure_mcp_endpoint" {
  description = "Azure MCP server endpoint surfaced in cna-web."
  type        = string
  default     = ""
}

variable "azure_mcp_transport" {
  description = "Azure MCP server transport."
  type        = string
  default     = "streamable-http"
}

variable "aws_mcp_endpoint" {
  description = "AWS MCP server endpoint surfaced in cna-web."
  type        = string
  default     = ""
}

variable "aws_mcp_transport" {
  description = "AWS MCP server transport."
  type        = string
  default     = "streamable-http"
}

variable "drawio_mcp_url" {
  description = "draw.io MCP endpoint surfaced in cna-web."
  type        = string
  default     = ""
}

# ─── TLS / edge ───────────────────────────────────────────────────────────────
variable "alb_certificate_arn" {
  description = "ACM certificate ARN (in var.region) for the ALB HTTPS listener. Null skips the HTTPS listener."
  type        = string
  default     = null
}

variable "alb_origin_domain_name" {
  description = "Hostname in the customer's DNS zone that resolves to the ALB and that the alb_certificate_arn certificate covers (board AWS R-004, #57). CloudFront connects to the origin by this name and validates the ALB certificate against it; the ALB's own elb.amazonaws.com name can never be on a customer certificate. Required by 210 and the drift workflows; null falls back to the ALB DNS name, which only a plan without a working edge (teardown) may use."
  type        = string
  default     = null

  validation {
    condition     = var.alb_origin_domain_name == null || can(regex("^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]{2,63}$", var.alb_origin_domain_name))
    error_message = "alb_origin_domain_name must be a DNS hostname without a scheme, wildcard, port, path, or trailing dot."
  }
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN in us-east-1 for the CloudFront custom domain. Null uses the default CloudFront certificate."
  type        = string
  default     = null
}

variable "custom_domain_name" {
  description = "Custom domain (CNAME alias) for CloudFront. Empty uses the default CloudFront domain."
  type        = string
  default     = ""
}

variable "route53_zone_id" {
  description = "Optional, default off (AWS #51). Route 53 public hosted zone ID the customer owns for custom_domain_name; when set, the security module requests and DNS-validates the CloudFront certificate in us-east-1 instead of taking acm_certificate_arn. Mutually exclusive with acm_certificate_arn."
  type        = string
  default     = null
}

variable "waf_override_action" {
  description = "WAF managed rule override action: \"none\" enforces, \"count\" only counts."
  type        = string
  default     = "none"
}

# ─── Identity / KMS ───────────────────────────────────────────────────────────
variable "kms_deletion_window_days" {
  description = "KMS key deletion window in days (7-30)."
  type        = number
  default     = 30
}

# ─── Observability ────────────────────────────────────────────────────────────
variable "log_retention_days" {
  description = "Retention, in days, for the ECS service log groups."
  type        = number
  default     = 30
}

variable "alarm_notification_email" {
  description = "Address subscribed to the CloudWatch alarm topic. Empty (the default) creates the topic and wires every alarm to it, but subscribes nobody: a customer deployment that supplies no address still raises alarms, it just does not deliver them. Supplied through the CNA_ALARM_NOTIFICATION_EMAIL repository variable; prefer a monitored distribution list."
  type        = string
  default     = ""
  nullable    = false
}

variable "enable_dashboard" {
  description = "Create the platform CloudWatch dashboard (ECS and RDS CPU)."
  type        = bool
  default     = true
}

# ─── Encryption in transit inside the VPC (AWS ARCH-06, board #75) ────────────
# ON in prod, by the owner's explicit decision of 2026-12-13, taken knowing
# that prod is a CUSTOMER deployment and that the $50 per month is therefore a
# PER-APPLIANCE recurring charge on that customer's bill, not a one-off CBTS
# cost. Two reasons it is a default rather than an opt-in:
#
#   * the hop carries CNA_API_TOKEN, a bearer credential that is full API
#     access until it is rotated. An appliance that ships with it in clear on
#     the wire is not a configuration choice a customer should have to find;
#   * the Azure appliance encrypts the equivalent hop at no extra cost. Making
#     this one opt-in would let the two clouds diverge on security posture by
#     accident, which is exactly the drift the core/appliance contract exists
#     to prevent.
#
# To turn it off for a deployment that does not want the charge, set
# `enable_service_connect_tls = false` in that deployment's tfvars. The hop
# then carries the token in clear inside the private subnets; see README.md.
#
# NOTE for whoever applies this first: as of this change nothing in CBTS has
# watched this handshake succeed. Apply and verify dev (which is on for the
# same reason and whose first CA in a Region is free for 30 days) before any
# customer applies prod. README.md gives the exact check.
variable "enable_service_connect_tls" {
  description = "Encrypt the web -> api ECS Service Connect hop, which carries the CNA_API_TOKEN bearer token. ON by default, by owner decision 2026-12-13: the token is full API access until rotated, and the Azure appliance encrypts the same hop for free, so an opt-in would let the two clouds diverge. COSTS MONEY PER DEPLOYED APPLIANCE, charged to whoever operates that appliance: it provisions an AWS Private CA in short-lived mode at $50 per private CA per month (https://aws.amazon.com/private-ca/pricing/, read 2026-12-13), plus $0.058 per certificate, with the first CA in a Region free for 30 days. Set it to false in tfvars to decline the charge and leave the hop in clear. See \"Encryption in transit inside the VPC\" in README.md."
  type        = bool
  default     = true
  nullable    = false
}

# ALB -> web encryption in transit (AWS #180, core CORE #251). Off by default,
# so an existing deployment plans no change to its target group or listener.
variable "web_tls_mode" {
  description = "Encrypt the ALB -> web hop. \"off\" (default): the web container serves plain HTTP and the target group is HTTP, as before. \"self-signed\": the core web image (CORE #251 or later) generates an in-memory ECDSA P-256 30-day self-signed certificate at every start and serves HTTPS on the same port; the target group and its health check become HTTPS with protocol_version HTTP1. The ALB does not validate target certificates, so nothing is bought or stored. Injected as CNA_WEB_TLS_MODE into the web container only. Changing it replaces the web target group (create before destroy). See \"Encryption in transit inside the VPC\" in README.md."
  type        = string
  default     = "off"
  nullable    = false

  validation {
    condition     = contains(["off", "self-signed"], var.web_tls_mode)
    error_message = "web_tls_mode must be exactly \"off\" or \"self-signed\"."
  }
}

variable "migration_drain_timeout_seconds" {
  description = "CORE #341 drain gate: seconds the migration runner waits for an older web rollout to finish and its targets to drain before it refuses to start the migrator. Whole seconds, 0-1800 (validated by the compute module), so the wait fits the 60-minute apply job. Raise it only if a slow rollout trips the gate. See \"Migration drain gate\" in README.md."
  type        = number
  default     = 600
  nullable    = false
}

# ─── X-Ray / Observability ────────────────────────────────────────────────────
variable "enable_xray" {
  description = "Enable X-Ray distributed tracing. Mirrors Azure Application Insights."
  type        = bool
  default     = true
}

# ─── Bedrock AI ───────────────────────────────────────────────────────────────
# AWS #177 (parity with Azure #138). SaaS inference defaults to this Region or
# one geography; a global. profile can be processed in any commercial Region
# and is refused at plan unless the owner sets this to true.
variable "bedrock_allow_global_inference" {
  description = "Allow bedrock_model_id to be a global cross-Region inference profile (global. prefix, or any profile whose prefix is not a documented geography), which may process requests in any commercial AWS Region. Default false: a foundation-model ID keeps processing in this Region and a geographic profile keeps it inside that geography."
  type        = bool
  default     = false
  nullable    = false
}

variable "enable_bedrock_inference_profile" {
  description = "Create a Bedrock inference profile (stable model endpoint). Mirrors Azure cognitive_deployment."
  type        = bool
  default     = true
}

# ─── Origin verification (AWS ARCH-13) ────────────────────────────────────────
# CloudFront stamps a generated secret onto every origin request and the ALB
# refuses anything without it. These three inputs carry the NAME and the
# ROTATION STATE only — the secret itself is generated in the runtime module
# and is never an input, a tfvars entry, a workflow input or a command-line
# argument. There is deliberately no switch that turns the enforcement off: a
# toggle is how this control would come back off by accident.
variable "alb_origin_verify_header_name" {
  description = "Header name CloudFront stamps on origin requests and the ALB listener rule conditions on. One value shared by both modules so they cannot drift. Must not be named after a header the core web tier is allowed to log (accept, accept-encoding, accept-language, content-length, content-type, host, user-agent, x-request-id, x-amzn-trace-id, x-azure-ref), compared case-insensitively: the ALB cannot strip this header, so it reaches the application on every request, and an allow-listed name would be written to the log in full."
  type        = string
  default     = "x-cna-origin-verify"

  validation {
    # 40 characters is the ELBv2 HttpHeaderName maximum.
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]{2,39}$", var.alb_origin_verify_header_name))
    error_message = "alb_origin_verify_header_name must be 3-40 characters of letters, digits and hyphens."
  }

  validation {
    # Names CloudFront refuses as an origin custom header, plus Host, which ELB
    # refuses in an http-header condition. Caught at PLAN, not mid-apply.
    condition = !contains(
      [
        "host", "cookie", "range", "pragma", "via", "trailer", "upgrade",
        "connection", "expect", "proxy-authorization", "te", "warning",
        "x-real-ip", "x-forwarded-for", "accept-encoding",
      ],
      lower(var.alb_origin_verify_header_name)
    ) && !can(regex("^(?i)(x-amz-|x-edge-)", var.alb_origin_verify_header_name))
    error_message = "alb_origin_verify_header_name must not be a header CloudFront refuses to add to an origin request (Host, Cookie, Range, Pragma, Via, Trailer, Upgrade, Connection, Expect, Proxy-Authorization, TE, Warning, X-Real-IP, X-Forwarded-For, Accept-Encoding, or anything beginning X-Amz- or X-Edge-)."
  }

  validation {
    # LOG-BOUNDARY COLLISION (core #219, this repository's #131). The core web
    # tier logs inbound request headers by an explicit allow-list and reports
    # every other header as a bare count -- no name, no value, no length, no
    # hash. That default-deny has exactly one hole and it is on this side: the
    # ALB cannot strip this header, so it reaches the container on every
    # request, and naming it after an allow-listed header would write the live
    # origin-verify secret into CloudWatch in full. No core-side control can
    # detect that, which is why it is refused here, at plan time.
    #
    # The list is a snapshot of LOGGABLE_REQUEST_HEADERS in the core's
    # apps/cna-web/lib/log-redaction.ts, read from its main branch on
    # 2026-12-12. Nothing in this repository can see the core at plan or CI
    # time; a name added there has to be mirrored here by hand, under the
    # CLAUDE.md cross-repo notification rule.
    #
    # HTTP header names are case-insensitive (RFC 9110 section 5.1), so the
    # comparison is lower-cased: X-Request-Id is refused as surely as
    # x-request-id.
    condition = !contains(
      [
        "accept", "accept-encoding", "accept-language", "content-length",
        "content-type", "host", "user-agent", "x-request-id",
        "x-amzn-trace-id", "x-azure-ref",
      ],
      lower(var.alb_origin_verify_header_name)
    )
    error_message = "alb_origin_verify_header_name must not be a header the core web tier is allowed to log (accept, accept-encoding, accept-language, content-length, content-type, host, user-agent, x-request-id, x-amzn-trace-id, x-azure-ref) -- the origin-verify secret would be written to the log in full. Keep the default x-cna-origin-verify unless there is a reason to change it."
  }
}

variable "alb_origin_verify_active_slot" {
  description = "Which generated slot CloudFront sends, \"a\" or \"b\". The ALB accepts BOTH at all times, so flipping this is a no-outage change: the new value is already accepted before anything sends it."
  type        = string
  default     = "a"

  validation {
    condition     = contains(["a", "b"], var.alb_origin_verify_active_slot)
    error_message = "alb_origin_verify_active_slot must be \"a\" or \"b\"."
  }
}

variable "alb_origin_verify_rotation_ids" {
  description = "Opaque rotation id per slot. Changing a slot's id regenerates that slot's secret on the next apply. Rotate the IDLE slot, apply, then flip alb_origin_verify_active_slot and apply again."
  type        = map(string)
  default     = { a = "1", b = "1" }
  nullable    = false

  validation {
    condition     = alltrue([for slot in ["a", "b"] : try(var.alb_origin_verify_rotation_ids[slot], "") != ""])
    error_message = "alb_origin_verify_rotation_ids must define a non-empty id for both the \"a\" and \"b\" slots."
  }
}
variable "aws_discovery_vendor_hosted" {
  description = "Deny keyless AWS discovery into the hosting organization. Leave false for client-hosted or standalone appliances."
  type        = bool
  default     = false
  nullable    = false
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
