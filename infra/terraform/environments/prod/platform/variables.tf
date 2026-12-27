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

variable "vpc_cidr" {
  description = "CIDR block for the VPC"
  type        = string
  default     = "10.40.0.0/16"
}

variable "availability_zones" {
  description = "Availability zones for the subnets, aligned by index with the subnet CIDR lists. Empty (the default) derives them from the region at plan time: the first N available zones, N = the number of subnet CIDRs. Set explicitly only to pin zones."
  type        = list(string)
  default     = []
  nullable    = false
}

variable "subnet_public_cidrs" {
  description = "CIDR blocks for the public subnets (ALB, NAT gateways), one per AZ."
  type        = list(string)
  default     = ["10.40.0.0/24", "10.40.1.0/24"]
  nullable    = false
}

variable "subnet_app_cidrs" {
  description = "CIDR blocks for the application (private) subnets (ECS tasks), one per AZ."
  type        = list(string)
  default     = ["10.40.10.0/24", "10.40.11.0/24"]
  nullable    = false
}

variable "subnet_database_cidrs" {
  description = "CIDR blocks for the database subnets (RDS), one per AZ."
  type        = list(string)
  default     = ["10.40.20.0/24", "10.40.21.0/24"]
  nullable    = false
}

variable "single_nat_gateway" {
  description = "Use a single shared NAT gateway (dev cost saving) instead of one per AZ (prod HA)."
  type        = bool
  default     = false
}

variable "restrict_alb_ingress_to_cloudfront" {
  description = <<-EOT
    Admit ALB traffic only from CloudFront (default, recommended). When true the
    ALB security group allows TCP 443 from the AWS-managed prefix list
    com.amazonaws.global.cloudfront.origin-facing and nothing else, and port 80
    is not opened at all: CloudFront reaches the origin with
    origin_protocol_policy "https-only" and no viewer talks to the ALB directly.
    The ALB then answers only from CloudFront edge servers (any distribution),
    so its DNS name is no longer reachable from an arbitrary client. It is a
    narrowing, not a complete control: the managed prefix list covers the
    origin-facing ranges of every CloudFront distribution worldwide, and the WAF
    web ACL is attached to this distribution only, so a distribution someone else
    creates against this ALB still reaches the app with no WAF in front of it.
    The complete control additionally needs a secret origin header enforced at
    the ALB, tracked separately.

    Quota cost, not free: a security group rule that references a managed prefix
    list consumes that list's weight against the inbound rules-per-security-group
    quota. The CloudFront origin-facing list has a weight of 55 against a default
    quota of 60 inbound rules, so this one rule leaves the ALB security group
    only 5 spare inbound rules. Any further ALB ingress rule needs a Service
    Quotas increase for "Inbound or outbound rules per security group"
    (L-0EA8095F). See
    https://docs.aws.amazon.com/vpc/latest/userguide/working-with-aws-managed-prefix-lists.html

    Set false only for a deployment that intentionally runs without CloudFront,
    or that needs direct origin access while debugging. That restores the open
    80 and 443 rules from 0.0.0.0/0 and removes the narrowing entirely: the WAF
    web ACL attached to the distribution no longer covers any path to the app.
    The supported way to set it is the ALLOW_DIRECT_ALB_INGRESS repository (or
    environment) variable, which every workflow that plans or destroys the
    platform root resolves to this -var; unset means restricted.
  EOT
  type        = bool
  default     = true
  nullable    = false
}

variable "flow_log_retention_days" {
  description = "Retention, in days, for the VPC flow-log CloudWatch log group."
  type        = number
  default     = 30
}

variable "enable_vpc_endpoints" {
  description = "Create VPC endpoints for S3, Secrets Manager, CloudWatch Logs, Bedrock, STS and X-Ray (plus ECR when enable_ecr_endpoints is set). Keeps service traffic within the VPC (mirrors Azure private endpoints). Enabled by default. There is deliberately no DynamoDB endpoint: the only DynamoDB client is Terraform's state lock, which runs on GitHub-hosted runners outside the VPC (AWS ARCH-09)."
  type        = bool
  default     = true
}

variable "enable_ecr_endpoints" {
  description = "Also create the two ECR interface endpoints (ecr.api, ecr.dkr). Off by default: the appliance pulls its images from Docker Hub and the X-Ray daemon from ECR Public, neither of which these endpoints serve, so they would only add an hourly charge per AZ. Turn on if images are ever mirrored into a private ECR registry."
  type        = bool
  default     = false
}

variable "dns_firewall_mode" {
  description = <<-EOT
    Route 53 Resolver DNS Firewall on the VPC (AWS #59, REVIEW.md R-006); see
    dns_firewall.tf. "alert" (default) lets every query through and logs any
    domain outside the allowlist to the Resolver query log, with the VPC set to
    fail open. "block" answers those queries NXDOMAIN and fails closed. "off"
    creates nothing. Run alert first, review the ALERT entries, add legitimate
    hosts to dns_firewall_additional_domains, then switch to block.
  EOT
  type        = string
  default     = "alert"
  nullable    = false

  validation {
    condition     = contains(["off", "alert", "block"], var.dns_firewall_mode)
    error_message = "dns_firewall_mode must be one of off, alert or block."
  }
}

variable "dns_firewall_additional_domains" {
  description = "Extra domains for the DNS Firewall allowlist, on top of the derived list in dns_firewall.tf: hosts only this deployment knows, such as MCP endpoint hosts. Domain names only (optionally starting with *. and then at least two labels: a bare * or a TLD wildcard such as *.com would hollow out the allowlist); no scheme, path or port. Empty (the default) adds nothing."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition = alltrue([
      for d in var.dns_firewall_additional_domains :
      length(d) <= 255 && can(regex("^([A-Za-z0-9-]+|\\*\\.[A-Za-z0-9-]+\\.[A-Za-z0-9-]+)(\\.[A-Za-z0-9-]+)*$", d))
    ])
    error_message = "Each dns_firewall_additional_domains entry must be a bare domain name such as mcp.example.com or *.example.com (letters, digits, hyphens and dots, optional leading *. followed by at least two labels, so neither * nor *.com; no scheme, path or port; at most 255 characters)."
  }

  # AWS #217: the BYO hosts reach the allowlist only through the deploy gate in
  # dns_firewall.tf. An extra entry naming one of them, or a wildcard covering
  # one (*.openai.com), would re-open that egress with the gate off or in saas.
  validation {
    condition = alltrue(flatten([
      for d in var.dns_firewall_additional_domains : [
        for h in ["api.anthropic.com", "api.openai.com", "learn.microsoft.com"] :
        lower(d) != h && !(startswith(d, "*.") && endswith(h, substr(lower(d), 1, -1)))
      ]
    ]))
    error_message = "dns_firewall_additional_domains must not name or wildcard-cover api.anthropic.com, api.openai.com or learn.microsoft.com: those hosts are allowed only by enable_byo_api with byo_ai_providers (CNA_ENABLE_BYO_API, AWS #217)."
  }
}

variable "enable_byo_api" {
  description = "Deploy-time BYO gate (AWS #217, AWS R-021; mirror of Azure #173). 210-deploy sets it from the repository variable CNA_ENABLE_BYO_API (exactly true or false); drift derives it from the recorded catalog mode. Only when it is true and byo_ai_providers is non-empty does dns_firewall.tf allow the provider hosts and learn.microsoft.com."
  type        = bool
  default     = false
  nullable    = false
}

variable "byo_ai_providers" {
  description = "BYO AI providers resolved by scripts/ci/resolve_byo_ai_config.sh: [] in saas, the CNA_BYO_AI_PROVIDERS list in byo-api. Each one adds its API host (anthropic => api.anthropic.com, openai => api.openai.com) to the DNS Firewall allowlist, together with learn.microsoft.com, only when enable_byo_api is true. Keys still arrive only through the cna-web AI Engine page."
  type        = list(string)
  default     = []
  nullable    = false

  validation {
    condition = (
      length(var.byo_ai_providers) == length(distinct(var.byo_ai_providers)) &&
      alltrue([for p in var.byo_ai_providers : contains(["anthropic", "openai"], p)])
    )
    error_message = "byo_ai_providers may contain only unique values from: anthropic, openai."
  }

  # Owner decision on Core #179: set dns_firewall_mode = block before turning
  # BYO egress on; alert is acceptable only in saas. off is refused too, since
  # it would leave provider egress with no DNS control at all.
  validation {
    condition     = !(var.enable_byo_api && length(var.byo_ai_providers) > 0) || var.dns_firewall_mode == "block"
    error_message = "BYO provider egress (enable_byo_api = true with a non-empty byo_ai_providers) requires dns_firewall_mode = \"block\"; alert and off are accepted only in saas (Core #179, AWS #217)."
  }
}
