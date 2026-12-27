variable "name_prefix" {
  description = "Normalized name prefix for compute resources (e.g. cna-dev-use1)"
  type        = string
}

variable "tags" {
  description = "Tags applied to compute resources"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "aws_region" {
  description = "AWS region — used for the awslogs log configuration region."
  type        = string
}

# ─── Networking (from the platform environment) ───────────────────────────────
variable "vpc_id" {
  description = "VPC ID for the ALB target groups."
  type        = string
}

variable "public_subnet_ids" {
  description = "Public subnet IDs for the internet-facing ALB."
  type        = list(string)
  nullable    = false
}

variable "app_subnet_ids" {
  description = "Application (private) subnet IDs for the ECS Fargate tasks."
  type        = list(string)
  nullable    = false
}

variable "alb_security_group_id" {
  description = "Security group ID for the ALB."
  type        = string
}

variable "app_security_group_id" {
  description = "Security group ID for the ECS tasks. This module adds a self-referencing ingress rule on api_target_port for the web -> api Service Connect path."
  type        = string
}

# ─── Identity (from the identity module) ──────────────────────────────────────
variable "task_execution_role_arn" {
  description = "ECS task execution role ARN (image pull, log write, secret fetch)."
  type        = string
}

variable "api_task_execution_role_arn" {
  description = "ECS task execution role ARN for the api task (AWS #231): the shared role's pull and log grants, without read access to the cloud credential keyring."
  type        = string
}

variable "task_role_arn" {
  description = "ECS task role ARN for the web task."
  type        = string
}

variable "api_task_role_arn" {
  description = "ECS task role ARN for the API task, including AWS discovery."
  type        = string
}

# ─── TLS ──────────────────────────────────────────────────────────────────────
variable "alb_certificate_arn" {
  description = "ACM certificate ARN (in the ALB's region) for the HTTPS listener. Null skips the HTTPS listener. The certificate is created and validated externally — this module never mints one (spec §12.2)."
  type        = string
  default     = null
}

# ─── Origin verification (AWS ARCH-13) ────────────────────────────────────────
# No defaults. The header name and the accepted values are resolved by the
# workload root — the name from a root variable, the values from the runtime
# module's generated secrets — so neither is ever written at a call site, and
# omitting either fails the plan instead of quietly deploying an ALB that
# forwards on a header nobody sends.
variable "origin_verify_header_name" {
  description = "Request header CloudFront stamps on every origin request, and the only header the HTTPS listener will forward on. Must not be named after a header the core web tier is allowed to log (accept, accept-encoding, accept-language, content-length, content-type, host, user-agent, x-request-id, x-amzn-trace-id, x-azure-ref), compared case-insensitively: the ALB cannot strip this header, so it reaches the application on every request, and an allow-listed name would be written to the log in full."
  type        = string

  validation {
    # 40 characters is the ELBv2 HttpHeaderName maximum.
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]{2,39}$", var.origin_verify_header_name))
    error_message = "origin_verify_header_name must be 3-40 characters of letters, digits and hyphens."
  }

  validation {
    # Names CloudFront refuses as an origin custom header, plus Host, which ELB
    # refuses in an http-header condition. Rejecting them here fails the PLAN;
    # otherwise the deploy dies at CreateDistribution or CreateRule, partway
    # through an apply.
    condition = !contains(
      [
        "host", "cookie", "range", "pragma", "via", "trailer", "upgrade",
        "connection", "expect", "proxy-authorization", "te", "warning",
        "x-real-ip", "x-forwarded-for", "accept-encoding",
      ],
      lower(var.origin_verify_header_name)
    ) && !can(regex("^(?i)(x-amz-|x-edge-)", var.origin_verify_header_name))
    error_message = "origin_verify_header_name must not be a header CloudFront refuses to add to an origin request (Host, Cookie, Range, Pragma, Via, Trailer, Upgrade, Connection, Expect, Proxy-Authorization, TE, Warning, X-Real-IP, X-Forwarded-For, Accept-Encoding, or anything beginning X-Amz- or X-Edge-)."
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
      lower(var.origin_verify_header_name)
    )
    error_message = "origin_verify_header_name must not be a header the core web tier is allowed to log (accept, accept-encoding, accept-language, content-length, content-type, host, user-agent, x-request-id, x-amzn-trace-id, x-azure-ref) -- the origin-verify secret would be written to the log in full. Keep the default x-cna-origin-verify unless there is a reason to change it."
  }
}

variable "origin_verify_accepted_values" {
  description = "Every origin-verify secret the listener rule accepts (both rotation slots). Sensitive."
  type        = list(string)
  sensitive   = true
  nullable    = false

  validation {
    # Three, not five: AWS allows up to three match evaluations per CONDITION
    # and up to five per RULE. The rule here has one condition, so three is the
    # ceiling. Two slots is what the rotation design uses.
    condition     = length(var.origin_verify_accepted_values) >= 1 && length(var.origin_verify_accepted_values) <= 3
    error_message = "origin_verify_accepted_values must hold between 1 and 3 values — an ALB http-header condition accepts at most three match evaluations, and an empty list would forward on nothing."
  }

  validation {
    condition     = alltrue([for value in var.origin_verify_accepted_values : length(value) >= 32 && length(value) <= 128 && !strcontains(value, "*") && !strcontains(value, "?")])
    error_message = "every origin-verify value must be 32-128 characters and contain no ALB wildcard character (* or ?), which would widen what the rule accepts."
  }
}

# ─── Container images ─────────────────────────────────────────────────────────
# Pinned references supplied by the workload root (from 210 · Deploy). No
# default: a floating placeholder would plan cleanly and pull the wrong image.
variable "api_image" {
  description = "Container image for CNA API, pinned: docker.io/<namespace>/cna:api-sha-<7>@sha256:<digest>"
  type        = string
}

variable "web_image" {
  description = "Container image for CNA Web (Next.js 15), pinned: docker.io/<namespace>/cna:web-sha-<7>@sha256:<digest>"
  type        = string
}

variable "migrator_image" {
  description = "Digest-pinned Core migrator image for the same build as web_image; null only on destroy plans."
  type        = string
}

variable "migration_run_id" {
  description = "GitHub run ID from 210 or the deployed release catalog; null only on destroy plans."
  type        = string
}

variable "migration_drain_timeout_seconds" {
  description = "How long the migration runner waits for an older web rollout to finish and its targets to drain before it refuses to start the migrator (CORE #341). At most 1800 so the wait, the migrator and both service rollouts fit 210's 60-minute apply job."
  type        = number
  default     = 600

  validation {
    condition     = var.migration_drain_timeout_seconds >= 0 && var.migration_drain_timeout_seconds <= 1800 && floor(var.migration_drain_timeout_seconds) == var.migration_drain_timeout_seconds
    error_message = "migration_drain_timeout_seconds must be a whole number of seconds between 0 and 1800."
  }
}

variable "migration_database" {
  description = "RDS instance identifier for the readiness waiter and physical resource ID for detecting a new database."
  type = object({
    identifier  = string
    resource_id = string
  })
}

variable "migration_secret_versions" {
  description = "Secrets Manager version IDs to wait for and track for DATABASE_URL and optional Docker Hub credentials; never secret values."
  type = object({
    database_url = string
    dockerhub    = string
  })
}

# ─── Task sizing ──────────────────────────────────────────────────────────────
variable "api_cpu" {
  description = "CPU units for the API task (1024 = 1 vCPU)."
  type        = number
  default     = 512
}

variable "api_memory" {
  description = "Memory (MiB) for the API task."
  type        = number
  default     = 1024
}

variable "web_cpu" {
  description = "CPU units for the web task (1024 = 1 vCPU)."
  type        = number
  default     = 512
}

variable "web_memory" {
  description = "Memory (MiB) for the web task."
  type        = number
  default     = 1024
}

# ─── Scaling ──────────────────────────────────────────────────────────────────
variable "api_min_count" {
  description = "Baseline desired task count for the API service."
  type        = number
  default     = 1
}

variable "web_min_count" {
  description = "Baseline desired task count for the web service."
  type        = number
  default     = 1
}

# ─── Ingress ports ────────────────────────────────────────────────────────────
variable "api_target_port" {
  description = "Container port for the API service; published through Service Connect as http://api:<port> and opened on the app security group for task-to-task traffic."
  type        = number
  default     = 8080
}

variable "web_target_port" {
  description = "Container/target-group port for the web service (Next.js)."
  type        = number
  default     = 3000
}

# ─── Environment + secrets ────────────────────────────────────────────────────
variable "api_environment" {
  description = "Plain environment variables for the API container. Map key is the env var name."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "web_environment" {
  description = "Plain environment variables for the web container. Map key is the env var name."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "api_secrets" {
  description = "Secret-backed env vars for the API container. Map key is the env var name, value is the Secrets Manager secret ARN."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "web_secrets" {
  description = "Secret-backed env vars for the web container. Map key is the env var name, value is the Secrets Manager secret ARN."
  type        = map(string)
  default     = {}
  nullable    = false
}

# ─── Keyring preflight (AWS #231, core #346) ──────────────────────────────────
variable "keyring_check_secrets" {
  description = "Secret-backed env vars for the one-off web-image `--check-keyrings` task: both keyrings (CREDENTIAL_ENCRYPTION_KEY[S_PREVIOUS], CNA_BYO_KEY_ENCRYPTION_KEY[S_PREVIOUS]). Supplied in every AI mode (owner decision on #231); empty creates no task and runs no check. Non-empty also runs the `--byo` readiness check with DATABASE_URL and the BYO keyring only. Map key is the env var name, value is the version-pinned Secrets Manager reference (`<arn>:::<version-id>`)."
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "byo_keyring_injected" {
  description = "True in byo-api mode, where both services read the BYO keyring: the keyring gates then run on every release and require api and web images from the same Core build. False (saas) runs them only when a keyring version changes."
  type        = bool
  nullable    = false
}

variable "keyring_versions" {
  description = "Secrets Manager version IDs (never values) of both keyrings; a change re-runs the keyring preflight."
  type        = string
  default     = ""
  nullable    = false
}

# ─── Logging ──────────────────────────────────────────────────────────────────
variable "api_log_group_name" {
  description = "CloudWatch log group name for the API service (owned by the observability module)."
  type        = string
}

variable "web_log_group_name" {
  description = "CloudWatch log group name for the web service (owned by the observability module)."
  type        = string
}

# ─── Private registry ─────────────────────────────────────────────────────────
variable "dockerhub_secret_arn" {
  description = "Secrets Manager ARN holding Docker Hub credentials for private image pulls. Null omits repositoryCredentials. Supplied by the runtime module."
  type        = string
  default     = null
}

# ─── Tracing (X-Ray) ─────────────────────────────────────────────────────────
variable "enable_xray" {
  description = "Inject the X-Ray daemon sidecar into each task definition. Mirrors Azure Application Insights distributed tracing."
  type        = bool
  default     = false
}

variable "xray_daemon_image" {
  description = "X-Ray daemon sidecar image, pinned to a published release tag so a task-definition rebuild never silently changes the daemon (public.ecr.aws/xray/aws-xray-daemon). Bump deliberately; never a floating tag."
  type        = string
  default     = "public.ecr.aws/xray/aws-xray-daemon:3.7.0"

  validation {
    condition     = !endswith(var.xray_daemon_image, ":latest") && strcontains(var.xray_daemon_image, ":")
    error_message = "xray_daemon_image must carry an explicit, non-floating tag (not :latest)."
  }
}

variable "xray_log_group_name" {
  description = "CloudWatch log group name for the X-Ray daemon sidecar (from observability module). Required when enable_xray is true."
  type        = string
  default     = ""
}

# ─── Autoscaling ──────────────────────────────────────────────────────────────
variable "enable_autoscaling" {
  description = "Create Application Auto Scaling targets and policies for all ECS services. Mirrors Azure Container Apps' built-in scaling."
  type        = bool
  default     = true
}

variable "api_max_count" {
  description = "Maximum task count for the API service."
  type        = number
  default     = 4
}

variable "web_max_count" {
  description = "Maximum task count for the web service."
  type        = number
  default     = 4
}

variable "autoscaling_cpu_target_percent" {
  description = "Target CPU utilization percentage for scale-out."
  type        = number
  default     = 70
}

variable "autoscaling_memory_target_percent" {
  description = "Target memory utilization percentage for scale-out."
  type        = number
  default     = 80
}

variable "autoscaling_requests_per_target" {
  description = "Target ALB request count per task for scale-out (web). Mirrors Azure Container Apps' HTTP concurrency trigger."
  type        = number
  default     = 100
}

variable "autoscaling_scale_in_cooldown" {
  description = "Cooldown period (seconds) after a scale-in before another scale-in can occur."
  type        = number
  default     = 300
}

variable "autoscaling_scale_out_cooldown" {
  description = "Cooldown period (seconds) after a scale-out before another scale-out can occur."
  type        = number
  default     = 60
}

# ─── Encryption in transit inside the VPC (AWS ARCH-06, board #75) ────────────
variable "enable_service_connect_tls" {
  description = <<-EOT
    Encrypt the web -> api hop over ECS Service Connect, the hop that carries the
    CNA_API_TOKEN bearer token.

    COSTS MONEY WHEN TRUE. It provisions an AWS Private CA in short-lived
    certificate mode, billed at $50 per private CA per month plus $0.058 per
    certificate, pro-rated for partial months, with the first CA in a Region free
    for 30 days. Read from https://aws.amazon.com/private-ca/pricing/ on
    2026-12-12; AWS changes prices, so re-check before enabling. General-purpose
    mode is $400 per CA per month — this module always asks for short-lived mode,
    which is what AWS recommends for Service Connect.

    Certificates rotate every five days by default and no application change is
    needed: the Service Connect proxy terminates TLS, so CNA_API_INTERNAL_URL
    stays http://api:<port>.

    The deploy-role prerequisite is SATISFIED as of 2026-12-13: the GitHub
    deploy role and its permissions boundary now carry a least-privileged
    acm-pca action list and an iam:PassRole to ecs.amazonaws.com conditioned on
    iam:PassedToService, in scripts/Initialize-CnaAwsGitHubSecrets.ps1 and
    infra/terraform/modules/identity/main.tf together. An existing deployment
    whose boundary predates that change must re-run the bootstrap script before
    an apply with this flag set, or the apply fails with AccessDenied. See
    "Encryption in transit inside the VPC" in README.md.

    This MODULE default stays false while BOTH workload roots default to true.
    That is deliberate, not an oversight: a shared module that defaults to
    provisioning a billable resource is a trap for any future caller that omits
    the argument. The roots say true explicitly, where the bill is owned.
  EOT
  type        = bool
  default     = false
  nullable    = false
}

variable "permissions_boundary_arn" {
  description = "ARN of the permissions boundary every IAM role this module creates must carry. Required when enable_service_connect_tls is true; the deploy role's iam:CreateRole grant is conditioned on it."
  type        = string
  default     = null
}

# ─── ALB -> web encryption in transit (AWS #180, core CORE #251) ──────────────
variable "web_tls_mode" {
  description = <<-EOT
    Encrypt the ALB -> web hop. Injected into the web container as
    CNA_WEB_TLS_MODE (core runtime contract) and drives the web target group.

    "off" (the default): the web container serves plain HTTP on
    web_target_port and the target group and its health check are HTTP — the
    behaviour every deployment had before AWS #180.

    "self-signed": the core web image generates an in-memory ECDSA P-256,
    30-day self-signed certificate at every container start and serves HTTPS on
    the same port, /api/health included. The target group becomes HTTPS with
    protocol_version HTTP1 and an HTTPS health check; the ALB does not validate
    target certificates, so no ACM certificate, CA or secret is involved and it
    costs nothing. Requires a web image built from the core at or after
    CORE #251; an older image ignores the variable, keeps serving HTTP, and
    every HTTPS health check fails.

    Changing the value REPLACES the web target group (create before destroy).
    See "Encryption in transit inside the VPC" in README.md.
  EOT
  type        = string
  default     = "off"
  nullable    = false

  validation {
    condition     = contains(["off", "self-signed"], var.web_tls_mode)
    error_message = "web_tls_mode must be exactly \"off\" or \"self-signed\" (the values the core web image accepts for CNA_WEB_TLS_MODE; any other value makes the container exit 1)."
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
