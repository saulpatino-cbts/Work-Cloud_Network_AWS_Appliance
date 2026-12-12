variable "name_prefix" {
  description = "Normalized name prefix for edge/security resources (e.g. cna-dev-use1)"
  type        = string
}

variable "tags" {
  description = "Tags applied to edge/security resources"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "alb_dns_name" {
  description = "ALB DNS name (from the compute module) used as the CloudFront custom origin."
  type        = string
}

variable "waf_override_action" {
  description = "Override action applied to each managed rule group: \"none\" enforces the rules, \"count\" only counts matches."
  type        = string
  default     = "none"

  validation {
    condition     = contains(["none", "count"], var.waf_override_action)
    error_message = "waf_override_action must be either \"none\" or \"count\"."
  }
}

variable "enable_cloudfront" {
  description = "Create the CloudFront distribution and its static-site bucket policy."
  type        = bool
  default     = true
}

variable "cloudfront_price_class" {
  description = "CloudFront price class (edge-location footprint)."
  type        = string
  default     = "PriceClass_100"
}

variable "custom_domain_name" {
  description = "Custom domain (CNAME alias) for the distribution. Empty string uses the default CloudFront domain."
  type        = string
  default     = ""
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN in us-east-1 for the custom domain. Null uses the default CloudFront certificate. The certificate is created and validated externally (spec §12.2)."
  type        = string
  default     = null
}

variable "static_site_bucket_id" {
  description = "Static-site S3 bucket name (from the storage module) for the CloudFront OAC bucket policy."
  type        = string
}

variable "enable_edge_logging" {
  description = "Write CloudFront standard access logs to the edge log bucket and WAF web-ACL logs to a CloudWatch log group, so edge traffic and blocked requests are auditable."
  type        = bool
  default     = true
}

variable "log_bucket_domain_name" {
  description = "Bucket domain name of the edge access-log bucket (from the storage module). Required when enable_edge_logging is true and CloudFront is enabled; null skips CloudFront logging."
  type        = string
  default     = null
}

variable "cloudfront_log_prefix" {
  description = "Key prefix for CloudFront standard logs inside the edge access-log bucket."
  type        = string
  default     = "cloudfront/"
}

variable "log_retention_days" {
  description = "Retention of the WAF web-ACL CloudWatch log group, in days."
  type        = number
  default     = 30
}

variable "static_site_bucket_arn" {
  description = "Static-site S3 bucket ARN (from the storage module) for the CloudFront OAC bucket policy."
  type        = string
}

# ─── Origin verification (AWS ARCH-13) ────────────────────────────────────────
# No defaults. Both are resolved by the workload root — the name from a root
# variable, the value from the runtime module's generated secret for the active
# rotation slot — so neither is written at a call site, and omitting either
# fails the plan rather than shipping a distribution whose requests the ALB
# will refuse.
variable "origin_verify_header_name" {
  description = "Request header CloudFront stamps on every origin request. Must match the header the ALB listener rule conditions on."
  type        = string

  validation {
    # 40 characters is the ELBv2 HttpHeaderName maximum.
    condition     = can(regex("^[A-Za-z0-9][A-Za-z0-9-]{2,39}$", var.origin_verify_header_name))
    error_message = "origin_verify_header_name must be 3-40 characters of letters, digits and hyphens."
  }

  validation {
    # Names CloudFront refuses as an origin custom header, plus Host, which ELB
    # refuses in an http-header condition. Rejecting them here fails the PLAN
    # instead of CreateDistribution partway through an apply.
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
}

variable "origin_verify_value" {
  description = "The active origin-verify secret CloudFront sends. Generated in the runtime module; never supplied by a human. Sensitive."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.origin_verify_value) >= 32
    error_message = "origin_verify_value must be at least 32 characters."
  }
}
