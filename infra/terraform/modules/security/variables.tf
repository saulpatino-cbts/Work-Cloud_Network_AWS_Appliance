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
  description = "Hostname CloudFront uses as the custom origin for the ALB: the root passes the customer's certificate-matched origin hostname (AWS #57), or the ALB DNS name when none is set."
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
  description = "Create the CloudFront distribution in front of the ALB."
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
  nullable    = false

  validation {
    condition     = !var.enable_cloudfront || (var.custom_domain_name == "") == (var.acm_certificate_arn == null && var.route53_zone_id == null)
    error_message = "Supply custom_domain_name with exactly one of acm_certificate_arn or route53_zone_id, or none of them, when CloudFront is enabled."
  }

  validation {
    # Match the workflow preflights; lowercasing happens only at the alias.
    condition     = !var.enable_cloudfront || var.custom_domain_name == "" || can(regex("^([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]{2,63}$", var.custom_domain_name))
    error_message = "custom_domain_name must be a DNS hostname without a scheme, wildcard, port, path, or trailing dot."
  }
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN in us-east-1 for the custom domain. Null uses the default CloudFront certificate. The certificate is created and validated externally (spec §12.2)."
  type        = string
  default     = null

  validation {
    # Keep preflight's shape; the workflows separately bind the target account.
    condition     = !var.enable_cloudfront || var.acm_certificate_arn == null || can(regex("^arn:[a-z0-9-]+:acm:us-east-1:[0-9]{12}:certificate/[0-9a-f-]{36}$", var.acm_certificate_arn))
    error_message = "For a custom CloudFront domain, acm_certificate_arn must be an ACM certificate ARN in us-east-1."
  }
}

variable "route53_zone_id" {
  description = "Optional, default off (AWS #51). ID of a Route 53 public hosted zone the customer owns that is authoritative for custom_domain_name. When set, this module requests a DNS-validated ACM certificate for custom_domain_name in us-east-1, writes ACM's validation CNAME into the zone, waits for issuance and attaches the certificate to CloudFront. Mutually exclusive with acm_certificate_arn. No alias record is written: pointing the domain at the distribution stays with the DNS owner."
  type        = string
  default     = null

  validation {
    condition     = var.route53_zone_id == null || var.acm_certificate_arn == null
    error_message = "route53_zone_id and acm_certificate_arn are mutually exclusive: supply an existing certificate or a zone to validate a new one, not both."
  }

  validation {
    condition     = var.route53_zone_id == null || var.enable_cloudfront
    error_message = "route53_zone_id only validates the CloudFront certificate; it requires enable_cloudfront."
  }

  validation {
    condition     = var.route53_zone_id == null || can(regex("^[A-Z0-9]{1,32}$", var.route53_zone_id))
    error_message = "route53_zone_id must be a bare hosted zone ID such as Z0123456789ABCDEFGHIJ, without the /hostedzone/ prefix."
  }
}

variable "enable_edge_logging" {
  description = "Write CloudFront access logs (standard logging v2, without the path, query, Referer or cookie fields) to the edge log bucket and WAF web-ACL logs to a CloudWatch log group, so edge traffic and blocked requests are auditable."
  type        = bool
  default     = true
}

variable "log_bucket_arn" {
  description = "ARN of the edge access-log bucket (from the storage module). Required when enable_edge_logging and enable_cloudfront are both true."
  type        = string
  default     = null
}

variable "log_bucket_id" {
  description = "Name (ID) of the edge access-log bucket (from the storage module), for its bucket policy. Required when enable_edge_logging and enable_cloudfront are both true."
  type        = string
  default     = null
}

variable "cloudfront_log_prefix" {
  description = "Key prefix for CloudFront standard logging v2 objects inside the edge access-log bucket, without a trailing slash. Separate from the legacy cloudfront/ prefix, as AWS recommends."
  type        = string
  default     = "cloudfront-v2"
  nullable    = false

  validation {
    condition     = can(regex("^[0-9A-Za-z_-]+(/[0-9A-Za-z_-]+)*$", var.cloudfront_log_prefix))
    error_message = "cloudfront_log_prefix must be one or more segments of letters, digits, _ or -, separated by / and with no leading or trailing slash."
  }
}

variable "log_retention_days" {
  description = "Retention of the WAF web-ACL CloudWatch log group, in days."
  type        = number
  default     = 30
}

# ─── Origin verification (AWS ARCH-13) ────────────────────────────────────────
# No defaults. Both are resolved by the workload root — the name from a root
# variable, the value from the runtime module's generated secret for the active
# rotation slot — so neither is written at a call site, and omitting either
# fails the plan rather than shipping a distribution whose requests the ALB
# will refuse.
variable "origin_verify_header_name" {
  description = "Request header CloudFront stamps on every origin request. Must match the header the ALB listener rule conditions on. Must not be named after a header the core web tier is allowed to log (accept, accept-encoding, accept-language, content-length, content-type, host, user-agent, x-request-id, x-amzn-trace-id, x-azure-ref), compared case-insensitively: the ALB cannot strip this header, so it reaches the application on every request, and an allow-listed name would be written to the log in full."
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

variable "origin_verify_value" {
  description = "The active origin-verify secret CloudFront sends. Generated in the runtime module; never supplied by a human. Sensitive."
  type        = string
  sensitive   = true

  validation {
    condition     = length(var.origin_verify_value) >= 32
    error_message = "origin_verify_value must be at least 32 characters."
  }
}
