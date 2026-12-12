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
}

variable "acm_certificate_arn" {
  description = "ACM certificate ARN in us-east-1 for the custom domain. Null uses the default CloudFront certificate. The certificate is created and validated externally (spec §12.2)."
  type        = string
  default     = null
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
