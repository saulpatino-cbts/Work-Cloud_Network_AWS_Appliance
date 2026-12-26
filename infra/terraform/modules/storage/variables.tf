variable "name_prefix" {
  description = "Normalized name prefix for storage resources (e.g. cna-dev-use1)"
  type        = string
}

variable "tags" {
  description = "Tags applied to storage resources"
  type        = map(string)
  default     = {}
  nullable    = false
}

variable "kms_key_arn" {
  description = "ARN of the customer-managed KMS key (from the identity module) used for S3 server-side encryption."
  type        = string
}

variable "raw_artifact_retention_days" {
  description = "Days before raw-artifacts/ objects expire. Objects transition to STANDARD_IA after 30 days."
  type        = number
  default     = 365
}

variable "deliverable_retention_days" {
  description = "Days before deliverables/ objects transition to STANDARD_IA. Deliverables are retained indefinitely (no expiration)."
  type        = number
  default     = 90
}

variable "edge_access_log_retention_days" {
  description = "Days before objects in the edge access-log bucket (CloudFront standard logging v2) expire. Kept short and separate from log_retention_days: v2 leaves the request path out, but the objects hold client IPs, and a legacy log written before v2 holds the client portal token from GET /api/portal/<token> in its path (AWS #167). Between 1 and 30."
  type        = number
  default     = 7
  nullable    = false

  validation {
    condition     = var.edge_access_log_retention_days >= 1 && var.edge_access_log_retention_days <= 30 && floor(var.edge_access_log_retention_days) == var.edge_access_log_retention_days
    error_message = "edge_access_log_retention_days must be a whole number of days between 1 and 30: the edge logs hold portal tokens in the request path (AWS #167)."
  }
}
