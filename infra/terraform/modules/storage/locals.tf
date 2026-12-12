locals {
  # A single artifacts bucket with per-purpose key prefixes (raw-artifacts/,
  # normalized-artifacts/, deliverables/) rather than four buckets — mirrors the
  # single Azure storage account with four blob containers. The edge access-log
  # bucket is separate because CloudFront delivers standard logs to it directly.
  artifacts_bucket_name = "${var.name_prefix}-artifacts-${random_id.bucket_suffix.hex}"
  logs_bucket_name      = "${var.name_prefix}-logs-${random_id.bucket_suffix.hex}"
}
