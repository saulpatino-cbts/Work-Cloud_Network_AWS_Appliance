# =============================================================================
# Storage — artifacts + edge access-log S3 buckets (source: migrate/s3.tf).
# Mirrors the Azure storage account (one account, four containers).
# =============================================================================

resource "random_id" "bucket_suffix" {
  byte_length = 4
}

# ─── Artifacts bucket ─────────────────────────────────────────────────────────
resource "aws_s3_bucket" "artifacts" {
  bucket = local.artifacts_bucket_name

  tags = merge(var.tags, { Name = "${var.name_prefix}-artifacts" })
}

resource "aws_s3_bucket_versioning" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = var.kms_key_arn
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  bucket                  = aws_s3_bucket.artifacts.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "artifacts" {
  bucket = aws_s3_bucket.artifacts.id

  rule {
    id     = "raw-artifacts-tiering"
    status = "Enabled"

    filter {
      prefix = "raw-artifacts/"
    }

    transition {
      days          = 30
      storage_class = "STANDARD_IA"
    }

    expiration {
      days = var.raw_artifact_retention_days
    }
  }

  rule {
    id     = "deliverables-tiering"
    status = "Enabled"

    filter {
      prefix = "deliverables/"
    }

    transition {
      days          = var.deliverable_retention_days
      storage_class = "STANDARD_IA"
    }
  }
}

# ─── No static-site bucket ────────────────────────────────────────────────────
# This module used to create a <prefix>-static-<suffix> bucket "served via
# CloudFront OAC". It was not served: the CloudFront distribution in
# modules/security has one origin, the ALB, and the origin access control and
# bucket policy that would have fronted this bucket were never referenced by an
# origin. Nothing wrote to it either — the delivery portal is published by
# `cna publish` (workflow 320) to CNA_PUBLISH_BUCKET, outside this Terraform.
# Removed under board AWS ARCH-04; the reasoning is recorded in full next to
# the removed OAC in modules/security/main.tf.
#
# The `removed { lifecycle { destroy = false } }` block that let an applied
# environment forget the bucket was retired under #49 (T-106): no environment
# had ever been applied, so it was a no-op everywhere. A clone whose state still
# holds module.storage.aws_s3_bucket.static_site gets a plan that
# refuse_destructive_plan.py refuses (aws_s3_bucket is a protected type) rather
# than a deletion; re-add the block from git history for one apply, then drop
# it. Do not re-add the bucket on its own: if the portal should be served from
# S3, the bucket, an S3 origin, a cache behaviour and the OAC land together, and
# scripts/ci/test_cloudfront_origin_wiring.py enforces that.

# ─── Edge access-log bucket (CloudFront standard logging v2) ─────────────────
# Written to by CloudFront standard logging v2: the security module's
# aws_cloudwatch_log_delivery, through the delivery.logs.amazonaws.com service
# principal and the bucket policy the security module attaches (AWS #167).
# Unlike legacy standard logging, v2 needs no bucket ACL, so ACLs are disabled
# (BucketOwnerEnforced, the S3 default); S3 still accepts the
# bucket-owner-full-control ACL the delivery sends. Logs are SSE-S3 (AES256),
# which v2 needs no key policy for. Versioning is on to match the other buckets
# (and the 210 Checkov gate); noncurrent versions expire after a day because a
# log object is never rewritten. The bucket always exists (an empty bucket
# costs nothing); whether CloudFront writes to it is the security module's
# enable_edge_logging.
#
# An environment that ever ran legacy logging has an awslogsdelivery grant in
# this bucket's ACL, and S3 refuses BucketOwnerEnforced while the bucket ACL
# grants access outside the account: reset the bucket ACL to private before
# applying this (README, AWS #167). Sources, read 2026-12-26:
#   https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html
#   https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-V2-S3.html
resource "aws_s3_bucket" "logs" {
  bucket = local.logs_bucket_name

  tags = merge(var.tags, { Name = "${var.name_prefix}-logs" })
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
    bucket_key_enabled = true
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-edge-logs"
    status = "Enabled"

    filter {}

    # AWS #167: not log_retention_days. Standard logging v2 leaves the request
    # path, query and Referer out of these objects (security module), but they
    # still hold client IPs, and any legacy log written before v2 holds the
    # portal token in its path, so they keep their own short retention. On this
    # versioned bucket expiration adds a delete marker; the noncurrent version
    # is then removed after noncurrent_days (1) below. Both dates round up to
    # the next midnight UTC and lifecycle runs asynchronously, so an object can
    # outlive edge_access_log_retention_days by about 2 days plus that lag.
    # test_portal_token_log_protection.py pins noncurrent_days to 1.
    # Read 2026-12-21:
    #   https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html
    #   https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html
    expiration {
      days = var.edge_access_log_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 1
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}
