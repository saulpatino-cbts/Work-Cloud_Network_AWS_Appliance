output "artifacts_bucket_id" {
  description = "Name (ID) of the artifacts S3 bucket. Passed to compute as CNA_STORAGE_BUCKET."
  value       = aws_s3_bucket.artifacts.id
}

output "artifacts_bucket_arn" {
  description = "ARN of the artifacts S3 bucket."
  value       = aws_s3_bucket.artifacts.arn
}

output "logs_bucket_id" {
  description = "Name (ID) of the edge access-log bucket. Passed to 330 for emptying before destroy."
  value       = aws_s3_bucket.logs.id
}

output "logs_bucket_arn" {
  description = "ARN of the edge access-log bucket. Passed to the security module as the CloudFront standard logging v2 destination; ready only once the bucket's encryption, ownership and public-access settings are in place."
  value       = aws_s3_bucket.logs.arn

  depends_on = [
    aws_s3_bucket_ownership_controls.logs,
    aws_s3_bucket_public_access_block.logs,
    aws_s3_bucket_server_side_encryption_configuration.logs,
  ]
}
