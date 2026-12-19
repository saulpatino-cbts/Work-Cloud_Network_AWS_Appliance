locals {
  name_prefix = "${var.project_name}-${var.environment}-${var.region_short}"
  tags = {
    Environment = title(var.environment)
    CostCenter  = "CNA"
    Owner       = "cna-platform"
    Project     = var.project_name
    ManagedBy   = "terraform"
  }

  # One AZ per subnet CIDR. Zone names come from the region (data source)
  # unless pinned through var.availability_zones — never a hardcoded us-east-1a.
  az_count           = length(var.subnet_public_cidrs)
  availability_zones = length(var.availability_zones) > 0 ? var.availability_zones : slice(data.aws_availability_zones.available.names, 0, local.az_count)

  # One NAT gateway (dev cost saving) or one per AZ (prod HA). Private route
  # tables track the NAT count: a single shared table when single_nat_gateway,
  # otherwise one per AZ so each private subnet egresses via its zonal NAT.
  nat_gateway_count = var.single_nat_gateway ? 1 : local.az_count

  # CNA web target port; kept aligned with the workload's compute module by
  # scripts/ci/test_database_tier_network.py. ALB health checks use this port too.
  web_target_port = 3000

  # ─── Deploy-role permissions boundary (board AWS ARCH-10) ──────────────────
  # Every IAM role this stack creates must carry this boundary: the deploy
  # role's iam:CreateRole grant is conditioned on iam:PermissionsBoundary
  # equalling exactly this ARN (modules/identity/main.tf), so a role created
  # without it is denied. The policy itself is created, and kept out of the
  # deploy role's reach, by scripts/Initialize-CnaAwsGitHubSecrets.ps1 before
  # the first apply — Terraform never manages its own ceiling.
  permissions_boundary_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/${local.name_prefix}-deploy-boundary"
}
