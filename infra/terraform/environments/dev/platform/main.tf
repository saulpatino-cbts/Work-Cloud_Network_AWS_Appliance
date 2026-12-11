# =============================================================================
# Platform networking — authored inline per environment (NOT a reusable module),
# mirroring the Azure platform env. Source: migrate/vpc.tf, migrate/security_groups.tf.
# =============================================================================

# ─── Availability zones ───────────────────────────────────────────────────────
# Zones that exist in var.region and need no opt-in; the locals take the first
# az_count of them (names are returned sorted) unless var.availability_zones
# pins a list.
data "aws_availability_zones" "available" {
  state = "available"

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

# ─── VPC + Internet Gateway ───────────────────────────────────────────────────
resource "aws_vpc" "this" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true

  tags = { Name = "${local.name_prefix}-vpc" }
}

resource "aws_internet_gateway" "this" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${local.name_prefix}-igw" }
}

# ─── Subnets ──────────────────────────────────────────────────────────────────
resource "aws_subnet" "public" {
  count                   = length(var.subnet_public_cidrs)
  vpc_id                  = aws_vpc.this.id
  cidr_block              = var.subnet_public_cidrs[count.index]
  availability_zone       = local.availability_zones[count.index]
  map_public_ip_on_launch = false

  tags = { Name = "${local.name_prefix}-public-${local.availability_zones[count.index]}" }
}

resource "aws_subnet" "app" {
  count             = length(var.subnet_app_cidrs)
  vpc_id            = aws_vpc.this.id
  cidr_block        = var.subnet_app_cidrs[count.index]
  availability_zone = local.availability_zones[count.index]

  tags = { Name = "${local.name_prefix}-app-${local.availability_zones[count.index]}" }
}

resource "aws_subnet" "database" {
  count             = length(var.subnet_database_cidrs)
  vpc_id            = aws_vpc.this.id
  cidr_block        = var.subnet_database_cidrs[count.index]
  availability_zone = local.availability_zones[count.index]

  tags = { Name = "${local.name_prefix}-db-${local.availability_zones[count.index]}" }
}

# ─── NAT gateways ─────────────────────────────────────────────────────────────
resource "aws_eip" "nat" {
  count  = local.nat_gateway_count
  domain = "vpc"

  tags = { Name = "${local.name_prefix}-nat-eip-${count.index}" }
}

resource "aws_nat_gateway" "this" {
  count         = local.nat_gateway_count
  allocation_id = aws_eip.nat[count.index].id
  subnet_id     = aws_subnet.public[count.index].id

  tags       = { Name = "${local.name_prefix}-nat-${count.index}" }
  depends_on = [aws_internet_gateway.this]
}

# ─── Route tables ─────────────────────────────────────────────────────────────
resource "aws_route_table" "public" {
  vpc_id = aws_vpc.this.id

  tags = { Name = "${local.name_prefix}-rt-public" }
}

resource "aws_route" "public_internet" {
  route_table_id         = aws_route_table.public.id
  destination_cidr_block = "0.0.0.0/0"
  gateway_id             = aws_internet_gateway.this.id
}

resource "aws_route_table_association" "public" {
  count          = length(aws_subnet.public)
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_route_table" "private" {
  count  = local.nat_gateway_count
  vpc_id = aws_vpc.this.id

  tags = { Name = "${local.name_prefix}-rt-private-${count.index}" }
}

resource "aws_route" "private_nat" {
  count                  = local.nat_gateway_count
  route_table_id         = aws_route_table.private[count.index].id
  destination_cidr_block = "0.0.0.0/0"
  nat_gateway_id         = aws_nat_gateway.this[count.index].id
}

resource "aws_route_table_association" "app" {
  count          = length(aws_subnet.app)
  subnet_id      = aws_subnet.app[count.index].id
  route_table_id = aws_route_table.private[var.single_nat_gateway ? 0 : count.index].id
}

resource "aws_route_table_association" "database" {
  count          = length(aws_subnet.database)
  subnet_id      = aws_subnet.database[count.index].id
  route_table_id = aws_route_table.private[var.single_nat_gateway ? 0 : count.index].id
}

# ─── Security groups (no inline rules; standalone rule resources per spec §12.5) ─
resource "aws_security_group" "alb" {
  name_prefix = "${local.name_prefix}-alb-"
  vpc_id      = aws_vpc.this.id
  description = "ALB - inbound from CloudFront origin-facing edge servers only (see restrict_alb_ingress_to_cloudfront)"

  tags = { Name = "${local.name_prefix}-sg-alb" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group" "app" {
  name_prefix = "${local.name_prefix}-app-"
  vpc_id      = aws_vpc.this.id
  description = "ECS tasks - allow traffic from the ALB"

  tags = { Name = "${local.name_prefix}-sg-app" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_security_group" "database" {
  name_prefix = "${local.name_prefix}-db-"
  vpc_id      = aws_vpc.this.id
  description = "RDS - allow PostgreSQL from the app tier only"

  tags = { Name = "${local.name_prefix}-sg-db" }

  lifecycle {
    create_before_destroy = true
  }
}

# ALB ingress. Default (restrict_alb_ingress_to_cloudfront = true): 443 from the
# AWS-managed CloudFront origin-facing prefix list only, and port 80 not opened
# at all — the distribution reaches this origin with origin_protocol_policy
# "https-only" and no viewer ever talks to the ALB directly, so the listener's
# 80->443 redirect has no caller. The ALB then answers only from CloudFront edge
# servers (any distribution), so its DNS name is no longer reachable from an
# arbitrary client.
#
# This narrows the path; it is not the complete control. The managed prefix list
# covers the origin-facing ranges of EVERY CloudFront distribution worldwide, and
# the WAF web ACL here is CLOUDFRONT-scoped and attached to this distribution
# only, so someone who creates their own distribution pointing at this ALB's DNS
# name still reaches the app with no WAF in front of it. Closing that needs a
# secret origin header enforced at the ALB. It is tracked separately and
# deliberately not implemented here: it collides with AWS ARCH-03 (issue #72),
# which rewrites the CloudFront origin configuration.
#
# Quota: a rule referencing a managed prefix list consumes that list's weight
# against the inbound rules-per-security-group quota. The CloudFront list weighs
# 55 against a default quota of 60, so this group has 5 inbound rules spare.
#
# IPv4 only today: aws_lb.this sets no ip_address_type, so the ALB has no IPv6
# listeners and this IPv4 prefix list is the whole ingress path. Setting
# ip_address_type = "dualstack" later would ALSO require an ingress rule for
# com.amazonaws.global.ipv6.cloudfront.origin-facing (weight 55, counted against
# the separate IPv6 inbound quota) or the IPv6 path would be silently dead.
data "aws_ec2_managed_prefix_list" "cloudfront_origin_facing" {
  count = var.restrict_alb_ingress_to_cloudfront ? 1 : 0
  name  = "com.amazonaws.global.cloudfront.origin-facing"
}

resource "aws_vpc_security_group_ingress_rule" "alb_https_cloudfront" {
  count             = var.restrict_alb_ingress_to_cloudfront ? 1 : 0
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS from CloudFront origin-facing edge servers only"
  prefix_list_id    = data.aws_ec2_managed_prefix_list.cloudfront_origin_facing[0].id
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

# The open pair below exists only when the restriction is deliberately turned
# off: a deployment that runs without CloudFront, or direct origin access while
# debugging. The moved blocks keep the pre-restriction state addresses.
moved {
  from = aws_vpc_security_group_ingress_rule.alb_https
  to   = aws_vpc_security_group_ingress_rule.alb_https[0]
}

moved {
  from = aws_vpc_security_group_ingress_rule.alb_http
  to   = aws_vpc_security_group_ingress_rule.alb_http[0]
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  count             = var.restrict_alb_ingress_to_cloudfront ? 0 : 1
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS from the internet"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  count             = var.restrict_alb_ingress_to_cloudfront ? 0 : 1
  security_group_id = aws_security_group.alb.id
  description       = "HTTP from the internet (redirected to HTTPS)"
  cidr_ipv4         = "0.0.0.0/0"
  from_port         = 80
  to_port           = 80
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "alb_all" {
  security_group_id = aws_security_group.alb.id
  description       = "All outbound"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# App ingress: all traffic from the ALB security group. The task-to-task rule
# on the api port (web -> api over Service Connect) is owned by the workload's
# compute module, next to the service that needs it.
resource "aws_vpc_security_group_ingress_rule" "app_from_alb" {
  security_group_id            = aws_security_group.app.id
  description                  = "All from the ALB"
  referenced_security_group_id = aws_security_group.alb.id
  ip_protocol                  = "-1"
}

resource "aws_vpc_security_group_egress_rule" "app_all" {
  security_group_id = aws_security_group.app.id
  description       = "All outbound"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# Database ingress: PostgreSQL from the app security group only.
resource "aws_vpc_security_group_ingress_rule" "database_from_app" {
  security_group_id            = aws_security_group.database.id
  description                  = "PostgreSQL from the app tier"
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 5432
  to_port                      = 5432
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "database_all" {
  security_group_id = aws_security_group.database.id
  description       = "All outbound"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# ─── VPC Flow Logs ────────────────────────────────────────────────────────────
resource "aws_cloudwatch_log_group" "flow" {
  name              = "/vpc/flow-logs/${local.name_prefix}"
  retention_in_days = var.flow_log_retention_days

  tags = { Name = "${local.name_prefix}-flow-logs" }
}

data "aws_iam_policy_document" "flow_assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["vpc-flow-logs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "flow" {
  name               = "${local.name_prefix}-vpc-flow-logs"
  assume_role_policy = data.aws_iam_policy_document.flow_assume.json

  tags = { Name = "${local.name_prefix}-vpc-flow-logs" }
}

data "aws_iam_policy_document" "flow_permissions" {
  statement {
    effect = "Allow"
    actions = [
      "logs:CreateLogGroup",
      "logs:CreateLogStream",
      "logs:PutLogEvents",
      "logs:DescribeLogGroups",
      "logs:DescribeLogStreams",
    ]
    resources = ["${aws_cloudwatch_log_group.flow.arn}:*"]
  }
}

resource "aws_iam_role_policy" "flow" {
  name   = "${local.name_prefix}-vpc-flow-logs"
  role   = aws_iam_role.flow.id
  policy = data.aws_iam_policy_document.flow_permissions.json
}

resource "aws_flow_log" "this" {
  iam_role_arn         = aws_iam_role.flow.arn
  log_destination      = aws_cloudwatch_log_group.flow.arn
  log_destination_type = "cloud-watch-logs"
  traffic_type         = "ALL"
  vpc_id               = aws_vpc.this.id

  tags = { Name = "${local.name_prefix}-flow-log" }
}

# ─── VPC Endpoints ────────────────────────────────────────────────────────────
# Mirrors Azure's private endpoints for storage, Key Vault, and AI Foundry.
# Traffic to AWS services stays within the VPC (no public internet traversal).

# Security group for interface endpoints (HTTPS from app tier).
resource "aws_security_group" "vpc_endpoints" {
  count       = var.enable_vpc_endpoints ? 1 : 0
  name_prefix = "${local.name_prefix}-vpce-"
  vpc_id      = aws_vpc.this.id
  description = "VPC interface endpoints - HTTPS from app/database subnets"

  tags = { Name = "${local.name_prefix}-sg-vpce" }

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_vpc_security_group_ingress_rule" "vpce_https_from_app" {
  count                        = var.enable_vpc_endpoints ? 1 : 0
  security_group_id            = aws_security_group.vpc_endpoints[0].id
  description                  = "HTTPS from app tier"
  referenced_security_group_id = aws_security_group.app.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_ingress_rule" "vpce_https_from_db" {
  count                        = var.enable_vpc_endpoints ? 1 : 0
  security_group_id            = aws_security_group.vpc_endpoints[0].id
  description                  = "HTTPS from database tier (for RDS IAM auth / Secrets Manager)"
  referenced_security_group_id = aws_security_group.database.id
  from_port                    = 443
  to_port                      = 443
  ip_protocol                  = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "vpce_all" {
  count             = var.enable_vpc_endpoints ? 1 : 0
  security_group_id = aws_security_group.vpc_endpoints[0].id
  description       = "All outbound"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "-1"
}

# ─── Gateway Endpoint: S3 ─────────────────────────────────────────────────────
# Free, no hourly charge. Routes S3 traffic through the VPC rather than NAT.
resource "aws_vpc_endpoint" "s3" {
  count        = var.enable_vpc_endpoints ? 1 : 0
  vpc_id       = aws_vpc.this.id
  service_name = "com.amazonaws.${var.region}.s3"

  vpc_endpoint_type = "Gateway"
  route_table_ids = concat(
    aws_route_table.private[*].id,
    [aws_route_table.public.id],
  )

  tags = { Name = "${local.name_prefix}-vpce-s3" }
}

# ─── Gateway Endpoint: DynamoDB ───────────────────────────────────────────────
# Free. Used by Terraform state locking (DynamoDB lock table).
resource "aws_vpc_endpoint" "dynamodb" {
  count        = var.enable_vpc_endpoints ? 1 : 0
  vpc_id       = aws_vpc.this.id
  service_name = "com.amazonaws.${var.region}.dynamodb"

  vpc_endpoint_type = "Gateway"
  route_table_ids = concat(
    aws_route_table.private[*].id,
    [aws_route_table.public.id],
  )

  tags = { Name = "${local.name_prefix}-vpce-dynamodb" }
}

# ─── Interface Endpoint: Secrets Manager ──────────────────────────────────────
# ECS tasks fetch secrets at launch via Secrets Manager. Without this endpoint,
# traffic goes through NAT (cost + latency). Mirrors Azure Key Vault PE.
resource "aws_vpc_endpoint" "secretsmanager" {
  count              = var.enable_vpc_endpoints ? 1 : 0
  vpc_id             = aws_vpc.this.id
  service_name       = "com.amazonaws.${var.region}.secretsmanager"
  vpc_endpoint_type  = "Interface"
  subnet_ids         = aws_subnet.app[*].id
  security_group_ids = [aws_security_group.vpc_endpoints[0].id]

  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-secretsmanager" }
}

# ─── Interface Endpoint: CloudWatch Logs ──────────────────────────────────────
# ECS awslogs driver pushes logs to CloudWatch. Without this endpoint, log
# writes traverse NAT. Mirrors Azure diagnostic settings over PE.
resource "aws_vpc_endpoint" "logs" {
  count              = var.enable_vpc_endpoints ? 1 : 0
  vpc_id             = aws_vpc.this.id
  service_name       = "com.amazonaws.${var.region}.logs"
  vpc_endpoint_type  = "Interface"
  subnet_ids         = aws_subnet.app[*].id
  security_group_ids = [aws_security_group.vpc_endpoints[0].id]

  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-logs" }
}

# ─── Interface Endpoint: ECR API (optional) ───────────────────────────────────
# Only useful when images live in a private ECR registry; the appliance pulls
# from Docker Hub and ECR Public via the NAT gateway, which these endpoints do
# not serve. Two endpoints are needed when enabled: ecr.api + ecr.dkr.
resource "aws_vpc_endpoint" "ecr_api" {
  count              = var.enable_vpc_endpoints && var.enable_ecr_endpoints ? 1 : 0
  vpc_id             = aws_vpc.this.id
  service_name       = "com.amazonaws.${var.region}.ecr.api"
  vpc_endpoint_type  = "Interface"
  subnet_ids         = aws_subnet.app[*].id
  security_group_ids = [aws_security_group.vpc_endpoints[0].id]

  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-ecr-api" }
}

# ─── Interface Endpoint: ECR Docker (optional, see ECR API) ───────────────────
resource "aws_vpc_endpoint" "ecr_dkr" {
  count              = var.enable_vpc_endpoints && var.enable_ecr_endpoints ? 1 : 0
  vpc_id             = aws_vpc.this.id
  service_name       = "com.amazonaws.${var.region}.ecr.dkr"
  vpc_endpoint_type  = "Interface"
  subnet_ids         = aws_subnet.app[*].id
  security_group_ids = [aws_security_group.vpc_endpoints[0].id]

  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-ecr-dkr" }
}

# ─── Interface Endpoint: Bedrock Runtime ──────────────────────────────────────
# AI inference calls (InvokeModel) stay within VPC. Mirrors Azure AI Foundry PE.
resource "aws_vpc_endpoint" "bedrock_runtime" {
  count              = var.enable_vpc_endpoints ? 1 : 0
  vpc_id             = aws_vpc.this.id
  service_name       = "com.amazonaws.${var.region}.bedrock-runtime"
  vpc_endpoint_type  = "Interface"
  subnet_ids         = aws_subnet.app[*].id
  security_group_ids = [aws_security_group.vpc_endpoints[0].id]

  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-bedrock-runtime" }
}

# ─── Interface Endpoint: STS ──────────────────────────────────────────────────
# ECS task role credential exchange uses STS. Keeps IAM auth private.
resource "aws_vpc_endpoint" "sts" {
  count              = var.enable_vpc_endpoints ? 1 : 0
  vpc_id             = aws_vpc.this.id
  service_name       = "com.amazonaws.${var.region}.sts"
  vpc_endpoint_type  = "Interface"
  subnet_ids         = aws_subnet.app[*].id
  security_group_ids = [aws_security_group.vpc_endpoints[0].id]

  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-sts" }
}

# ─── Interface Endpoint: X-Ray ────────────────────────────────────────────────
# X-Ray daemon sidecar sends trace segments. Keeps tracing traffic private.
resource "aws_vpc_endpoint" "xray" {
  count              = var.enable_vpc_endpoints ? 1 : 0
  vpc_id             = aws_vpc.this.id
  service_name       = "com.amazonaws.${var.region}.xray"
  vpc_endpoint_type  = "Interface"
  subnet_ids         = aws_subnet.app[*].id
  security_group_ids = [aws_security_group.vpc_endpoints[0].id]

  private_dns_enabled = true

  tags = { Name = "${local.name_prefix}-vpce-xray" }
}

