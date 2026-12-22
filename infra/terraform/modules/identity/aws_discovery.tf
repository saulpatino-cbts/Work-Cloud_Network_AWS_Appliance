locals {
  api_task_role_name = "${var.name_prefix}-ecs-api-task"
  discovery_role_arn = "arn:${data.aws_partition.current.partition}:iam::*:role/${var.aws_discovery_role_name}"
  ecs_task_xray_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid    = "XRayDaemonWrite"
      Effect = "Allow"
      Action = [
        "xray:PutTraceSegments",
        "xray:PutTelemetryRecords",
        "xray:GetSamplingRules",
        "xray:GetSamplingTargets",
        "xray:GetSamplingStatisticSummaries",
      ]
      Resource = ["*"]
    }]
  })
}

# Keep the existing web and migration identity out of the discovery grant,
# including on upgrades while tasks from their old revisions are still alive.
resource "aws_iam_role" "ecs_api_task" {
  name                 = local.api_task_role_name
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume.json
  permissions_boundary = local.permissions_boundary_arn

  tags = merge(var.tags, { Name = local.api_task_role_name })
}

resource "aws_iam_role_policy" "ecs_api_task_app" {
  name   = "${var.name_prefix}-ecs-task-app"
  role   = aws_iam_role.ecs_api_task.id
  policy = data.aws_iam_policy_document.ecs_task_app.json
}

resource "aws_iam_role_policy" "ecs_api_task_bedrock" {
  count  = var.attach_task_bedrock_policy ? 1 : 0
  name   = "${var.name_prefix}-ecs-task-bedrock"
  role   = aws_iam_role.ecs_api_task.id
  policy = var.task_bedrock_policy_json
}

resource "aws_iam_role_policy" "ecs_api_task_xray" {
  count  = var.enable_xray ? 1 : 0
  name   = "${var.name_prefix}-ecs-task-xray"
  role   = aws_iam_role.ecs_api_task.id
  policy = local.ecs_task_xray_policy
}

resource "aws_iam_role_policy" "ecs_api_task_discovery" {
  name = "${var.name_prefix}-ecs-api-discovery"
  role = aws_iam_role.ecs_api_task.id

  # Never constrain sts:ExternalId here or in the boundary. The client's trust
  # policy must enforce it, and Core's verification must reach that policy.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat([
      {
        Sid      = "AssumeClientScannerRoles"
        Effect   = "Allow"
        Action   = "sts:AssumeRole"
        Resource = local.discovery_role_arn
      },
      {
        Sid      = "IdentifyCaller"
        Effect   = "Allow"
        Action   = "sts:GetCallerIdentity"
        Resource = "*"
      },
      {
        Sid      = "NeverAssumeIntoOwnAccount"
        Effect   = "Deny"
        Action   = "sts:AssumeRole"
        Resource = "*"
        Condition = {
          StringEquals = { "aws:ResourceAccount" = data.aws_caller_identity.current.account_id }
        }
      },
      ], var.aws_discovery_vendor_hosted ? [
      {
        Sid      = "NeverAssumeIntoOwnOrganization"
        Effect   = "Deny"
        Action   = "sts:AssumeRole"
        Resource = "*"
        Condition = {
          StringEquals = { "aws:ResourceOrgID" = "$${aws:PrincipalOrgID}" }
        }
      }
    ] : [])
  })
}
