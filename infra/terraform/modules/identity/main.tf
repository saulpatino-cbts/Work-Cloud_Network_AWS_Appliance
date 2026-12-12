# =============================================================================
# Identity — KMS customer-managed key, ECS roles, GitHub OIDC deploy role
# (source: migrate/iam.tf). Mirrors the Azure identity module (Key Vault + KMS,
# managed identity + IAM roles).
# =============================================================================

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

# ─── Customer-managed KMS key ─────────────────────────────────────────────────
resource "aws_kms_key" "this" {
  description             = "${var.name_prefix} customer-managed key (S3, RDS, CloudWatch Logs, SNS, Secrets Manager)"
  enable_key_rotation     = true
  deletion_window_in_days = var.kms_deletion_window_days

  # Set inline, not through a separate aws_kms_key_policy resource: inline, the
  # policy is applied atomically at CreateKey, so the key never exists with the
  # default policy while a log group or the alarm topic is being created against
  # it. `policy` is updated in place (PutKeyPolicy) and does not replace the key.
  # Never configure both this argument and an aws_kms_key_policy resource for the
  # same key — the provider documents that combination as causing inconsistency.
  policy = data.aws_iam_policy_document.kms_key.json

  tags = merge(var.tags, { Name = "${var.name_prefix}-key" })
}

resource "aws_kms_alias" "this" {
  name          = "alias/${var.name_prefix}-key"
  target_key_id = aws_kms_key.this.key_id
}

# ─── Key policy (board AWS ARCH-02) ───────────────────────────────────────────
# Declared explicitly. With no policy AWS applies the default one — a single
# statement giving the account root `kms:*`, which only enables IAM policies to
# grant access. That covers S3 and RDS, which use the key as the caller, but not
# a service that uses the key under its own service principal: CloudWatch Logs
# and SNS read the KEY policy, and an IAM policy on a role cannot substitute.
# Without the two service statements below, associating this key with a log group
# or with the alarm topic is unsupported.
#
# Secrets Manager is deliberately NOT given a service statement of its own, even
# though modules/runtime now encrypts all six secrets with this key (board AWS
# ARCH-05). It does not need one: Secrets Manager performs GenerateDataKey and
# Decrypt as the CALLING principal, not under a secretsmanager.amazonaws.com
# service principal, so what authorises a secret read is the reader's IAM policy
# plus the EnableIamUserPermissions statement below that lets IAM delegate at
# all. Every principal that touches these secrets already has it:
#   * aws_iam_role.ecs_task_execution — kms:Decrypt (ReadNamespacedSecrets
#     fetches the container secrets at task start);
#   * aws_iam_role.ecs_task          — kms:Decrypt, kms:GenerateDataKey;
#   * aws_iam_role.github_deploy     — kms:* in InfraManagement, which is what
#     CreateSecret/UpdateSecret/PutSecretValue need to wrap the data key.
# Adding a secretsmanager.amazonaws.com statement would grant nothing real and
# would read as a control that exists; scripts/ci/test_kms_key_policy.py pins
# the three IAM grants above instead.
#
# If this policy is ever removed from the configuration, AWS reverts the key to
# the default policy (account root only), which silently breaks every
# CMK-encrypted log group and the alarm topic. Do not delete it to "simplify".
data "aws_iam_policy_document" "kms_key" {
  # Keeps every IAM-based grant working (S3, RDS, the ECS roles, the deploy
  # role) and keeps the key manageable — dropping it would trip the
  # policy-lockout safety check and leave nobody able to administer the key.
  # Byte-equivalent to the default policy statement, so
  # bypass_policy_lockout_safety_check stays unset.
  statement {
    sid       = "EnableIamUserPermissions"
    effect    = "Allow"
    actions   = ["kms:*"]
    resources = ["*"]

    principals {
      type        = "AWS"
      identifiers = ["arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"]
    }
  }

  # CloudWatch Logs encrypts log data as the REGIONAL service principal, so the
  # grant must name logs.<region>.amazonaws.com. The encryption-context
  # condition pins it to the log groups this deployment creates: their names are
  # deterministic from name_prefix, so the ARN wildcard is built in locals.tf the
  # same way the secret and bucket wildcards are, with no need to import the
  # concrete ARNs from the observability module.
  statement {
    sid    = "AllowCloudWatchLogs"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:Decrypt",
      "kms:ReEncrypt*",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["logs.${data.aws_region.current.name}.amazonaws.com"]
    }

    condition {
      test     = "ArnLike"
      variable = "kms:EncryptionContext:aws:logs:arn"
      values   = [local.cmk_log_group_arn_wildcard]
    }
  }

  # CloudWatch alarms publish to the CMK-encrypted alarm topic as
  # cloudwatch.amazonaws.com and need their own data key to encrypt the message.
  # aws:SourceAccount stops another account's alarms from reaching this key
  # through the shared service principal (the confused-deputy problem).
  #
  # AWS's generic confused-deputy guidance also recommends aws:SourceArn, which
  # would pin the grant to the alarm topic itself. It is deliberately NOT set
  # here: the CloudWatch-specific documentation does not confirm that CloudWatch
  # populates aws:SourceArn on this call, and a condition key the caller does not
  # send evaluates false and would silently stop every alarm notification.
  # Confirm during the first apply whether the key is populated, and add the
  # condition once that is observed rather than on the generic guidance alone.
  statement {
    sid    = "AllowCloudWatchAlarmsToPublish"
    effect = "Allow"
    actions = [
      "kms:GenerateDataKey*",
      "kms:Decrypt",
    ]
    resources = ["*"]

    principals {
      type        = "Service"
      identifiers = ["cloudwatch.amazonaws.com"]
    }

    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [data.aws_caller_identity.current.account_id]
    }
  }
}

# ─── ECS trust policy (shared by execution + task roles) ──────────────────────
data "aws_iam_policy_document" "ecs_assume" {
  statement {
    sid     = "EcsTasksAssume"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

# ─── ECS task execution role ──────────────────────────────────────────────────
# Used by the ECS agent to pull images, write logs, and fetch secrets.
resource "aws_iam_role" "ecs_task_execution" {
  name               = local.execution_role_name
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json

  tags = merge(var.tags, { Name = local.execution_role_name })
}

resource "aws_iam_role_policy_attachment" "ecs_task_execution_managed" {
  role       = aws_iam_role.ecs_task_execution.name
  policy_arn = "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

data "aws_iam_policy_document" "ecs_task_execution_secrets" {
  statement {
    sid       = "ReadNamespacedSecrets"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [local.secret_arn_wildcard]
  }

  statement {
    sid       = "DecryptWithCmk"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.this.arn]
  }
}

resource "aws_iam_role_policy" "ecs_task_execution_secrets" {
  name   = "${var.name_prefix}-ecs-execution-secrets"
  role   = aws_iam_role.ecs_task_execution.id
  policy = data.aws_iam_policy_document.ecs_task_execution_secrets.json
}

# ─── ECS task role (application identity) ─────────────────────────────────────
resource "aws_iam_role" "ecs_task" {
  name               = local.task_role_name
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json

  tags = merge(var.tags, { Name = local.task_role_name })
}

data "aws_iam_policy_document" "ecs_task_app" {
  statement {
    sid    = "ReadNamespacedSecrets"
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = [local.secret_arn_wildcard]
  }

  statement {
    sid    = "UseCmk"
    effect = "Allow"
    actions = [
      "kms:Decrypt",
      "kms:GenerateDataKey",
    ]
    resources = [aws_kms_key.this.arn]
  }

  statement {
    sid    = "ArtifactsBucketAccess"
    effect = "Allow"
    actions = [
      "s3:GetObject",
      "s3:PutObject",
      "s3:DeleteObject",
      "s3:ListBucket",
    ]
    resources = [
      local.artifacts_bucket_arn,
      local.artifacts_objects_arn,
    ]
  }
}

resource "aws_iam_role_policy" "ecs_task_app" {
  name   = "${var.name_prefix}-ecs-task-app"
  role   = aws_iam_role.ecs_task.id
  policy = data.aws_iam_policy_document.ecs_task_app.json
}

# Bedrock invoke permissions are produced by the ai module and attached here so
# the task role stays the single application identity (avoids a second role).
resource "aws_iam_role_policy" "ecs_task_bedrock" {
  count  = var.task_bedrock_policy_json != null ? 1 : 0
  name   = "${var.name_prefix}-ecs-task-bedrock"
  role   = aws_iam_role.ecs_task.id
  policy = var.task_bedrock_policy_json
}

# X-Ray daemon needs xray:PutTraceSegments + xray:PutTelemetryRecords.
# Attached to the task role so the sidecar inherits it.
resource "aws_iam_role_policy" "ecs_task_xray" {
  count = var.enable_xray ? 1 : 0
  name  = "${var.name_prefix}-ecs-task-xray"
  role  = aws_iam_role.ecs_task.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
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
      }
    ]
  })
}

# ─── GitHub Actions OIDC deploy role ──────────────────────────────────────────
# thumbprint_list is intentionally omitted (TODO.md T-203). AWS provider 5.x
# validates GitHub's OIDC endpoint against its own trusted CA store, so the
# legacy thumbprint is no longer required. This absence is deliberate — do not
# "fix" it by adding one back.
#
# In particular, do not copy the value from the superseded migrate/ root:
# migrate/iam.tf sets thumbprint_list to a placeholder of forty `f`s, which is
# not a real thumbprint and never was. migrate/ is queued for retirement in
# TODO.md T-401.
#
# Deploy note: AWS permits exactly ONE GitHub OIDC provider per account. If the
# target account already has one — likely if anything else in the org deploys
# from GitHub Actions — this resource must be imported rather than created, or
# the duplicate create fails the entire apply:
#
#   terraform import module.identity.aws_iam_openid_connect_provider.github \
#     arn:aws:iam::<account-id>:oidc-provider/token.actions.githubusercontent.com
resource "aws_iam_openid_connect_provider" "github" {
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]

  tags = merge(var.tags, { Name = "${var.name_prefix}-github-oidc" })
}

data "aws_iam_policy_document" "github_assume" {
  statement {
    sid     = "GitHubOidc"
    effect  = "Allow"
    actions = ["sts:AssumeRoleWithWebIdentity"]

    principals {
      type        = "Federated"
      identifiers = [aws_iam_openid_connect_provider.github.arn]
    }

    condition {
      test     = "StringEquals"
      variable = "token.actions.githubusercontent.com:aud"
      values   = ["sts.amazonaws.com"]
    }

    # Trust is scoped to the subjects that actually deploy, not every branch/PR
    # (review AWS-F-03 / REVIEW.md R-011). `repo:...:*` let any branch or pull
    # request assume this near-admin role; restrict to the default branch and the
    # deploy environments. Widen deliberately via var.deploy_trusted_subjects if
    # a reusable workflow or another ref ever needs it — never back to `*`.
    condition {
      test     = "StringLike"
      variable = "token.actions.githubusercontent.com:sub"
      values   = local.deploy_trusted_subjects
    }
  }
}

resource "aws_iam_role" "github_deploy" {
  name               = local.deploy_role_name
  assume_role_policy = data.aws_iam_policy_document.github_assume.json

  tags = merge(var.tags, { Name = local.deploy_role_name })
}

# Deploy write permissions — ECS is scoped to Project-tagged resources; the
# broader infra actions are required for a full Terraform apply of this stack.
#
# ECS needs three statements because one tag-scoped `ecs:*` cannot work on its
# own: a create call has no resource tag yet (IAM evaluates aws:RequestTag on
# it, never aws:ResourceTag), and Describe*/List* calls carry no resource at
# all, so both would be denied and the first apply — and 210's migrator
# run-task — would fail. Mutations of existing resources stay tag-scoped.
resource "aws_iam_policy" "deploy_write" {
  name = "${var.name_prefix}-deploy-write"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ECSCreateTagged"
        Effect = "Allow"
        Action = [
          "ecs:CreateCluster",
          "ecs:CreateService",
          "ecs:RegisterTaskDefinition",
          "ecs:RunTask",
          "ecs:TagResource",
        ]
        Resource = ["*"]
        Condition = {
          StringEquals = { "aws:RequestTag/Project" = var.project_name }
        }
      },
      {
        Sid    = "ECSRead"
        Effect = "Allow"
        Action = [
          "ecs:Describe*",
          "ecs:List*",
          "ecs:DeregisterTaskDefinition",
        ]
        Resource = ["*"]
      },
      {
        Sid      = "ECSTagScoped"
        Effect   = "Allow"
        Action   = ["ecs:*"]
        Resource = ["*"]
        Condition = {
          StringEquals = { "aws:ResourceTag/Project" = var.project_name }
        }
      },
      {
        Sid    = "InfraManagement"
        Effect = "Allow"
        Action = [
          "ec2:*",
          "elasticloadbalancing:*",
          "rds:*",
          "secretsmanager:*",
          "cloudfront:*",
          "wafv2:*",
          "logs:*",
          "iam:*",
          "kms:*",
          "cloudwatch:*",
          "application-autoscaling:*",
          # ECS Service Connect registers the api in a Cloud Map HTTP namespace
          # the compute module creates (web -> api private path). Scoped to
          # the namespace/service lifecycle Terraform and ECS actually drive.
          "servicediscovery:CreateHttpNamespace",
          "servicediscovery:GetNamespace",
          "servicediscovery:DeleteNamespace",
          "servicediscovery:ListNamespaces",
          "servicediscovery:GetOperation",
          "servicediscovery:CreateService",
          "servicediscovery:GetService",
          "servicediscovery:DeleteService",
          "servicediscovery:ListServices",
          "servicediscovery:TagResource",
          "servicediscovery:UntagResource",
          "servicediscovery:ListTagsForResource",
          "bedrock:*",
          "sns:*",
          "xray:*",
          "tag:GetResources",
        ]
        Resource = ["*"]
      },
      {
        Sid    = "DeploymentBuckets"
        Effect = "Allow"
        Action = ["s3:*"]
        Resource = [
          local.artifacts_bucket_arn,
          local.artifacts_objects_arn,
          local.logs_bucket_arn,
          local.logs_objects_arn,
        ]
      },
      {
        Sid      = "StateBucketAdministration"
        Effect   = "Allow"
        Action   = ["s3:CreateBucket", "s3:GetBucketLocation", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutPublicAccessBlock"]
        Resource = [local.state_bucket_arn]
      },
      {
        Sid    = "ListEnvironmentState"
        Effect = "Allow"
        Action = ["s3:ListBucket", "s3:ListBucketVersions"]
        # This bucket is isolated per client/environment; no s3:prefix
        # condition so backend HeadBucket probes are not denied.
        Resource = [local.state_bucket_arn]
      },
      {
        Sid      = "ReadWriteEnvironmentState"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:DeleteObject", "s3:DeleteObjectVersion"]
        Resource = [local.state_objects_arn]
      },
      {
        Sid      = "LockTableAdministration"
        Effect   = "Allow"
        Action   = ["dynamodb:DescribeTable", "dynamodb:CreateTable", "dynamodb:TagResource"]
        Resource = [local.state_lock_arn]
      },
      {
        Sid      = "EnvironmentStateLockItems"
        Effect   = "Allow"
        Action   = ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]
        Resource = [local.state_lock_arn]
        Condition = {
          "ForAllValues:StringLike" = {
            "dynamodb:LeadingKeys" = ["${local.state_lock_key_prefix}*"]
          }
        }
      },
      {
        Sid      = "DeleteEnvironmentStateBackend"
        Effect   = "Allow"
        Action   = ["s3:DeleteBucket", "s3:DeleteObject", "s3:DeleteObjectVersion", "dynamodb:DeleteTable"]
        Resource = [local.state_bucket_arn, local.state_objects_arn, local.state_lock_arn]
        Condition = {
          StringEquals = {
            "aws:PrincipalTag/Environment" = var.environment == "prod" ? ["Prod", "prod"] : ["Dev", "dev"]
          }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "deploy_write" {
  role       = aws_iam_role.github_deploy.name
  policy_arn = aws_iam_policy.deploy_write.arn
}
