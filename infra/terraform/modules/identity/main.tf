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
#   * aws_iam_role.ecs_task_execution and .ecs_api_task_execution — kms:Decrypt
#     (ReadNamespacedSecrets fetches the container secrets at task start);
#   * aws_iam_role.ecs_task and .ecs_api_task — kms:Decrypt, kms:GenerateDataKey;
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
  name                 = local.execution_role_name
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume.json
  permissions_boundary = local.permissions_boundary_arn

  tags = merge(var.tags, { Name = local.execution_role_name })
}

# AWS #174 replaced the AmazonECSTaskExecutionRolePolicy attachment, which
# grants ecr:BatchGetImage and ecr:GetDownloadUrlForLayer on every repository
# in every account that allows it, with exactly what the agent needs: log
# writes to this appliance's /ecs/<name_prefix>/* groups and, only when the
# core's catalog v2 vendor ECR repository is configured (image_repository),
# a pull from that one repository. Docker Hub pulls use
# repositoryCredentials, read by ecs_task_execution_secrets below, and the
# X-Ray sidecar comes from public.ecr.aws, which needs no IAM grant.
# A cross-account repository also needs the VENDOR's repository policy to
# allow this role (and the vendor key policy, if the repository uses a CMK):
# an owner action outside this repository.
data "aws_iam_policy_document" "ecs_task_execution_pull" {
  statement {
    sid       = "WriteContainerLogs"
    effect    = "Allow"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [local.cmk_log_group_arn_wildcard]
  }

  dynamic "statement" {
    for_each = local.image_repository_arn == null ? [] : [local.image_repository_arn]
    content {
      sid       = "VendorEcrAuthorization"
      effect    = "Allow"
      actions   = ["ecr:GetAuthorizationToken"]
      resources = ["*"]
    }
  }

  dynamic "statement" {
    for_each = local.image_repository_arn == null ? [] : [local.image_repository_arn]
    content {
      sid    = "PullVendorRepositoryOnly"
      effect = "Allow"
      actions = [
        "ecr:BatchCheckLayerAvailability",
        "ecr:BatchGetImage",
        "ecr:GetDownloadUrlForLayer",
      ]
      resources = [statement.value]
    }
  }
}

resource "aws_iam_role_policy" "ecs_task_execution_pull" {
  name   = "${var.name_prefix}-ecs-execution-pull"
  role   = aws_iam_role.ecs_task_execution.id
  policy = data.aws_iam_policy_document.ecs_task_execution_pull.json
}

# One document per tier (local.ecs_secret_arns): the api's execution role
# reads every container secret but the cloud credential keyring (AWS #231).
data "aws_iam_policy_document" "ecs_task_execution_secrets" {
  for_each = local.ecs_secret_arns

  statement {
    sid       = "ReadNamespacedSecrets"
    effect    = "Allow"
    actions   = ["secretsmanager:GetSecretValue"]
    resources = concat(each.value, [local.dockerhub_pull_secret_arn])
  }

  statement {
    sid       = "DecryptWithCmk"
    effect    = "Allow"
    actions   = ["kms:Decrypt"]
    resources = [aws_kms_key.this.arn]
  }

  # Board AWS ARCH-14 (#83). The awslogs driver writes the containers' stdout
  # to the CMK-encrypted /ecs/<name_prefix>/* log groups as THIS role.
  # The pull policy above grants logs:PutLogEvents but no KMS
  # action, and the key policy's AllowCloudWatchLogs statement names the logs
  # service principal, not the caller. CloudWatch Logs documents the caller
  # half separately ("Step 3: Set permissions on the calling IAM principal",
  # https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html,
  # retrieved 2026-12-21, re-checked 2026-12-26): a principal that calls PutLogEvents on a log group
  # encrypted with a customer managed key "needs additional AWS KMS
  # permissions", and its IAM form is exactly these five actions on the key ARN
  # with kms:ViaService = logs.<region>.amazonaws.com. The key policy's
  # EnableIamUserPermissions statement is what lets this identity policy take
  # effect, and the deploy boundary's ServiceCeiling allows kms:*.
  #
  # Scoped to the one key and to calls CloudWatch Logs makes in this Region.
  # Deliberately NOT narrowed further with kms:EncryptionContext:aws:logs:arn:
  # that page documents the encryption context for the logs SERVICE PRINCIPAL
  # grant (the key policy uses it), not for this caller grant, whose documented
  # example carries ViaService only; and kms:Describe* (DescribeKey) carries no
  # encryption context at all, so the condition would deny it. A condition the
  # request does not carry fails closed — every container log line would be
  # lost silently. Whether a line actually lands stays a first-deploy check.
  statement {
    sid    = "UseCmkForEncryptedLogGroups"
    effect = "Allow"
    actions = [
      "kms:Encrypt",
      "kms:ReEncrypt*",
      "kms:Decrypt",
      "kms:GenerateDataKey*",
      "kms:Describe*",
    ]
    resources = [aws_kms_key.this.arn]

    condition {
      test     = "StringEquals"
      variable = "kms:ViaService"
      values   = ["logs.${data.aws_region.current.name}.amazonaws.com"]
    }
  }
}

resource "aws_iam_role_policy" "ecs_task_execution_secrets" {
  name   = "${var.name_prefix}-ecs-execution-secrets"
  role   = aws_iam_role.ecs_task_execution.id
  policy = data.aws_iam_policy_document.ecs_task_execution_secrets["web"].json
}

# ─── ECS task execution role for the api (AWS #231) ───────────────────────────
# The api's own execution role, so the ECS agent starting an api task cannot
# fetch the cloud credential keyring, which only the web tier holds (core
# #346). Same image pull and log grants as the shared role above; web and the
# migrator keep that one.
resource "aws_iam_role" "ecs_api_task_execution" {
  name                 = local.api_execution_role_name
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume.json
  permissions_boundary = local.permissions_boundary_arn

  tags = merge(var.tags, { Name = local.api_execution_role_name })
}

resource "aws_iam_role_policy" "ecs_api_task_execution_pull" {
  name   = "${var.name_prefix}-ecs-execution-pull"
  role   = aws_iam_role.ecs_api_task_execution.id
  policy = data.aws_iam_policy_document.ecs_task_execution_pull.json
}

resource "aws_iam_role_policy" "ecs_api_task_execution_secrets" {
  name   = "${var.name_prefix}-ecs-execution-secrets"
  role   = aws_iam_role.ecs_api_task_execution.id
  policy = data.aws_iam_policy_document.ecs_task_execution_secrets["api"].json
}

# ─── ECS task role (application identity) ─────────────────────────────────────
resource "aws_iam_role" "ecs_task" {
  name                 = local.task_role_name
  assume_role_policy   = data.aws_iam_policy_document.ecs_assume.json
  permissions_boundary = local.permissions_boundary_arn

  tags = merge(var.tags, { Name = local.task_role_name })
}

# One document per tier (local.ecs_secret_arns); the api task role's copy
# leaves out the cloud credential keyring (AWS #231).
data "aws_iam_policy_document" "ecs_task_app" {
  for_each = local.ecs_secret_arns

  statement {
    sid    = "ReadNamespacedSecrets"
    effect = "Allow"
    actions = [
      "secretsmanager:GetSecretValue",
      "secretsmanager:DescribeSecret",
    ]
    resources = each.value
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
  policy = data.aws_iam_policy_document.ecs_task_app["web"].json
}

# Preserve the existing task role's grants for older task revisions.
resource "aws_iam_role_policy" "ecs_task_bedrock" {
  count  = var.attach_task_bedrock_policy ? 1 : 0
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

  policy = local.ecs_task_xray_policy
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
# Deploy note: AWS permits exactly ONE GitHub OIDC provider per account. The
# bootstrap script creates it (or finds an existing one) before the first apply,
# and each workload root's imports.tf adopts it into state, so the apply never
# attempts a duplicate create. The same imports.tf adopts aws_iam_role.github_deploy.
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
  name                 = local.deploy_role_name
  assume_role_policy   = data.aws_iam_policy_document.github_assume.json
  permissions_boundary = local.permissions_boundary_arn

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
    Statement = concat([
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
          # AWS #167: CloudFront standard logging v2 (security module) relies
          # on cloudfront:* for cloudfront:AllowVendedLogDeliveryForResource
          # and on logs:* for logs:PutDeliverySource, PutDeliveryDestination,
          # CreateDelivery and their Get/Delete/Describe/Update actions, all on
          # Resource "*". The edge log bucket's policy and ownership controls
          # come from DeploymentBuckets' s3:* on <prefix>-logs-*.
          # test_deploy_role_least_privilege.py pins each of them.
          "logs:*",
          # `iam:*` was here. It is now the twelve scoped IAM statements below
          # (board AWS ARCH-10): on Resource "*" with no condition it let this
          # role create a role, attach AdministratorAccess and assume it —
          # account-wide self-elevation.
          "kms:*",
          "cloudwatch:*",
          "application-autoscaling:*",
          # ECS Service Connect registers the api in a Cloud Map HTTP namespace
          # the compute module creates (web -> api private path). These are an
          # ACTION allow-list, not a resource scope: this statement is
          # `Resource = ["*"]` with no condition, so DeleteNamespace,
          # DeleteService and UpdateService reach every Cloud Map namespace and
          # service in the account — exactly like the ec2:*, rds:* and
          # cloudfront:* grants beside them. A previous version of this comment
          # claimed the actions were "scoped to the namespace/service
          # lifecycle", which they are not; do not restore that wording.
          # Tag-scoping them the way ECSTagScoped scopes ECS is possible —
          # DeleteNamespace, DeleteService, GetNamespace, GetService and
          # UpdateService all take resource-level ARNs and support
          # aws:ResourceTag, and modules/compute/main.tf tags the namespace —
          # and is deliberately not attempted here, because CreateHttpNamespace
          # and the List* calls carry no resource and would need their own
          # statement in two documents already at the size limit. Board item.
          #
          # Every name below was read verbatim from the AWS Service
          # Authorization Reference, "Actions, resources, and condition keys for
          # AWS Cloud Map" (service prefix `servicediscovery`), 2026-12-12:
          # https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudmap.html
          #
          # The namespace half is this repository's own:
          # modules/compute/main.tf declares aws_service_discovery_http_namespace
          # and both ECS services reference its ARN in service_connect_configuration.
          # The service half is ECS's: AWS's own AmazonECS_FullAccess — the policy
          # the Service Connect "create a service" prerequisite points the CALLER
          # at — carries servicediscovery CreateService, DeleteService, UpdateService,
          # GetNamespace, GetOperation, GetService, ListNamespaces and ListServices
          # (AWS Managed Policy Reference, AmazonECS_FullAccess v22, read 2026-12-12:
          # https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonECS_FullAccess.html).
          # UpdateService is in that list and was NOT in this one; it is added here
          # because every 210 redeploy calls ecs:UpdateService on a Service
          # Connect service. See the README note: no AWS page states which of
          # these the caller needs versus AWSServiceRoleForECS, so this follows
          # AWS's own caller policy rather than a guess.
          "servicediscovery:CreateHttpNamespace",
          "servicediscovery:GetNamespace",
          "servicediscovery:DeleteNamespace",
          "servicediscovery:ListNamespaces",
          "servicediscovery:GetOperation",
          "servicediscovery:CreateService",
          "servicediscovery:GetService",
          "servicediscovery:UpdateService",
          "servicediscovery:DeleteService",
          "servicediscovery:ListServices",
          "servicediscovery:TagResource",
          "servicediscovery:UntagResource",
          "servicediscovery:ListTagsForResource",
          # ─── AWS Private CA, for Service Connect TLS (AWS ARCH-06, #75) ───
          # The gate `enable_service_connect_tls` is ON in both workload
          # roots, and this grant is unconditional regardless: a deployment
          # that declines the charge with `enable_service_connect_tls = false`
          # still gets the grant, because a permission that exists only where
          # it has been exercised is one nobody has tested where it has not.
          # Granting it does not create a CA and does not start a bill; only
          # the gate does.
          #
          # An ACTION allow-list on Resource "*", like the servicediscovery and
          # ec2 grants beside it — NOT `acm-pca:*`. The actions omitted are the
          # ones that matter: CreatePermission, PutPolicy, DeletePolicy and
          # DeletePermission are "Permissions management" actions that can
          # share a CA cross-account, and nothing here needs them. Audit
          # reports, replicas, associations and RestoreCertificateAuthority are
          # omitted for the same reason: no resource in
          # modules/compute/service_connect_tls.tf calls them.
          #
          # Each action below is required by a specific resource in that file.
          # Action names read verbatim from the AWS Service Authorization
          # Reference, "Actions, resources, and condition keys for AWS Private
          # Certificate Authority" (service prefix `acm-pca`), 2026-12-13:
          # https://docs.aws.amazon.com/service-authorization/latest/reference/list_awsprivatecertificateauthority.html
          # The provider calls behind each were read from hashicorp/aws's own
          # source on the same date (internal/service/acmpca/certificate.go,
          # certificate_authority.go, certificate_authority_certificate.go and
          # tags_gen.go).
          #
          #   aws_acmpca_certificate_authority
          #     create  CreateCertificateAuthority (tags travel in the request,
          #             which the reference authorizes with
          #             TagCertificateAuthority), then DescribeCertificateAuthority
          #             while it waits for PENDING_CERTIFICATE
          #     read    DescribeCertificateAuthority,
          #             GetCertificateAuthorityCertificate,
          #             GetCertificateAuthorityCsr, ListTags
          #     update  UpdateCertificateAuthority; TagCertificateAuthority and
          #             UntagCertificateAuthority for a tag change
          #     delete  UpdateCertificateAuthority (the provider sets DISABLED
          #             first, because AWS refuses to delete an ACTIVE CA) then
          #             DeleteCertificateAuthority
          #   aws_acmpca_certificate
          #     create  IssueCertificate — which the reference says also
          #             requires GetCertificate on the same API call — then
          #             GetCertificate while it polls for ISSUED
          #     delete  RevokeCertificate. The provider tolerates AWS's
          #             "Self-signed certificate can not be revoked" for a root
          #             CA, but it does NOT tolerate AccessDenied, so the grant
          #             is needed even though the call always no-ops here.
          #   aws_acmpca_certificate_authority_certificate
          #     create  ImportCertificateAuthorityCertificate
          #     read    GetCertificateAuthorityCertificate
          #     delete  no API call; the provider forgets it.
          "acm-pca:CreateCertificateAuthority",
          "acm-pca:DescribeCertificateAuthority",
          "acm-pca:UpdateCertificateAuthority",
          "acm-pca:DeleteCertificateAuthority",
          "acm-pca:GetCertificateAuthorityCsr",
          "acm-pca:GetCertificateAuthorityCertificate",
          "acm-pca:ImportCertificateAuthorityCertificate",
          "acm-pca:IssueCertificate",
          "acm-pca:GetCertificate",
          "acm-pca:RevokeCertificate",
          "acm-pca:ListTags",
          "acm-pca:TagCertificateAuthority",
          "acm-pca:UntagCertificateAuthority",
          # ─── Route 53 Resolver DNS Firewall + query log (AWS #59) ───
          # NOT `route53resolver:*`: that would carry Put/GetFirewallRuleGroupPolicy
          # and Put/GetResolverQueryLogConfigPolicy, which share a rule group
          # or log config cross-account through AWS RAM, and the resolver
          # endpoint / forwarding-rule actions, which can redirect the VPC's
          # DNS. The nine suffix patterns below are written as patterns only
          # to keep deploy_write under the 6144-character managed-policy
          # limit; against the Service Authorization Reference (read
          # 2026-12-21,
          # https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonroute53resolver.html)
          # they expand to exactly the 27 actions hashicorp/aws v5.100.0 calls
          # for environments/*/platform/dns_firewall.tf
          # (internal/service/route53resolver/firewall_*.go,
          # query_log_config*.go, tags_gen.go) plus three reads/imports on
          # the same objects (GetFirewallConfig, ListFirewallDomainLists,
          # ImportFirewallDomains) and nothing else. No *Policy, *Endpoint*,
          # *ResolverRule* or *ResolverConfig* action matches. Re-check the
          # expansion if AWS adds an action whose name ends the same way.
          # The CloudWatch Logs delivery calls CreateResolverQueryLogConfig
          # makes as the caller are covered by `logs:*` above.
          "route53resolver:*FirewallDomain*",
          "route53resolver:*FirewallRule",
          "route53resolver:*FirewallRules",
          "route53resolver:*FirewallRuleGroup",
          "route53resolver:*FirewallRuleGroupAssociation",
          "route53resolver:*FirewallConfig*",
          "route53resolver:*ResolverQueryLogConfig",
          "route53resolver:*ResolverQueryLogConfigAssociation",
          "route53resolver:*Tag*",
          # ─── ACM + Route 53 reads for the optional viewer certificate (AWS #51) ───
          # modules/security mints the CloudFront certificate only when
          # route53_zone_id is set (default null): aws_acm_certificate calls
          # RequestCertificate / DescribeCertificate / DeleteCertificate and the
          # three tag actions; aws_acm_certificate_validation polls
          # DescribeCertificate; aws_route53_record reads GetHostedZone,
          # ListResourceRecordSets and GetChange. The one Route 53 WRITE is in
          # Route53CertificateValidationRecords at the end of this policy,
          # emitted only when route53_zone_id is set and scoped to that zone
          # and to _*.<custom_domain_name> CNAMEs. Names read from the Service
          # Authorization Reference (list_awscertificatemanager.html,
          # list_amazonroute53.html), 2026-12-21.
          "acm:RequestCertificate",
          "acm:DescribeCertificate",
          "acm:DeleteCertificate",
          "acm:ListTagsForCertificate",
          "acm:AddTagsToCertificate",
          "acm:RemoveTagsFromCertificate",
          "route53:GetHostedZone",
          "route53:GetChange",
          "route53:ListResourceRecordSets",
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
        Action   = ["s3:CreateBucket", "s3:GetBucketLocation", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutPublicAccessBlock"]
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
        # No s3:DeleteObjectVersion (AWS #200, mirroring Azure #162): the
        # steady-state role can replace and delete the CURRENT state object
        # (330 clears it with a delete marker) but cannot purge a version, so
        # every earlier state stays recoverable. Backend deletion is an owner
        # action with the owner's own credentials (330's destroy-backend job);
        # the bootstrap-owned permissions boundary also denies the
        # version-destroying actions to every bounded role.
        Sid      = "ReadWriteEnvironmentState"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:DeleteObject"]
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
          "ForAllValues:StringEquals" = {
            "dynamodb:LeadingKeys" = local.state_lock_keys
          }
          # ForAllValues alone also matches when the context key is absent.
          Null = {
            "dynamodb:LeadingKeys" = "false"
          }
        }
      },
      {
        # AWS #245: the lasting BYO marker the byo-api exit guard writes before
        # any byo-api apply, reads on a saas request and removes after a
        # confirmed exit. Outside Terraform, so only this one parameter.
        Sid      = "ByoApiMarker"
        Effect   = "Allow"
        Action   = ["ssm:GetParameter", "ssm:PutParameter", "ssm:DeleteParameter"]
        Resource = ["arn:${data.aws_partition.current.partition}:ssm:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:parameter/${var.name_prefix}/byo-api-active"]
      },
      ], var.route53_zone_id == null ? [] : [
      {
        # The only Route 53 write the deploy role holds (AWS #51), and only
        # when the customer names a zone. Scoped three ways: the one hosted
        # zone (not every zone in the account), CNAME records only, and names
        # of the form _<anything>.<custom_domain_name>, which is the shape of
        # ACM's DNS validation record. No A/AAAA/NS/MX change and no record a
        # browser would resolve. Route 53 lowercases the names it compares
        # and drops the trailing dot, hence lower(). Condition keys read
        # 2026-12-21:
        # https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html
        Sid      = "Route53CertificateValidationRecords"
        Effect   = "Allow"
        Action   = ["route53:ChangeResourceRecordSets"]
        Resource = ["arn:${data.aws_partition.current.partition}:route53:::hostedzone/${var.route53_zone_id}"]
        Condition = {
          "ForAllValues:StringEquals" = { "route53:ChangeResourceRecordSetsRecordTypes" = ["CNAME"] }
          "ForAllValues:StringLike"   = { "route53:ChangeResourceRecordSetsNormalizedRecordNames" = ["_*.${lower(var.custom_domain_name)}"] }
        }
      },
      ], local.vendor_image_repository_arn == null ? [] : [
      {
        # AWS #174: 210, 220 and 320 log in to the vendor ECR repository and
        # verify each copy (digest, cosign signature, provenance, SBOM) before
        # any deploy. GetAuthorizationToken has no resource-level ARN; the
        # token alone reads nothing, so the read is the statement below.
        Sid      = "VendorImageRegistryAuth"
        Effect   = "Allow"
        Action   = ["ecr:GetAuthorizationToken"]
        Resource = ["*"]
      },
      {
        # Read-only, and only the one vendor repository: no push, no delete,
        # no repository policy. Names read from the Service Authorization
        # Reference for Amazon ECR (list_amazonelasticcontainerregistry.html).
        Sid    = "VendorImageRepositoryRead"
        Effect = "Allow"
        Action = [
          "ecr:BatchCheckLayerAvailability",
          "ecr:BatchGetImage",
          "ecr:DescribeImages",
          "ecr:GetDownloadUrlForLayer",
          "ecr:ListImages",
        ]
        Resource = [local.vendor_image_repository_arn]
      },
    ])
  })
}


# The IAM half of the deploy grant, split out of deploy_write because the two
# together render to roughly 6873 characters and AWS caps a customer-managed
# policy at 6144 (measured with `terraform console` on the rendered document,
# 2026-12-12, using the longer `prod` name prefix). Splitting keeps both under
# the limit; scripts/ci/test_deploy_role_least_privilege.py asserts the sizes so
# the next statement added cannot quietly break the first apply. The two
# policies are one logical grant and are attached to the same role.
resource "aws_iam_policy" "deploy_iam" {
  name = "${var.name_prefix}-deploy-iam"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      # ─── IAM, scoped (board AWS ARCH-10) ──────────────────────────────────
      # Sources verified 2026-12-12, AWS Service Authorization Reference,
      # "Actions, resources, and condition keys for AWS Identity and Access
      # Management (IAM)":
      # https://docs.aws.amazon.com/service-authorization/latest/reference/list_identityandaccessmanagement.html
      #   iam:PermissionsBoundary  type ARN. Supported by CreateRole, DeleteRole,
      #     UpdateRole, UpdateRoleDescription, UpdateAssumeRolePolicy,
      #     AttachRolePolicy, DetachRolePolicy, PutRolePolicy, DeleteRolePolicy,
      #     PutRolePermissionsBoundary, DeleteRolePermissionsBoundary.
      #     NOT supported by TagRole or UntagRole — those rows list only the tag
      #     keys — so the condition must not be put on them: an absent key makes
      #     StringEquals false and the call would be denied outright.
      #   iam:PassedToService  type String. "This condition key applies to only
      #     the PassRole action in a policy." (IAM User Guide, "IAM and AWS STS
      #     condition context keys",
      #     https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html)
      #   iam:AWSServiceName  listed for CreateServiceLinkedRole.
      # The StringEquals operator with iam:PermissionsBoundary, and the
      # NoBoundaryPolicyEdit / boundary-removal denies, follow the delegation
      # example in "Permissions boundaries for IAM entities" (IAM User Guide,
      # https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html,
      # read 2026-12-12).
      {
        Sid    = "IamScopedRead"
        Effect = "Allow"
        Action = [
          "iam:GetRole",
          "iam:GetRolePolicy",
          "iam:ListRolePolicies",
          "iam:ListAttachedRolePolicies",
          "iam:ListRoleTags",
          "iam:ListInstanceProfilesForRole",
          "iam:GetPolicy",
          "iam:GetPolicyVersion",
          "iam:ListPolicyVersions",
          "iam:ListPolicyTags",
          "iam:ListEntitiesForPolicy",
          "iam:GetOpenIDConnectProvider",
          "iam:ListOpenIDConnectProviderTags",
        ]
        Resource = [
          local.iam_role_family_arn,
          local.iam_policy_family_arn,
          local.github_oidc_provider_arn,
        ]
      },
      {
        # The only IAM actions AWS gives no resource-level ARN for. They
        # enumerate names and ARNs; they return no policy document and change
        # nothing. Every other read above is ARN-scoped.
        Sid    = "IamAccountWideRead"
        Effect = "Allow"
        Action = [
          "iam:ListRoles",
          "iam:ListPolicies",
          "iam:ListOpenIDConnectProviders",
        ]
        Resource = ["*"]
      },
      {
        # The role-creating and role-mutating set. Every one of these supports
        # iam:PermissionsBoundary, so a role this deploy role creates or
        # re-policies cannot exceed the boundary — which is what closes the
        # create-role / attach-AdministratorAccess / assume-it path.
        Sid    = "IamRoleLifecycleBounded"
        Effect = "Allow"
        Action = [
          "iam:CreateRole",
          "iam:DeleteRole",
          "iam:UpdateRole",
          "iam:UpdateRoleDescription",
          "iam:UpdateAssumeRolePolicy",
          "iam:AttachRolePolicy",
          "iam:DetachRolePolicy",
          "iam:PutRolePolicy",
          "iam:DeleteRolePolicy",
          "iam:PutRolePermissionsBoundary",
        ]
        Resource = [local.iam_role_family_arn]
        Condition = {
          StringEquals = { "iam:PermissionsBoundary" = local.permissions_boundary_arn }
        }
      },
      {
        # TagRole and UntagRole do not support iam:PermissionsBoundary (see the
        # reference above), so they are separate and ARN-scoped only. They
        # cannot create a role or widen one's policy.
        Sid      = "IamRoleTagging"
        Effect   = "Allow"
        Action   = ["iam:TagRole", "iam:UntagRole"]
        Resource = [local.iam_role_family_arn]
      },
      {
        # aws_iam_policy.deploy_write, this very policy, is a customer-managed
        # policy Terraform creates and versions.
        Sid    = "IamManagedPolicyLifecycle"
        Effect = "Allow"
        Action = [
          "iam:CreatePolicy",
          "iam:DeletePolicy",
          "iam:CreatePolicyVersion",
          "iam:DeletePolicyVersion",
          "iam:SetDefaultPolicyVersion",
          "iam:TagPolicy",
          "iam:UntagPolicy",
        ]
        Resource = [local.iam_policy_family_arn]
      },
      {
        # aws_iam_openid_connect_provider.github. One fixed ARN: AWS permits
        # exactly one provider per issuer per account.
        Sid    = "IamGitHubOidcProvider"
        Effect = "Allow"
        Action = [
          "iam:CreateOpenIDConnectProvider",
          "iam:DeleteOpenIDConnectProvider",
          "iam:UpdateOpenIDConnectProviderThumbprint",
          "iam:AddClientIDToOpenIDConnectProvider",
          "iam:RemoveClientIDFromOpenIDConnectProvider",
          "iam:TagOpenIDConnectProvider",
          "iam:UntagOpenIDConnectProvider",
        ]
        Resource = [local.github_oidc_provider_arn]
      },
      {
        # Not declared in the Terraform: ECS, RDS, Elastic Load Balancing and
        # Application Auto Scaling each create their service-linked role on
        # first use, and the create is attributed to the calling principal.
        # Without this the first apply fails with AccessDenied on
        # iam:CreateServiceLinkedRole. The aws-service-role/ path is not an
        # escalation route — AWS fixes those roles' trust and policies, and the
        # iam:AWSServiceName condition names the four services.
        Sid      = "IamServiceLinkedRoles"
        Effect   = "Allow"
        Action   = ["iam:CreateServiceLinkedRole"]
        Resource = [local.iam_service_linked_roles]
        Condition = {
          StringEquals = {
            "iam:AWSServiceName" = [
              "ecs.amazonaws.com",
              "rds.amazonaws.com",
              "elasticloadbalancing.amazonaws.com",
              "ecs.application-autoscaling.amazonaws.com",
            ]
          }
        }
      },
      {
        Sid      = "IamPassRoleToStackServices"
        Effect   = "Allow"
        Action   = ["iam:PassRole"]
        Resource = [local.iam_role_family_arn]
        Condition = {
          StringEquals = { "iam:PassedToService" = local.deploy_pass_role_services }
        }
      },
      {
        # The boundary's ARN falls inside local.iam_policy_family_arn, so
        # without this the role could version its own ceiling away. Same shape
        # as the NoBoundaryPolicyEdit statement in the AWS delegation example.
        Sid    = "DenyBoundaryPolicyEdit"
        Effect = "Deny"
        Action = [
          "iam:CreatePolicyVersion",
          "iam:DeletePolicy",
          "iam:DeletePolicyVersion",
          "iam:SetDefaultPolicyVersion",
          "iam:TagPolicy",
          "iam:UntagPolicy",
        ]
        Resource = [local.permissions_boundary_arn]
      },
      {
        # Removing a boundary is the other way round the condition above.
        Sid      = "DenyBoundaryRemoval"
        Effect   = "Deny"
        Action   = ["iam:DeleteRolePermissionsBoundary"]
        Resource = ["*"]
      },
      {
        # The deploy role's own ARN is inside local.iam_role_family_arn, so the
        # role can re-policy itself up to the boundary. Nothing in this stack
        # puts an inline policy on the deploy role — only the two managed
        # policies are attached — so denying the cheapest self-grant costs
        # nothing and removes one step.
        #
        # This narrows, it does not close: the role keeps
        # iam:AttachRolePolicy and iam:CreatePolicyVersion over
        # policy/<name_prefix>-*, which Terraform needs to manage deploy_write
        # and deploy_iam themselves. A role that can version its own managed
        # policy can always reach its own boundary. The boundary is therefore
        # the role's real ceiling, and closing this properly means taking the
        # deploy role out of its own Terraform — tracked separately, see the
        # residual-risk note in README.
        Sid      = "DenyInlineSelfPolicy"
        Effect   = "Deny"
        Action   = ["iam:PutRolePolicy"]
        Resource = [local.deploy_role_arn]
      },
      {
        # Nothing in this stack creates an IAM user, group, SAML provider or
        # account alias. Denying them outright removes the escalation paths
        # action-scoping alone would leave open.
        Sid    = "DenyIamUserGroupAndAccountWrite"
        Effect = "Deny"
        Action = [
          "iam:CreateUser",
          "iam:CreateAccessKey",
          "iam:CreateLoginProfile",
          "iam:UpdateLoginProfile",
          "iam:AttachUserPolicy",
          "iam:PutUserPolicy",
          "iam:PutUserPermissionsBoundary",
          "iam:DeleteUserPermissionsBoundary",
          "iam:AddUserToGroup",
          "iam:CreateGroup",
          "iam:AttachGroupPolicy",
          "iam:PutGroupPolicy",
          "iam:CreateSAMLProvider",
          "iam:UpdateSAMLProvider",
          "iam:UpdateAccountPasswordPolicy",
          "iam:CreateAccountAlias",
        ]
        Resource = ["*"]
      },
      {
        # The route53resolver and ACM grants in deploy_write are account-wide
        # (the provider needs Resource "*" for create and list calls), so two
        # Deny statements keep them to this project's resources (review F-04,
        # F-11). Every action listed supports aws:ResourceTag in the Service
        # Authorization Reference
        # (https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonroute53resolver.html,
        # https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscertificatemanager.html).
        # The first covers calls on resources that already exist: deletes,
        # disassociations, rule, domain and association changes, and tag
        # removal. StringNotEquals also matches an absent tag, so untagged
        # resources are refused too; every resource the roots manage carries
        # Project = var.project_name through provider default_tags, sent on
        # the create call. UpdateFirewallConfig is not listed: the firewall
        # config resource carries no tags. These sit here rather than in
        # deploy_write because a Deny in either attached policy applies to the
        # whole role and deploy_write is close to the 6144-character limit.
        # The bootstrap script carries both in its inline policy only, not
        # the boundary.
        Sid    = "DenyUnownedDnsFirewallAndCertificateChanges"
        Effect = "Deny"
        Action = [
          "route53resolver:DeleteFirewallDomainList",
          "route53resolver:DeleteFirewallRule",
          "route53resolver:DeleteFirewallRuleGroup",
          "route53resolver:DisassociateFirewallRuleGroup",
          "route53resolver:DeleteResolverQueryLogConfig",
          "route53resolver:DisassociateResolverQueryLogConfig",
          "route53resolver:UpdateFirewallDomains",
          "route53resolver:ImportFirewallDomains",
          "route53resolver:UpdateFirewallRule",
          "route53resolver:CreateFirewallRule",
          "route53resolver:UpdateFirewallRuleGroupAssociation",
          "route53resolver:AssociateResolverQueryLogConfig",
          "route53resolver:UntagResource",
          "acm:DeleteCertificate",
          "acm:RemoveTagsFromCertificate",
        ]
        Resource = ["*"]
        Condition = {
          StringNotEquals = { "aws:ResourceTag/Project" = var.project_name }
        }
      },
      {
        # The tagging calls are separate: CreateFirewallDomainList,
        # CreateFirewallRuleGroup, AssociateFirewallRuleGroup,
        # CreateResolverQueryLogConfig and RequestCertificate also authorize
        # route53resolver:TagResource or acm:AddTagsToCertificate, against a
        # resource with no tags yet. This Deny matches only a resource that
        # already carries a different Project tag, so tagging at create time
        # is never refused. Residual risk: the role can tag an untagged
        # resource it does not own, then act on it.
        Sid    = "DenyRetaggingOtherProjectsResources"
        Effect = "Deny"
        Action = [
          "route53resolver:TagResource",
          "acm:AddTagsToCertificate",
        ]
        Resource = ["*"]
        Condition = {
          Null            = { "aws:ResourceTag/Project" = "false" }
          StringNotEquals = { "aws:ResourceTag/Project" = var.project_name }
        }
      },
    ]
  })
}

resource "aws_iam_role_policy_attachment" "deploy_iam" {
  role       = aws_iam_role.github_deploy.name
  policy_arn = aws_iam_policy.deploy_iam.arn
}

resource "aws_iam_role_policy_attachment" "deploy_write" {
  role       = aws_iam_role.github_deploy.name
  policy_arn = aws_iam_policy.deploy_write.arn
}
