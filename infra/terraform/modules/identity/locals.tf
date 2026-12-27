locals {
  execution_role_name = "${var.name_prefix}-ecs-execution"
  # AWS #231: the api tier's own execution role, without the cloud keyring.
  api_execution_role_name = "${var.name_prefix}-ecs-api-execution"
  task_role_name          = "${var.name_prefix}-ecs-task"
  deploy_role_name        = "${var.name_prefix}-github-deploy"

  # Match only the secret names declared for the containers in modules/runtime.
  # Secrets Manager appends six characters to the ARN. Matching just that
  # suffix avoids a dependency on secret resources or granting access to
  # operator-only values such as the two ALB origin verification slots.
  runtime_arn_prefix = "arn:${data.aws_partition.current.partition}:secretsmanager:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:secret:${var.name_prefix}/"
  app_secret_names = [
    "api-token",
    "database-url",
    "entra-client-secret",
    "nextauth-secret",
  ]
  # The BYO keyring (AWS #231, core #346): its secrets exist in every AI mode.
  # The web tier reads them in every mode, because the 210 keyring gates run
  # on its execution role in saas too (owner decision on #231); the api reads
  # them only in byo-api, the one mode that injects them into it.
  byo_keyring_secret_names = [
    "byo-key-encryption-key",
    "byo-key-encryption-keys-previous",
  ]
  # The cloud credential keyring is the web tier's alone (AWS #231, core
  # #346): the api reaches stored cloud credentials only through the web
  # service, so neither of its roles may read these two secrets.
  cloud_keyring_secret_names = [
    "credential-encryption-key",
    "credential-encryption-keys-previous",
  ]
  app_secret_arns           = [for name in local.app_secret_names : "${local.runtime_arn_prefix}${name}-??????"]
  byo_keyring_secret_arns   = [for name in local.byo_keyring_secret_names : "${local.runtime_arn_prefix}${name}-??????"]
  cloud_keyring_secret_arns = [for name in local.cloud_keyring_secret_names : "${local.runtime_arn_prefix}${name}-??????"]
  dockerhub_pull_secret_arn = "${local.runtime_arn_prefix}dockerhub-credentials-??????"
  # The secrets each tier's roles may read: web (and the migrator and the
  # keyring gates, which share its execution role) every application secret
  # and both keyrings; the api never the cloud keyring, and the BYO keyring
  # only in byo-api.
  ecs_secret_arns = {
    web = concat(local.app_secret_arns, local.cloud_keyring_secret_arns, local.byo_keyring_secret_arns)
    api = concat(local.app_secret_arns, var.byo_keyring_enabled ? local.byo_keyring_secret_arns : [])
  }

  artifacts_bucket_arn  = "arn:${data.aws_partition.current.partition}:s3:::${var.name_prefix}-artifacts-*"
  artifacts_objects_arn = "arn:${data.aws_partition.current.partition}:s3:::${var.name_prefix}-artifacts-*/*"
  # No <prefix>-static-* wildcard: the static-site bucket was removed with the
  # unused CloudFront origin access control (board AWS ARCH-04). Do not add it
  # back on its own — a deploy grant on a bucket nothing creates is the same
  # dead security configuration in a different file.
  logs_bucket_arn  = "arn:${data.aws_partition.current.partition}:s3:::${var.name_prefix}-logs-*"
  logs_objects_arn = "${local.logs_bucket_arn}/*"

  # The log groups encrypted with this key are named /ecs/${name_prefix}/*
  # (observability/locals.tf and observability/main.tf). Building the wildcard
  # from name_prefix is the same technique as the secret and bucket wildcards
  # above, and keeps the key policy's logs grant scoped to this deployment's
  # log groups instead of every log group in the account and Region.
  cmk_log_group_arn_wildcard = "arn:${data.aws_partition.current.partition}:logs:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:log-group:/ecs/${var.name_prefix}/*"

  # The core's catalog v2 vendor ECR repository (AWS #174), parsed from its URL
  # <account>.dkr.ecr.<region>.amazonaws.com/<name>; null = Docker Hub.
  _image_repository_parts = var.image_repository == "" ? null : regex("^([0-9]{12})\\.dkr\\.ecr\\.([a-z0-9-]+)\\.amazonaws\\.com/(.+)$", var.image_repository)
  image_repository_arn    = local._image_repository_parts == null ? null : "arn:${data.aws_partition.current.partition}:ecr:${local._image_repository_parts[1]}:${local._image_repository_parts[0]}:repository/${local._image_repository_parts[2]}"

  # The vendor repository the deploy role may read for CI's image verification
  # (AWS #174); null = none configured, and the deploy grant omits ECR entirely.
  _vendor_image_repository_parts = var.vendor_image_repository == "" ? null : regex("^([0-9]{12})\\.dkr\\.ecr\\.([a-z0-9-]+)\\.amazonaws\\.com/(.+)$", var.vendor_image_repository)
  vendor_image_repository_arn    = local._vendor_image_repository_parts == null ? null : "arn:${data.aws_partition.current.partition}:ecr:${local._vendor_image_repository_parts[1]}:${local._vendor_image_repository_parts[0]}:repository/${local._vendor_image_repository_parts[2]}"

  # OIDC trust subjects for the GitHub deploy role (review AWS-F-03 / R-011).
  # Each environment role trusts only the protected GitHub environment that
  # selects it. Production operations use the separately protected hub gate.
  _repo = "repo:${var.github_owner}/${var.github_repository}"
  deploy_trusted_subjects = var.environment == "prod" ? [
    "${local._repo}:environment:hub",
    ] : [
    "${local._repo}:environment:dev",
  ]

  state_bucket_arn  = "arn:${data.aws_partition.current.partition}:s3:::${var.tfstate_bucket_name}"
  state_objects_arn = "${local.state_bucket_arn}/${var.environment}/*"
  state_lock_arn    = "arn:${data.aws_partition.current.partition}:dynamodb:${data.aws_region.current.name}:${data.aws_caller_identity.current.account_id}:table/${var.tfstate_lock_table_name}"
  state_lock_keys = [
    "${var.tfstate_bucket_name}/${var.environment}/platform.tfstate",
    "${var.tfstate_bucket_name}/${var.environment}/platform.tfstate-md5",
    "${var.tfstate_bucket_name}/${var.environment}/workload.tfstate",
    "${var.tfstate_bucket_name}/${var.environment}/workload.tfstate-md5",
  ]

  # ─── Deploy-role IAM scoping (board AWS ARCH-10) ────────────────────────────
  # The deploy role used to carry `iam:*` on `Resource: "*"` with no condition,
  # which let it create a role, attach AdministratorAccess and assume it —
  # account-wide self-elevation. The replacement is an allow-list built from the
  # aws_iam_* resources this repository's Terraform actually declares, scoped to
  # the one role/policy family those resources are named in, plus a permissions
  # boundary every role it creates must carry.
  #
  # Every IAM role, customer-managed policy and OIDC provider in this stack is
  # named ${name_prefix}-* (identity/locals.tf above, database/main.tf
  # `monitoring`, and the `flow` role in each platform root), so one wildcard
  # over that family covers them all and nothing else in the account.
  iam_role_family_arn      = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/${var.name_prefix}-*"
  iam_policy_family_arn    = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/${var.name_prefix}-*"
  iam_service_linked_roles = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/aws-service-role/*"
  github_oidc_provider_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"

  # The permissions boundary is created by scripts/Initialize-CnaAwsGitHubSecrets.ps1
  # under this exact name, BEFORE the first apply, and is never managed here:
  # a principal that can rewrite its own ceiling has no ceiling. The deny
  # statements below keep the deploy role out of it even though its ARN falls
  # inside local.iam_policy_family_arn.
  permissions_boundary_name = "${var.name_prefix}-deploy-boundary"
  permissions_boundary_arn  = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:policy/${local.permissions_boundary_name}"

  # The deploy role's own ARN. It falls inside local.iam_role_family_arn, so the
  # role can reach itself; see the DenyInlineSelfPolicy statement in
  # aws_iam_policy.deploy_iam for what that is allowed to mean.
  deploy_role_arn = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:role/${local.deploy_role_name}"

  # The only services this stack hands a role to. Derived from the four
  # service-assumed roles the Terraform declares:
  #   ecs-tasks.amazonaws.com      modules/identity  ecs_task_execution, ecs_task,
  #                                                  ecs_api_task_execution, ecs_api_task
  #   monitoring.rds.amazonaws.com modules/database  monitoring
  #   vpc-flow-logs.amazonaws.com  environments/*/platform  flow
  #   ecs.amazonaws.com            modules/compute   service_connect_tls
  # Adding a service here is a deliberate widening; see README.
  #
  # ecs.amazonaws.com is the ECS *service* principal, not the task principal:
  # it is the one the Service Connect TLS infrastructure role trusts, and ECS
  # assumes it to issue certificates from the private CA. AWS states the
  # requirement and the exact condition shape in "Amazon ECS infrastructure IAM
  # role", under "Permission to pass the infrastructure role to Amazon ECS"
  # (read 2026-12-13):
  # https://docs.aws.amazon.com/AmazonECS/latest/developerguide/infrastructure_IAM_role.html
  #   {"Action": "iam:PassRole", "Effect": "Allow",
  #    "Resource": ["arn:aws:iam::*:role/{{ecsInfrastructureRole}}"],
  #    "Condition": {"StringEquals": {"iam:PassedToService": "ecs.amazonaws.com"}}}
  # The condition is what keeps this from being a bare PassRole grant; the
  # Resource stays local.iam_role_family_arn, so the only roles that can be
  # passed to ECS are this deployment's own ${name_prefix}-* roles.
  #
  # Unconditional, even for a deployment that declines the charge with
  # `enable_service_connect_tls = false`: the deploy role is created by this
  # one module for every environment, and a permission that exists only where
  # it has been exercised is one nobody has tested where it has not.
  deploy_pass_role_services = [
    "ecs-tasks.amazonaws.com",
    "monitoring.rds.amazonaws.com",
    "vpc-flow-logs.amazonaws.com",
    "ecs.amazonaws.com",
  ]
}
