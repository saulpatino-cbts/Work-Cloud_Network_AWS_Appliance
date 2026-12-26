# =============================================================================
# Workload — wires the eight AWS provider modules. Platform networking outputs
# are consumed as var.* (fed from the platform state). Terraform resolves the
# actual apply order from the dependency graph; the logical order mirrors the
# Azure workload: identity/ai -> storage/database/observability -> runtime ->
# compute -> security.
# =============================================================================

# ─── AI (Bedrock policy document + inference profile; consumed by identity) ───
# Only in saas mode. byo-api provisions no cloud AI resources at all; the app
# talks to Anthropic/OpenAI with admin-entered keys instead.
module "ai" {
  count  = local.ai_saas ? 1 : 0
  source = "../../../modules/ai"

  name_prefix              = local.name_prefix
  tags                     = local.tags
  environment              = var.environment
  model_ids                = var.ai_mode == "saas" ? [var.bedrock_model_id] : []
  enable_inference_profile = var.enable_bedrock_inference_profile
  allow_global_inference   = var.bedrock_allow_global_inference
}

# No AWS state exists yet, so this is a no-op today; it is correct the moment
# a saas environment applied before count was added gets upgraded.
moved {
  from = module.ai
  to   = module.ai[0]
}

# ─── Identity (KMS, ECS roles, GitHub OIDC) ───────────────────────────────────
module "identity" {
  source = "../../../modules/identity"

  name_prefix              = local.name_prefix
  tags                     = local.tags
  environment              = var.environment
  project_name             = var.project_name
  kms_deletion_window_days = var.kms_deletion_window_days
  github_owner             = var.github_owner
  github_repository        = var.github_repository
  tfstate_bucket_name      = var.tfstate_bucket_name
  tfstate_lock_table_name  = var.tfstate_lock_table_name
  # null in byo-api (module.ai has count 0). The attachment is gated on the
  # plan-time mode, not on the JSON: the JSON is unknown until the application
  # inference profile exists (AWS #58).
  task_bedrock_policy_json    = one(module.ai[*].task_bedrock_policy_json)
  attach_task_bedrock_policy  = local.ai_saas
  enable_xray                 = var.enable_xray
  aws_discovery_vendor_hosted = var.aws_discovery_vendor_hosted
  # The deploy role's only Route 53 write, scoped to this zone and to
  # _*.<custom_domain_name> CNAMEs; absent while route53_zone_id is null (AWS #51).
  route53_zone_id    = var.route53_zone_id
  custom_domain_name = var.custom_domain_name
  # Scopes the execution role's ECR pull to the vendor repository (AWS #174).
  image_repository = var.image_repository
}

# ─── Storage (S3 artifacts + edge access logs) ────────────────────────────────
module "storage" {
  source = "../../../modules/storage"

  name_prefix = local.name_prefix
  tags        = local.tags
  kms_key_arn = module.identity.kms_key_arn

  edge_access_log_retention_days = var.edge_access_log_retention_days
}


# The static-site bucket was removed with the unused CloudFront origin access
# control and its bucket policy (board AWS ARCH-04): nothing wrote to it and no
# origin served it. aws_s3_bucket is a type 210-deploy's
# refuse_destructive_plan.py guard protects, so a plain removal would make every
# apply refuse. This block takes it out of state without deleting it: the plan
# shows "forget", not "delete"; any objects an environment happens to hold stay
# in the account for a human to inspect and delete by hand. A no-op where the
# bucket was never created. Delete this block once every environment has
# applied it.
#
# `destroy = false` covers the DEPLOY path only. `terraform destroy` ignores it
# and plans the deletion anyway (reproduced on Terraform 1.17.2), so 330-teardown
# still empties <prefix>-static-* before it destroys — see the comment on its
# "Lift deletion guards" step. Do not take that entry out of 330 on the strength
# of this block.
removed {
  from = module.storage.aws_s3_bucket.static_site

  lifecycle {
    destroy = false
  }
}

# ─── Database (RDS PostgreSQL) ────────────────────────────────────────────────
module "database" {
  source = "../../../modules/database"

  name_prefix              = local.name_prefix
  tags                     = local.tags
  subnet_ids               = var.database_subnet_ids
  security_group_ids       = [var.database_security_group_id]
  admin_username           = var.db_admin_username
  admin_password           = local.db_admin_password
  instance_class           = var.db_instance_class
  allocated_storage_gb     = var.db_allocated_storage_gb
  postgres_major_version   = var.postgres_major_version
  multi_az                 = var.db_multi_az
  backup_retention_days    = var.db_backup_retention_days
  deletion_protection      = var.db_deletion_protection
  skip_final_snapshot      = var.db_skip_final_snapshot
  kms_key_id               = module.identity.kms_key_arn
  permissions_boundary_arn = module.identity.permissions_boundary_arn

  performance_insights_enabled        = var.db_performance_insights_enabled
  monitoring_interval                 = var.db_monitoring_interval
  iam_database_authentication_enabled = var.db_iam_authentication_enabled
}

# ─── Observability (CloudWatch log groups + alarms) ───────────────────────────
module "observability" {
  source = "../../../modules/observability"

  name_prefix        = local.name_prefix
  tags               = local.tags
  log_retention_days = var.log_retention_days
  kms_key_arn        = module.identity.kms_key_arn

  # Board AWS ARCH-08 (#77). All three were module defaults the root never
  # passed, so the alarms reached nobody, the two ALB alarms were never created
  # and the dashboard was never created.
  #
  # alb_arn_suffix closes the loop with compute: compute reads this module's log
  # group names, this module reads compute's ALB suffix. Terraform resolves that
  # per resource, not per module, so aws_lb is created after the log groups and
  # the ALB alarms after aws_lb — no cycle.
  alarm_notification_email = var.alarm_notification_email
  enable_dashboard         = var.enable_dashboard
  alb_arn_suffix           = module.compute.alb_arn_suffix
}

# The worker service was retired with the cna-worker image (core REVIEW.md
# R-016). Its log group is an aws_cloudwatch_log_group, a type 210-deploy's
# refuse_destructive_plan.py guard protects, so a plain removal would make
# every apply refuse. This block takes it out of state without deleting it:
# the plan shows "forget", not "delete"; the logs stay readable and expire on
# their retention; the empty group is left for a human to delete by hand.
# A no-op where the group was never created. Delete this block once every
# environment has applied it.
#
# `destroy = false` covers the DEPLOY path only — so "the logs stay readable"
# above is a statement about an apply, not a promise about every path.
# `terraform destroy` ignores the option and plans a real deletion of the same
# address, reproduced on Terraform v1.17.2 against a hand-written state:
# `plan` reports `["forget"]` while `plan -destroy` reports `["delete"]`.
# HashiCorp's `removed` block reference is silent on `plan -destroy` and never
# uses the word "forget", so this is observed behaviour, not documented
# behaviour. On the teardown path the group and its logs are deleted, which is
# what a teardown is for. 330-teardown needs no entry for it either way, but
# mind WHICH mechanism removes it, because that changes once the forget lands:
#
#   * BEFORE an environment applies the forget, the group is still in state,
#     so `terraform destroy` deletes it.
#   * AFTER the forget is applied, the address is gone from state and a
#     destroy plans nothing for it. What removes it then is 330's "Delete
#     drifted resources" step, and only when the run is dispatched with
#     delete_drifted_resources = true. Otherwise 330 lists it in the preview
#     and leaves it for a human.
#
# Do not read this block as protection during a teardown.
removed {
  from = module.observability.aws_cloudwatch_log_group.worker

  lifecycle {
    destroy = false
  }
}

# The Contributor Insights log group was an orphan: created on every deploy,
# never written to, and read by no aws_cloudwatch_contributor_insight_rule
# (board AWS ARCH-08 follow-up, #118 — see the note in
# modules/observability/main.tf). Same shape as the worker group above: it is
# an aws_cloudwatch_log_group, a type 210-deploy's refuse_destructive_plan.py
# guard protects, so a plain removal would make every apply refuse. This block
# takes it out of state without deleting it; the plan shows "forget", not
# "delete". The group is empty by construction, so nothing is left behind but
# the group itself, for a human to delete by hand. A no-op where it was never
# created. Delete this block once every environment has applied it.
#
# `destroy = false` covers the DEPLOY path only. `terraform destroy` ignores it
# and plans "delete" anyway — reproduced on Terraform 1.17.2 against a
# hand-written state: `plan` reports `["forget"]` for the removed address while
# `plan -destroy` reports `["delete"]` for the same address. Do not read this
# block as protection during a teardown.
#
# 330-teardown needs no entry for this group either way, but mind WHICH
# mechanism cleans it up, because it changes with time:
#
#   * BEFORE an environment applies the forget, the group is still in state, so
#     `terraform destroy` deletes it. That is the wanted outcome for an empty
#     group, and unlike <prefix>-static-* there is nothing to empty first.
#   * AFTER the forget is applied, the address is gone from state and a destroy
#     plans nothing for it. What removes it then is 330's "Delete drifted
#     resources" step, which sweeps every /ecs/<prefix> log group — and only
#     when the run is dispatched with delete_drifted_resources = true.
#     Otherwise 330 lists it in the preview and leaves it for a human.
removed {
  from = module.observability.aws_cloudwatch_log_group.contributor_insights

  lifecycle {
    destroy = false
  }
}

# ─── Runtime (Secrets Manager) ────────────────────────────────────────────────
module "runtime" {
  source = "../../../modules/runtime"

  name_prefix               = local.name_prefix
  tags                      = local.tags
  environment               = var.environment
  db_endpoint               = module.database.endpoint
  db_username               = var.db_admin_username
  db_password               = local.db_admin_password
  db_name                   = module.database.db_name
  nextauth_secret           = local.nextauth_secret
  entra_client_secret       = var.entra_client_secret
  credential_encryption_key = local.credential_encryption_key
  # AWS #181: retired, decrypt-only keys; empty stores the module's sentinel.
  credential_encryption_keys_previous = var.credential_encryption_keys_previous
  dockerhub_username                  = var.dockerhub_username
  dockerhub_token                     = var.dockerhub_token

  # AWS ARCH-13: both origin-verify slots are generated here. Only the rotation
  # ids travel in; the values never do.
  origin_verify_slot_rotation_ids = var.alb_origin_verify_rotation_ids
  # Encrypt the secrets with the stack's own key instead of the AWS-managed
  # aws/secretsmanager key (board AWS ARCH-05). Both ECS roles already hold
  # kms:Decrypt on this key, and the key policy's account-root statement is
  # what lets those IAM grants take effect.
  kms_key_arn = module.identity.kms_key_arn
}

# ─── Compute (ECS Fargate + ALB + Autoscaling) ────────────────────────────────
locals {
  # CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS (AWS #181, CORE #165) goes wherever
  # CREDENTIAL_ENCRYPTION_KEY goes, and only while the list is non-empty: the
  # app reads an absent variable as no previous keys, and the empty-list
  # sentinel in Secrets Manager is not a key. Whether the list is empty is not
  # itself secret, so it may decide the shape of the task definition.
  credential_keys_previous_secret = nonsensitive(var.credential_encryption_keys_previous != "") ? { CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS = module.runtime.credential_encryption_keys_previous_secret_arn } : {}
}

module "compute" {
  source = "../../../modules/compute"

  name_prefix = local.name_prefix
  tags        = local.tags
  aws_region  = var.region

  vpc_id                = var.vpc_id
  public_subnet_ids     = var.public_subnet_ids
  app_subnet_ids        = var.app_subnet_ids
  alb_security_group_id = var.alb_security_group_id
  app_security_group_id = var.app_security_group_id

  task_execution_role_arn = module.identity.task_execution_role_arn
  task_role_arn           = module.identity.task_role_arn
  api_task_role_arn       = module.identity.api_task_role_arn

  alb_certificate_arn = var.alb_certificate_arn
  enable_autoscaling  = true

  # AWS ARCH-06 (#75): encryption in transit on the web -> api Service Connect
  # hop. Off by default; true provisions an AWS Private CA that bills monthly.
  # The boundary is passed unconditionally so the module never creates an
  # unbounded role; it is unused while the flag is false.
  enable_service_connect_tls = var.enable_service_connect_tls
  permissions_boundary_arn   = module.identity.permissions_boundary_arn

  # AWS #180: ALB -> web encryption in transit. Off by default; "self-signed"
  # makes the web container serve HTTPS and moves the listener to an HTTPS
  # target group. The module injects CNA_WEB_TLS_MODE itself.
  web_tls_mode = var.web_tls_mode

  # AWS ARCH-13: the HTTPS listener's default action is a 403 and the only rule
  # that reaches the web target group conditions on this header. Both slots are
  # accepted so a rotation never has to be ordered against the distribution.
  origin_verify_header_name     = var.alb_origin_verify_header_name
  origin_verify_accepted_values = module.runtime.origin_verify_accepted_values

  # X-Ray tracing (mirrors Azure Application Insights)
  enable_xray         = var.enable_xray
  xray_log_group_name = module.observability.xray_log_group_name != null ? module.observability.xray_log_group_name : ""

  api_image = var.api_image
  web_image = var.web_image
  # Canonical docker.io references above; the module pulls the same tag and
  # digest from this ECR repository when it is set (AWS #174).
  image_repository = var.image_repository

  migrator_image            = var.migrator_image
  migration_run_id          = var.migration_run_id
  migration_database        = module.database.migration_database
  migration_secret_versions = module.runtime.migration_secret_versions

  api_log_group_name = module.observability.api_log_group_name
  web_log_group_name = module.observability.web_log_group_name

  dockerhub_secret_arn = module.runtime.dockerhub_secret_arn

  # AI env (local.bedrock_env_vars, saas only) and the mode contract
  # (local.ai_mode_env_vars) are merged in from locals.tf so the two modes
  # differ only by those keys. Mirrors the Azure workload.
  api_environment = merge(
    {
      CNA_STORAGE_BUCKET = module.storage.artifacts_bucket_id
      AWS_REGION         = var.region
    },
    local.bedrock_env_vars,
    local.ai_mode_env_vars,
    local.byo_ai_env_vars,
  )

  # CNA_API_INTERNAL_URL (http://api:<port> over Service Connect) is added by
  # the compute module itself, next to the Service Connect wiring it names.
  web_environment = merge(
    {
      NEXTAUTH_URL            = var.nextauth_url
      AUTH_TRUST_HOST         = "true"
      AZURE_AD_TENANT_ID      = var.entra_tenant_id
      AZURE_AD_CLIENT_ID      = var.entra_client_id
      CNA_STORAGE_BUCKET      = module.storage.artifacts_bucket_id
      AWS_REGION              = var.region
      CNA_AZURE_MCP_ENDPOINT  = var.azure_mcp_endpoint
      CNA_AZURE_MCP_TRANSPORT = var.azure_mcp_transport
      CNA_AWS_MCP_ENDPOINT    = var.aws_mcp_endpoint
      CNA_AWS_MCP_TRANSPORT   = var.aws_mcp_transport
      CNA_DRAWIO_MCP_URL      = var.drawio_mcp_url
    },
    local.bedrock_env_vars,
    local.ai_mode_env_vars,
    local.byo_ai_env_vars,
    local.image_update_env_vars,
  )

  # CNA_API_TOKEN is the bearer token the api requires on every request and
  # the web tier presents (core contract); both read the same generated secret.
  # In byo-api mode cna-api decrypts the admin-entered AI keys from AppSetting,
  # so it needs the same encryption key the web tier uses.
  api_secrets = merge(
    {
      DATABASE_URL  = module.runtime.database_url_secret_arn
      CNA_API_TOKEN = module.runtime.api_token_secret_arn
    },
    local.ai_saas ? {} : { CREDENTIAL_ENCRYPTION_KEY = module.runtime.credential_encryption_key_secret_arn },
    local.ai_saas ? {} : local.credential_keys_previous_secret,
  )

  web_secrets = merge(
    {
      DATABASE_URL              = module.runtime.database_url_secret_arn
      AUTH_SECRET               = module.runtime.nextauth_secret_arn
      AZURE_AD_CLIENT_SECRET    = module.runtime.entra_client_secret_arn
      CREDENTIAL_ENCRYPTION_KEY = module.runtime.credential_encryption_key_secret_arn
      CNA_API_TOKEN             = module.runtime.api_token_secret_arn
    },
    local.credential_keys_previous_secret,
    # The password key of the same Secrets Manager secret ECS pulls with
    # (repositoryCredentials); the execution role already reads it.
    var.dockerhub_username != "" ? { CNA_IMAGE_REGISTRY_TOKEN = "${module.runtime.dockerhub_secret_arn}:password::" } : {},
  )
}

# ─── Security (edge: WAF us-east-1 + CloudFront over the ALB) ─────────────────
module "security" {
  source = "../../../modules/security"

  providers = {
    aws           = aws
    aws.us_east_1 = aws.us_east_1
  }

  name_prefix = local.name_prefix
  tags        = local.tags
  # AWS #57: the origin is the customer's certificate-matched hostname that
  # resolves to the ALB, not the ALB's own DNS name.
  alb_dns_name        = var.alb_origin_domain_name != null ? lower(var.alb_origin_domain_name) : module.compute.alb_dns_name
  waf_override_action = var.waf_override_action
  custom_domain_name  = var.custom_domain_name
  acm_certificate_arn = var.acm_certificate_arn
  route53_zone_id     = var.route53_zone_id

  enable_edge_logging = var.enable_edge_logging
  log_bucket_arn      = module.storage.logs_bucket_arn
  log_bucket_id       = module.storage.logs_bucket_id
  log_retention_days  = var.log_retention_days

  # AWS ARCH-13: the distribution sends the ACTIVE slot; the ALB accepts both,
  # so this is the only thing a rotation moves.
  origin_verify_header_name = var.alb_origin_verify_header_name
  origin_verify_value       = module.runtime.origin_verify_secret_values[var.alb_origin_verify_active_slot]

  # AWS ARCH-13. The distribution only needs the ALB's DNS name, so without
  # this the edge and the listener rule are siblings in the graph and Terraform
  # may update the distribution first. The two-slot design means the ALB
  # already accepts both values, so that ordering is harmless for a slot FLIP —
  # but it is not harmless if the two rotation steps are combined, or if the
  # ACTIVE slot's value is regenerated: CloudFront would start sending a value
  # the listener rule has not been told about yet. Making the whole compute
  # module a predecessor turns "probably fine because ModifyRule is fast"
  # into an invariant Terraform enforces.
  depends_on = [module.compute]
}
