# AWS #231 (core #346): the trusted web-job gates, in every AI mode (owner
# decision on #231: the BYO secrets exist in every mode and a saas environment
# can still hold BYO rows from an earlier byo-api period, so a BYO key change
# made in saas is guarded, never blocked and never left unchecked). Each is a
# one-off ECS task on the web image, run by scripts/ci/run_ecs_keyring_check.sh
# from a create-time provisioner during the 210 apply, after the task
# definitions and secrets are registered and before either service rolls. A
# non-zero exit fails the apply; the services keep their previous revisions.
# In byo-api both run on every 210 release; in saas only when a keyring
# version changes (and once when the gate is first created).
#
#   keyring_check  `--check-keyrings`: loads the cloud credential keyring and
#                  the BYO keyring -- no database -- and exits 2 unless each is
#                  valid and the two are disjoint. Before the schema migration.
#   byo_readiness  `--byo` (dry run): reads every stored BYO value with the
#                  BYO keyring alone and exits 1 if any fails to decrypt -- a
#                  value still under the cloud keyring, which only the owner's
#                  quiesced `--migrate-byo --apply --quiesced` cutover may
#                  re-encrypt (README 'BYO key encryption keyring'). After the
#                  migration, so the schema matches the image. Writes nothing.
#                  Stale values under a previous BYO key pass: re-encrypting
#                  them is the online `--byo --apply` rotation step.
#
# Secret values never leave Secrets Manager: ECS injects them into these tasks
# only, by the version-pinned references the services use.
locals {
  keyring_check_enabled = length(var.keyring_check_secrets) > 0
  keyring_check_family  = "${var.name_prefix}-keyring-check"
  byo_readiness_family  = "${var.name_prefix}-byo-readiness"
  keyring_check_script  = "${path.module}/../../../../scripts/ci/run_ecs_keyring_check.sh"
  # Fixed by the core image (WORKDIR /app); the same commands the README's
  # owner runbook passes as overrides.
  # Fails closed on a pre-core-#357 web image: its parser accepts only --apply
  # and --help and exits 2 on any other argument; older images lack the script.
  keyring_check_command = ["node", "credential-tools/scripts/reencrypt-credentials.mjs", "--check-keyrings"]
  byo_readiness_command = ["node", "credential-tools/scripts/reencrypt-credentials.mjs", "--byo"]
  # The BYO keyring and DATABASE_URL only: the readiness check, like the
  # core's `--verify`, must prove the BYO ring alone reads every BYO value.
  byo_readiness_secrets = merge(
    { DATABASE_URL = var.web_secrets["DATABASE_URL"] },
    { for k, ref in var.keyring_check_secrets : k => ref if startswith(k, "CNA_BYO_KEY_ENCRYPTION_KEY") },
  )
}

resource "aws_ecs_task_definition" "keyring_check" {
  count = local.keyring_check_enabled ? 1 : 0

  family                   = local.keyring_check_family
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.web_cpu
  memory                   = var.web_memory
  # The web tier's execution role, the only one allowed to fetch the cloud
  # keyring. No task role: the check makes no AWS call.
  execution_role_arn = var.task_execution_role_arn
  container_definitions = jsonencode([
    merge(
      {
        name      = local.keyring_check_container_name
        image     = local.pull_web_image
        essential = true
        command   = local.keyring_check_command
        secrets   = [for k, ref in var.keyring_check_secrets : { name = k, valueFrom = ref }]
        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = var.web_log_group_name
            "awslogs-region"        = var.aws_region
            "awslogs-stream-prefix" = "keyring-check"
          }
        }
      },
      local.repository_credentials != null ? { repositoryCredentials = local.repository_credentials } : {}
    )
  ])
  tags = merge(var.tags, { Name = local.keyring_check_family })
}

resource "terraform_data" "keyring_check" {
  count = local.keyring_check_enabled ? 1 : 0

  # Register the new web and api revisions first: when a gate (or the
  # migration and BYO readiness gate after it) refuses, the owner's cutover
  # runs on the latest web revision, which must be the one carrying the BYO
  # tools and keyring, not the outgoing one.
  depends_on = [aws_ecs_task_definition.web, aws_ecs_task_definition.api]

  # Any keyring version change replaces it, in every mode. In byo-api, like
  # terraform_data.migration, a fresh GitHub run (or a new api or web image)
  # replaces it too, so its presence is never trusted as a pass on a later
  # release; saas runs no BYO reader, so there it reruns only on a key change.
  triggers_replace = {
    keyrings = var.keyring_versions
    release = var.byo_keyring_injected ? {
      run_id          = var.migration_run_id
      web_image       = var.web_image
      api_image       = var.api_image
      task_definition = aws_ecs_task_definition.keyring_check[0].arn
      cluster         = aws_ecs_cluster.this.arn
      # A Docker Hub token change alters the pull, not the task definition.
      dockerhub     = var.migration_secret_versions.dockerhub
      network       = [sort(var.app_subnet_ids), var.app_security_group_id]
      script_sha256 = filesha256(local.keyring_check_script)
    } : null
  }

  lifecycle {
    precondition {
      condition     = can(regex("^[1-9][0-9]*$", var.migration_run_id))
      error_message = "Supply the GitHub run ID for this 210 attempt, or use the deployed catalog run ID for drift."
    }
    # The gate runs the web image only. In byo-api the API reads BYO keys with
    # the BYO ring alone and no longer receives the cloud ring, so an API
    # image from another (possibly pre-core #357) build would pass this check
    # and then fail on every BYO read. byo-api therefore requires the API image
    # from the same Core build as the web image the gate runs. Checked on the
    # gate itself, which an api or web image change replaces.
    precondition {
      condition     = !var.byo_keyring_injected || (local.api_image_build != null && local.api_image_build == local.web_image_build)
      error_message = "byo-api requires digest-pinned api and web images from the same Core build (matching repository and sha-<7> tags)."
    }
  }

  provisioner "local-exec" {
    interpreter = ["bash", "-c"]
    command     = "exec bash \"$KEYRING_CHECK_SCRIPT\""
    environment = {
      KEYRING_CHECK_SCRIPT          = abspath(local.keyring_check_script)
      KEYRING_CHECK_REGION          = var.aws_region
      KEYRING_CHECK_CLUSTER         = aws_ecs_cluster.this.arn
      KEYRING_CHECK_TASK_DEFINITION = aws_ecs_task_definition.keyring_check[0].arn
      KEYRING_CHECK_CONTAINER       = local.keyring_check_container_name
      KEYRING_CHECK_RUN_ID          = var.migration_run_id
      KEYRING_CHECK_SUBNETS         = join(",", sort(var.app_subnet_ids))
      KEYRING_CHECK_SECURITY_GROUP  = var.app_security_group_id
      KEYRING_CHECK_PROJECT         = var.tags["Project"]
      KEYRING_CHECK_LOG_GROUP       = var.web_log_group_name
      KEYRING_CHECK_TOKEN           = self.id
      KEYRING_CHECK_LABEL           = "keyring-check"
    }
  }
}

resource "aws_ecs_task_definition" "byo_readiness" {
  count = local.keyring_check_enabled ? 1 : 0

  family                   = local.byo_readiness_family
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.web_cpu
  memory                   = var.web_memory
  # The web execution role reads DATABASE_URL and the BYO keyring in every mode.
  # No task role: the check makes no AWS call.
  execution_role_arn = var.task_execution_role_arn
  container_definitions = jsonencode([
    merge(
      {
        name      = local.byo_readiness_container_name
        image     = local.pull_web_image
        essential = true
        command   = local.byo_readiness_command
        secrets   = [for k, ref in local.byo_readiness_secrets : { name = k, valueFrom = ref }]
        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = var.web_log_group_name
            "awslogs-region"        = var.aws_region
            "awslogs-stream-prefix" = "byo-readiness"
          }
        }
      },
      local.repository_credentials != null ? { repositoryCredentials = local.repository_credentials } : {}
    )
  ])
  tags = merge(var.tags, { Name = local.byo_readiness_family })
}

resource "terraform_data" "byo_readiness" {
  count = local.keyring_check_enabled ? 1 : 0

  # After the schema migration (the image reads the migrated schema) and so
  # after the keyring preflight; both services wait for it.
  depends_on = [terraform_data.migration]

  # Same rule as terraform_data.keyring_check: every key change in every mode;
  # every release in byo-api.
  triggers_replace = {
    keyrings = var.keyring_versions
    release = var.byo_keyring_injected ? {
      run_id          = var.migration_run_id
      web_image       = var.web_image
      task_definition = aws_ecs_task_definition.byo_readiness[0].arn
      cluster         = aws_ecs_cluster.this.arn
      database        = var.migration_database
      secret_versions = var.migration_secret_versions
      network         = [sort(var.app_subnet_ids), var.app_security_group_id]
      script_sha256   = filesha256(local.keyring_check_script)
    } : null
  }

  lifecycle {
    precondition {
      condition     = can(regex("^[1-9][0-9]*$", var.migration_run_id))
      error_message = "Supply the GitHub run ID for this 210 attempt, or use the deployed catalog run ID for drift."
    }
  }

  provisioner "local-exec" {
    interpreter = ["bash", "-c"]
    command     = "exec bash \"$KEYRING_CHECK_SCRIPT\""
    environment = {
      KEYRING_CHECK_SCRIPT          = abspath(local.keyring_check_script)
      KEYRING_CHECK_REGION          = var.aws_region
      KEYRING_CHECK_CLUSTER         = aws_ecs_cluster.this.arn
      KEYRING_CHECK_TASK_DEFINITION = aws_ecs_task_definition.byo_readiness[0].arn
      KEYRING_CHECK_CONTAINER       = local.byo_readiness_container_name
      KEYRING_CHECK_RUN_ID          = var.migration_run_id
      KEYRING_CHECK_SUBNETS         = join(",", sort(var.app_subnet_ids))
      KEYRING_CHECK_SECURITY_GROUP  = var.app_security_group_id
      KEYRING_CHECK_PROJECT         = var.tags["Project"]
      KEYRING_CHECK_LOG_GROUP       = var.web_log_group_name
      KEYRING_CHECK_TOKEN           = self.id
      KEYRING_CHECK_LABEL           = "byo-readiness"
    }
  }
}
