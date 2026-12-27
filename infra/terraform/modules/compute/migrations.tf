# AWS #207: 210 applies one approved workload plan. Registering a revision is
# harmless; neither service may start it until the one-off task has succeeded.
locals {
  migrator_family      = "${var.name_prefix}-migrator"
  migration_script     = "${path.module}/../../../../scripts/ci/run_ecs_migrator.sh"
  web_image_build      = try(regex("^docker\\.io/([a-z0-9_-]+)/cna:web-sha-([0-9a-f]{7})@sha256:[0-9a-f]{64}$", var.web_image), null)
  api_image_build      = try(regex("^docker\\.io/([a-z0-9_-]+)/cna:api-sha-([0-9a-f]{7})@sha256:[0-9a-f]{64}$", var.api_image), null)
  migrator_image_build = try(regex("^docker\\.io/([a-z0-9_-]+)/cna:migrator-sha-([0-9a-f]{7})@sha256:[0-9a-f]{64}$", var.migrator_image), null)
}

resource "aws_ecs_task_definition" "migrator" {
  family                   = local.migrator_family
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.api_cpu
  memory                   = var.api_memory
  execution_role_arn       = var.task_execution_role_arn
  # The Core migrator needs DATABASE_URL, not an application AWS task role.
  container_definitions = jsonencode([
    merge(
      {
        name      = "cna-migrator"
        image     = local.pull_migrator_image
        essential = true
        secrets   = [{ name = "DATABASE_URL", valueFrom = var.api_secrets["DATABASE_URL"] }]
        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = var.api_log_group_name
            "awslogs-region"        = var.aws_region
            "awslogs-stream-prefix" = "migrator"
          }
        }
      },
      local.repository_credentials != null ? { repositoryCredentials = local.repository_credentials } : {}
    )
  ])
  tags = merge(var.tags, { Name = local.migrator_family })

  lifecycle {
    # Destroy-only plans need no release ref, but a create/update plan cannot
    # use a placeholder or bypass the gate. Compare the Core publication tags;
    # 210 separately verifies the signatures and provenance of the pinned digests.
    precondition {
      condition     = local.migrator_image_build != null && local.migrator_image_build == local.web_image_build
      error_message = "Supply digest-pinned web and migrator images from the same Core build (matching repository and sha-<7> tags)."
    }
  }
}

resource "terraform_data" "migration" {
  # AWS #231: in byo-api mode the keyring preflight must pass before the
  # schema moves. A refused keyring stops the release before the migration and
  # before either service rolls; by then the apply has already written the
  # secrets and registered the task definition revisions, but the running
  # tasks keep the version-pinned keys of their own revisions.
  depends_on = [terraform_data.keyring_check]

  # Terraform can persist this resource before local-exec completes. Never
  # trust its presence as success on a future release: a fresh GitHub run
  # replaces it even if a hard stop left the previous marker untainted.
  triggers_replace = {
    run_id          = var.migration_run_id
    api_image       = var.api_image
    web_image       = var.web_image
    migrator_image  = var.migrator_image
    task_definition = aws_ecs_task_definition.migrator.arn
    cluster         = aws_ecs_cluster.this.arn
    database        = var.migration_database
    secret_versions = var.migration_secret_versions
    network         = [sort(var.app_subnet_ids), var.app_security_group_id]
    script_sha256   = filesha256(local.migration_script)
  }

  lifecycle {
    precondition {
      condition     = can(regex("^[1-9][0-9]*$", var.migration_run_id))
      error_message = "Supply the GitHub run ID for this 210 migration attempt, or use the deployed catalog run ID for drift."
    }
  }

  provisioner "local-exec" {
    interpreter = ["bash", "-c"]
    command     = "exec bash \"$MIGRATION_SCRIPT\""
    environment = {
      MIGRATION_SCRIPT          = abspath(local.migration_script)
      MIGRATION_REGION          = var.aws_region
      MIGRATION_CLUSTER         = aws_ecs_cluster.this.arn
      MIGRATION_TASK_DEFINITION = aws_ecs_task_definition.migrator.arn
      MIGRATION_TASK_FAMILY     = local.migrator_family
      MIGRATION_RUN_ID          = var.migration_run_id
      MIGRATION_DATABASE_ID     = var.migration_database.identifier
      MIGRATION_SUBNETS         = join(",", sort(var.app_subnet_ids))
      MIGRATION_SECURITY_GROUP  = var.app_security_group_id
      MIGRATION_PROJECT         = var.tags["Project"]
      MIGRATION_LOG_GROUP       = var.api_log_group_name
      MIGRATION_TOKEN           = self.id
      # CORE #341 drain gate: the web service must hold one completed
      # deployment with no draining targets before the migrator starts. The
      # prefix and VPC let it also find an outgoing web target group that the
      # service no longer names (a create_before_destroy replacement).
      MIGRATION_WEB_SERVICE           = local.web_service_name
      MIGRATION_DRAIN_TIMEOUT_SECONDS = tostring(var.migration_drain_timeout_seconds)
      MIGRATION_NAME_PREFIX           = var.name_prefix
      MIGRATION_VPC_ID                = var.vpc_id
    }
  }
}
