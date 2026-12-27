# AWS #231 (core #346): the trusted web-job keyring preflight. In byo-api mode
# the web image's `reencrypt-credentials.mjs --check-keyrings` loads both the
# cloud credential keyring and the BYO keyring -- no database -- and exits 2
# unless each is valid and the two are disjoint. It runs as a one-off ECS task
# on this task definition during the 210 apply, after the task definitions and
# secrets exist and before either service (or the schema migration) moves, so a
# keyring the application would refuse fails the release instead of the tasks.
# Values never leave Secrets Manager: ECS injects them into this task only.
# saas mode carries no BYO keyring, so nothing here exists there.
locals {
  keyring_check_enabled = length(var.keyring_check_secrets) > 0
  keyring_check_family  = "${var.name_prefix}-keyring-check"
  keyring_check_script  = "${path.module}/../../../../scripts/ci/run_ecs_keyring_check.sh"
  # Fixed by the core image (WORKDIR /app); the same command the README's
  # owner runbook passes as an override to the web task definition.
  keyring_check_command = ["node", "credential-tools/scripts/reencrypt-credentials.mjs", "--check-keyrings"]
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
        secrets   = [for k, arn in var.keyring_check_secrets : { name = k, valueFrom = arn }]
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

  # Like terraform_data.migration: a fresh GitHub run replaces it, so its
  # presence is never trusted as a pass on a later release.
  triggers_replace = {
    run_id          = var.migration_run_id
    web_image       = var.web_image
    task_definition = aws_ecs_task_definition.keyring_check[0].arn
    cluster         = aws_ecs_cluster.this.arn
    keyrings        = var.keyring_versions
    network         = [sort(var.app_subnet_ids), var.app_security_group_id]
    script_sha256   = filesha256(local.keyring_check_script)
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
      KEYRING_CHECK_TASK_DEFINITION = aws_ecs_task_definition.keyring_check[0].arn
      KEYRING_CHECK_CONTAINER       = local.keyring_check_container_name
      KEYRING_CHECK_RUN_ID          = var.migration_run_id
      KEYRING_CHECK_SUBNETS         = join(",", sort(var.app_subnet_ids))
      KEYRING_CHECK_SECURITY_GROUP  = var.app_security_group_id
      KEYRING_CHECK_PROJECT         = var.tags["Project"]
      KEYRING_CHECK_LOG_GROUP       = var.web_log_group_name
      KEYRING_CHECK_TOKEN           = self.id
    }
  }
}
