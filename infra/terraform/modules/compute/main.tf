# =============================================================================
# Compute — ECS Fargate cluster, task definitions, services, and the ALB
# (source: migrate/ecs.tf, migrate/alb.tf). Mirrors the Azure compute module
# (Container Apps + built-in ingress). The ALB lives here because ingress is a
# compute concern, matching Container Apps' internal ingress.
#
# Only the web service sits behind the ALB. The api is reached exclusively
# over ECS Service Connect (Cloud Map HTTP namespace, DNS name `api`) from the
# web tasks — the AWS twin of the Azure sibling's internal-ingress api
# Container App. It is never attached to the public listener.
# =============================================================================

# ─── ECS cluster ──────────────────────────────────────────────────────────────
resource "aws_ecs_cluster" "this" {
  name = local.cluster_name

  setting {
    name  = "containerInsights"
    value = "enabled"
  }

  tags = merge(var.tags, { Name = local.cluster_name })
}

resource "aws_ecs_cluster_capacity_providers" "this" {
  cluster_name       = aws_ecs_cluster.this.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]

  default_capacity_provider_strategy {
    capacity_provider = "FARGATE"
    weight            = 1
    base              = 1
  }
}

# ─── Task definitions ─────────────────────────────────────────────────────────
resource "aws_ecs_task_definition" "api" {
  family                   = local.api_service_name
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.api_cpu
  memory                   = var.api_memory
  # The api's own execution role (AWS #231): it cannot fetch the cloud
  # credential keyring, which never reaches the api (core #346).
  execution_role_arn = var.api_task_execution_role_arn
  task_role_arn      = var.api_task_role_arn

  # A list of container OBJECTS, sidecar appended only when enabled. The earlier
  # jsonencode(compact([jsonencode(...)])) produced a JSON array of strings,
  # which ECS rejects ("cannot unmarshal string into ... ContainerDefinition").
  container_definitions = jsonencode(concat([
    merge(
      {
        name      = local.api_container_name
        image     = local.pull_api_image
        essential = true
        # The port mapping is named so Service Connect can publish it as `api`.
        portMappings = [{ name = local.api_discovery_name, containerPort = var.api_target_port, protocol = "tcp", appProtocol = "http" }]
        environment  = concat(local.api_environment, local.xray_env_var)
        secrets      = local.api_secrets

        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = var.api_log_group_name
            "awslogs-region"        = var.aws_region
            "awslogs-stream-prefix" = "api"
          }
        }

        # ECS has a single container health check, so it is the liveness probe
        # (`/health`, a pure "process is up" answer). The image ships no curl —
        # the probe uses the interpreter it already has (mirrors the image's own
        # HEALTHCHECK). The api also exposes `GET /ready` (runs `SELECT 1`;
        # 503 until the database answers): it is the readiness probe to point
        # an internal load balancer's target group at if one is ever put in
        # front of the api. Today no LB fronts the api, so nothing consumes it.
        healthCheck = {
          command     = ["CMD-SHELL", "python -c \"import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:${var.api_target_port}/health',timeout=5).status<500 else 1)\""]
          interval    = 30
          timeout     = 5
          retries     = 3
          startPeriod = 60
        }
      },
      local.repository_credentials != null ? { repositoryCredentials = local.repository_credentials } : {}
    ),
  ], local.xray_sidecar != null ? [local.xray_sidecar] : []))

  tags = merge(var.tags, { Name = local.api_service_name })
}

resource "aws_ecs_task_definition" "web" {
  family                   = local.web_service_name
  network_mode             = "awsvpc"
  requires_compatibilities = ["FARGATE"]
  cpu                      = var.web_cpu
  memory                   = var.web_memory
  execution_role_arn       = var.task_execution_role_arn
  task_role_arn            = var.task_role_arn

  # A list of container OBJECTS, sidecar appended only when enabled. The earlier
  # jsonencode(compact([jsonencode(...)])) produced a JSON array of strings,
  # which ECS rejects ("cannot unmarshal string into ... ContainerDefinition").
  container_definitions = jsonencode(concat([
    merge(
      {
        name         = local.web_container_name
        image        = local.pull_web_image
        essential    = true
        portMappings = [{ containerPort = var.web_target_port, protocol = "tcp" }]
        environment  = concat(local.web_environment, local.xray_env_var)
        secrets      = local.web_secrets

        logConfiguration = {
          logDriver = "awslogs"
          options = {
            "awslogs-group"         = var.web_log_group_name
            "awslogs-region"        = var.aws_region
            "awslogs-stream-prefix" = "web"
          }
        }

        # Liveness via node (the runtime image has no curl); `/api/health`
        # returns 503 while the database is unreachable, so pass on any status
        # below 500 and on 503 to keep a database outage from restarting the
        # web tier (AWS #189); any other 5xx or no answer still fails.
        # HTTP or HTTPS follows var.web_tls_mode (locals.tf, AWS #180).
        healthCheck = {
          command     = ["CMD-SHELL", local.web_container_health_command]
          interval    = 30
          timeout     = 5
          retries     = 3
          startPeriod = 60
        }
      },
      local.repository_credentials != null ? { repositoryCredentials = local.repository_credentials } : {}
    ),
  ], local.xray_sidecar != null ? [local.xray_sidecar] : []))

  tags = merge(var.tags, { Name = local.web_service_name })
}

# ─── Application Load Balancer ────────────────────────────────────────────────
resource "aws_lb" "this" {
  name               = "${var.name_prefix}-alb"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [var.alb_security_group_id]
  subnets            = var.public_subnet_ids

  # Strip HTTP headers the ALB considers malformed instead of forwarding them to
  # the tasks — defends the app tier against request-smuggling / header-injection
  # attempts. Account-independent hardening (no live resource required).
  drop_invalid_header_fields = true

  # Pinned because a security control in the core depends on it (AWS ARCH-27).
  # The core's break-glass admin rate limiter derives its bucket key from
  # X-Forwarded-For, SECOND ELEMENT FROM THE RIGHT: at the container the list
  # reads "<whatever the client sent...>, <viewer IP CloudFront appended>,
  # <CloudFront edge IP this ALB appended>". That selection is sound only while
  # every hop can append and no hop can rewrite — which is what "append" means.
  #
  #   "preserve" forwards the client's own header untouched, so the caller
  #              chooses the key and the limiter buckets whoever they claim.
  #   "remove"   deletes the header, so the limiter loses its trusted path.
  #
  # "append" is also the AWS default, so until now the dependency was real but
  # implicit: nothing here stated it and nothing would have failed if someone
  # set it otherwise. Stating it makes a change a visible diff, and
  # scripts/ci/test_alb_ingress_restricted.py fails the build if it moves.
  #
  # Valid values and default, read 2026-12-12:
  # https://docs.aws.amazon.com/elasticloadbalancing/latest/application/application-load-balancers.html
  xff_header_processing_mode = "append"

  tags = merge(var.tags, { Name = "${var.name_prefix}-alb" })
}

# Protocol, health-check protocol and name all follow var.web_tls_mode
# (locals.tf, AWS #180). Flipping the mode REPLACES this target group: the
# protocol is not updatable in place. create_before_destroy, together with a
# name that changes with every replacing argument (mode, port, protocol
# version, target type, VPC; locals.tf `web_target_group_name`), makes
# Terraform create the new group, move
# aws_lb_listener_rule.origin_verify and aws_ecs_service.web onto it (both are
# in-place updates), and only then destroy the old one. Without it the apply
# would try to delete a target group the listener rule still forwards to, which
# AWS refuses — "You can delete a target group if it is not referenced by any
# actions" (ResourceInUse),
# https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DeleteTargetGroup.html
# (retrieved 2026-12-21) — and stop half-way. The ECS service's
# load_balancer change is an in-place UpdateService — "For services using the
# rolling update (ECS) you can update ... load balancers" —
# https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html
# (retrieved 2026-12-21); the provider (hashicorp/aws 5.100.0, the locked
# version) does not mark `load_balancer` ForceNew, so the service is never
# replaced. See README.md → "Encryption in transit inside the VPC" for the
# short window of 503s while the new tasks register.
resource "aws_lb_target_group" "web" {
  name             = local.web_target_group_name
  port             = var.web_target_port
  protocol         = local.web_target_protocol
  protocol_version = local.web_target_protocol_version
  vpc_id           = var.vpc_id
  target_type      = local.web_target_type

  health_check {
    path                = "/api/health"
    protocol            = local.web_target_protocol
    healthy_threshold   = 2
    unhealthy_threshold = 3
    timeout             = 5
    interval            = 30
  }

  tags = merge(var.tags, { Name = "${var.name_prefix}-tg-web" })

  lifecycle {
    create_before_destroy = true

    # A target group name is at most 32 characters. In the default shape the
    # suffix is `-web` or `-tls` (four in either web_tls_mode), so name_prefix
    # may be 28, the same 28 the ALB's `-alb` allows; any other shape uses an
    # eight-character `-<hash>` suffix and needs name_prefix <= 24. This
    # states it at plan time (AWS #180).
    precondition {
      condition     = length(local.web_target_group_name) <= 32
      error_message = "The web target group name ${local.web_target_group_name} exceeds 32 characters; shorten name_prefix (at most 28 characters with web_target_port 3000, at most 24 otherwise), which the workload root builds as project_name-environment-region_short."
    }

    # In a TLS mode the core web image moves Next.js to 127.0.0.1:3001 and
    # serves TLS on PORT, and refuses to start when PORT is 3001 — core
    # apps/cna-web/runtime/tls.mjs `TLS_UPSTREAM_PORT = 3001` and start.mjs
    # "PORT ... is reserved for the loopback Next.js server" (core main at
    # 767c520, read 2026-12-21). PORT is read with parseInt, so the regex
    # matches what parseInt turns into 3001 (" 3001", "+03001", "3001x").
    # Either source of 3001 would crash-loop every web task; refuse at plan.
    precondition {
      condition = var.web_tls_mode != "self-signed" || (
        var.web_target_port != 3001 &&
        !can(regex("^\\s*\\+?0*3001(\\D|$)", lookup(var.web_environment, "PORT", "")))
      )
      error_message = "web_tls_mode = \"self-signed\" cannot use port 3001: the core web image reserves 127.0.0.1:3001 for its loopback Next.js server in that mode and exits on start. Choose another web_target_port (and PORT in web_environment, if set), or keep web_tls_mode = \"off\"."
    }
  }
}

# ─── Listeners ────────────────────────────────────────────────────────────────
# Unreachable under the platform root's default: with
# restrict_alb_ingress_to_cloudfront = true the ALB security group opens no port
# 80 at all, and CloudFront reaches this origin with origin_protocol_policy
# "https-only", so nothing ever connects to this listener. It exists only for
# the restrict_alb_ingress_to_cloudfront = false case, where 80 is open to
# 0.0.0.0/0 again and viewers arriving on 80 need the redirect to 443.
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"

    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}

resource "aws_lb_listener" "https" {
  count             = local.https_enabled ? 1 : 0
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.alb_certificate_arn

  # AWS ARCH-13 — DEFAULT DENY. This listener used to forward to the web target
  # group by default, so anything that reached the ALB on 443 reached the app.
  # The security group narrows that to the AWS-managed CloudFront
  # origin-facing prefix list, but that list covers every CloudFront
  # distribution in every AWS account: a stranger who learns this ALB's DNS
  # name can point their own distribution at it and arrive from inside the
  # list, with this deployment's CLOUDFRONT-scoped WAF web ACL nowhere on the
  # path.
  #
  # So the default is now a fixed 403 and the ONLY action that reaches a target
  # group is aws_lb_listener_rule.origin_verify below, whose condition is the
  # secret header our own distribution stamps on. The enforcement is the
  # listener's own structure — not an association that could be missing, not a
  # separate web ACL that could be detached, and not a comment.
  #
  # Chosen over a REGIONAL WAFv2 web ACL on the ALB because a web ACL is a
  # second resource plus an association: if the association is absent,
  # destroyed, or simply not yet consistent, the ALB keeps serving and the
  # control is silently off. A listener with no forwarding default action
  # cannot fail open — there is nothing left for it to fall through to.
  default_action {
    type = "fixed-response"

    fixed_response {
      content_type = local.origin_verify_denied_content_type
      message_body = local.origin_verify_denied_body
      status_code  = local.origin_verify_denied_status
    }
  }
}

# The one path from this listener to the application. Both origin-verify slots
# are accepted at all times (see modules/runtime): an ALB http-header condition
# ORs its values, so the value CloudFront is about to be told to send is
# already accepted before it is sent, and rotation needs no ordering between
# this rule and the distribution.
#
# Header values are matched case-insensitively and `*`/`?` are wildcards, which
# is why the generated secrets are alphanumeric only.
resource "aws_lb_listener_rule" "origin_verify" {
  count = local.https_enabled ? 1 : 0

  listener_arn = aws_lb_listener.https[0].arn
  priority     = local.origin_verify_rule_priority

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }

  condition {
    http_header {
      http_header_name = var.origin_verify_header_name
      values           = var.origin_verify_accepted_values
    }
  }

  tags = merge(var.tags, { Name = "${var.name_prefix}-alb-origin-verify" })

  # CORE #341 drain gate: the rule only moves to a replacement target group
  # after the migrator's preflight saw no web rollout and no draining target
  # (scripts/ci/run_ecs_migrator.sh). Without this edge, a web_tls_mode flip
  # could switch traffic to the new, empty group in parallel with the gate.
  # AWS #231: likewise behind the BYO readiness gate, so a refusal leaves the
  # rule on the old group instead of an empty one returning 503s.
  depends_on = [terraform_data.migration, terraform_data.byo_readiness]
}

# ─── Service Connect (private web → api path) ─────────────────────────────────
# Cloud Map HTTP namespace the api publishes itself into and the web tasks
# resolve from. The api is reachable as http://api:<api_target_port> from any
# task whose service is a Service Connect client in this namespace (web only).
# Replaces the former public ALB path rule for the
# api, which exposed /health, /metrics, /chat and /api/v1/* to the internet.
resource "aws_service_discovery_http_namespace" "this" {
  name        = var.name_prefix
  description = "ECS Service Connect namespace for ${var.name_prefix}"

  tags = merge(var.tags, { Name = var.name_prefix })
}

# Task-to-task traffic on the api port. The app security group is created by
# the platform root with ALB-only ingress; this rule lets the web tasks' Service
# Connect proxy reach the api tasks on the same security group. It lives here,
# with the service that needs it, so it is created and destroyed with it.
resource "aws_vpc_security_group_ingress_rule" "app_to_api" {
  security_group_id            = var.app_security_group_id
  description                  = "api port from the app tier itself (Service Connect web -> api)"
  referenced_security_group_id = var.app_security_group_id
  from_port                    = var.api_target_port
  to_port                      = var.api_target_port
  ip_protocol                  = "tcp"

  tags = merge(var.tags, { Name = "${var.name_prefix}-sgr-app-to-api" })
}

# ─── Services ─────────────────────────────────────────────────────────────────
resource "aws_ecs_service" "api" {
  name                  = local.api_service_name
  cluster               = aws_ecs_cluster.this.id
  task_definition       = aws_ecs_task_definition.api.arn
  desired_count         = local.api_desired_count
  launch_type           = "FARGATE"
  wait_for_steady_state = true

  network_configuration {
    subnets          = var.app_subnet_ids
    security_groups  = [var.app_security_group_id]
    assign_public_ip = false
  }

  # Publishes the api's named port as `api` in the namespace; Service Connect
  # injects the proxy sidecar and registers the tasks in Cloud Map.
  service_connect_configuration {
    enabled   = true
    namespace = aws_service_discovery_http_namespace.this.arn

    log_configuration {
      log_driver = "awslogs"
      options = {
        "awslogs-group"         = var.api_log_group_name
        "awslogs-region"        = var.aws_region
        "awslogs-stream-prefix" = "service-connect"
      }
    }

    service {
      port_name      = local.api_discovery_name
      discovery_name = local.api_discovery_name

      client_alias {
        port     = var.api_target_port
        dns_name = local.api_discovery_name
      }

      # AWS ARCH-06 (#75). Encrypts the web -> api hop, the one that carries the
      # CNA_API_TOKEN bearer token. Empty, and so absent from the plan, unless
      # var.enable_service_connect_tls is set; see service_connect_tls.tf for
      # what that provisions and what it costs. The client side needs nothing:
      # the web service is client-only and `tls` exists only on a service that
      # publishes a port.
      #
      # Drift (AWS #156): unlike Azure's peer-encryption flag (AZURE #114) this
      # block is NOT write-only. hashicorp/aws 5.100.0 reads issuer_cert_authority,
      # kms_key and role_arn back from the PRIMARY deployment on every refresh
      # (internal/service/ecs/service.go, flattenServiceConnectTLSConfiguration),
      # so removing TLS out of band shows as a plan diff. The one blind spot is a
      # PRIMARY deployment with no Service Connect configuration at all, which
      # the provider leaves unrefreshed; 210 reads the live value after every
      # apply (scripts/ci/record_service_connect_tls_evidence.py) and withholds
      # "healthy" unless it matches the `service_connect_tls` output.
      dynamic "tls" {
        for_each = aws_acmpca_certificate_authority.service_connect

        content {
          role_arn = aws_iam_role.service_connect_tls[0].arn

          issuer_cert_authority {
            aws_pca_authority_arn = tls.value.arn
          }
        }
      }
    }
  }

  # desired_count is managed by application autoscaling, not by Terraform,
  # once the service is running.
  lifecycle {
    ignore_changes = [desired_count]
  }

  # The CA must hold its own signed certificate and the role must hold its
  # policy before ECS tries to issue an end-entity certificate through either;
  # on destroy the ordering reverses, which is what AWS asks for: "Your AWS KMS
  # key, if provided, IAM role, and AWS Private CA dependencies should be
  # deleted after your Amazon ECS service." Both lists are empty when
  # var.enable_service_connect_tls is false.
  depends_on = [
    terraform_data.keyring_check,
    terraform_data.migration,
    terraform_data.byo_readiness,
    aws_vpc_security_group_ingress_rule.app_to_api,
    aws_acmpca_certificate_authority_certificate.service_connect,
    aws_iam_role_policy_attachment.service_connect_tls,
  ]
}

resource "aws_ecs_service" "web" {
  name            = local.web_service_name
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.web.arn
  desired_count   = local.web_desired_count
  launch_type     = "FARGATE"

  network_configuration {
    subnets          = var.app_subnet_ids
    security_groups  = [var.app_security_group_id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.web.arn
    container_name   = local.web_container_name
    container_port   = var.web_target_port
  }

  # Client-only enrolment (no `service` block): the web tasks get the Service
  # Connect proxy and can resolve `api`, but publish nothing themselves.
  service_connect_configuration {
    enabled   = true
    namespace = aws_service_discovery_http_namespace.this.arn

    log_configuration {
      log_driver = "awslogs"
      options = {
        "awslogs-group"         = var.web_log_group_name
        "awslogs-region"        = var.aws_region
        "awslogs-stream-prefix" = "service-connect"
      }
    }
  }

  lifecycle {
    ignore_changes = [desired_count]
  }

  # Create web only after the API service has reached steady state so a cold
  # apply does not start web tasks before the Service Connect API endpoint exists.
  #
  # The listener rule is in this list as of AWS ARCH-13. Until then the HTTPS
  # listener's own default action forwarded to the web target group, so the
  # target group acquired its load-balancer association when the listener was
  # created and depending on the listener was enough. The default action is now
  # a 403 and the ONLY forward lives in aws_lb_listener_rule.origin_verify, so
  # that rule is what associates the target group. Without this edge the rule
  # and this service are siblings in the graph, and a cold apply can call
  # CreateService first — "the target group ... does not have an associated
  # load balancer" — failing the first deploy of an environment partway through.
  depends_on = [
    terraform_data.keyring_check,
    terraform_data.migration,
    terraform_data.byo_readiness,
    aws_ecs_service.api,
    aws_lb_listener.https,
    aws_lb_listener_rule.origin_verify,
    aws_vpc_security_group_ingress_rule.app_to_api,
  ]
}

# =============================================================================
# Application Auto Scaling — mirrors Azure Container Apps' min/max replica
# scaling with target tracking on CPU and memory (plus ALB requests for web).
# Target tracking cannot scale a service out from zero (no datapoints with no
# tasks), so the api and web floors never drop below one task.
# =============================================================================

# ─── API service autoscaling ──────────────────────────────────────────────────
resource "aws_appautoscaling_target" "api" {
  count = var.enable_autoscaling ? 1 : 0

  max_capacity       = var.api_max_count
  min_capacity       = local.api_desired_count
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.api.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  service_namespace  = "ecs"
}

resource "aws_appautoscaling_policy" "api_cpu" {
  count = var.enable_autoscaling ? 1 : 0

  name               = "${local.api_service_name}-cpu-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.api[0].resource_id
  scalable_dimension = aws_appautoscaling_target.api[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.api[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
    target_value       = var.autoscaling_cpu_target_percent
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}

resource "aws_appautoscaling_policy" "api_memory" {
  count = var.enable_autoscaling ? 1 : 0

  name               = "${local.api_service_name}-memory-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.api[0].resource_id
  scalable_dimension = aws_appautoscaling_target.api[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.api[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageMemoryUtilization"
    }
    target_value       = var.autoscaling_memory_target_percent
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}

# ─── Web service autoscaling ──────────────────────────────────────────────────
resource "aws_appautoscaling_target" "web" {
  count = var.enable_autoscaling ? 1 : 0

  max_capacity       = var.web_max_count
  min_capacity       = local.web_desired_count
  resource_id        = "service/${aws_ecs_cluster.this.name}/${aws_ecs_service.web.name}"
  scalable_dimension = "ecs:service:DesiredCount"
  service_namespace  = "ecs"
}

resource "aws_appautoscaling_policy" "web_cpu" {
  count = var.enable_autoscaling ? 1 : 0

  name               = "${local.web_service_name}-cpu-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.web[0].resource_id
  scalable_dimension = aws_appautoscaling_target.web[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.web[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageCPUUtilization"
    }
    target_value       = var.autoscaling_cpu_target_percent
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}

resource "aws_appautoscaling_policy" "web_memory" {
  count = var.enable_autoscaling ? 1 : 0

  name               = "${local.web_service_name}-memory-scaling"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.web[0].resource_id
  scalable_dimension = aws_appautoscaling_target.web[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.web[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ECSServiceAverageMemoryUtilization"
    }
    target_value       = var.autoscaling_memory_target_percent
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}

# ─── ALB request count scaling (web) ──────────────────────────────────────────
# Mirrors Azure Container Apps' HTTP concurrency scaling trigger. Only the web
# service is an ALB target; the api scales on CPU/memory alone.
resource "aws_appautoscaling_policy" "web_alb_requests" {
  count = var.enable_autoscaling ? 1 : 0

  name               = "${local.web_service_name}-alb-requests"
  policy_type        = "TargetTrackingScaling"
  resource_id        = aws_appautoscaling_target.web[0].resource_id
  scalable_dimension = aws_appautoscaling_target.web[0].scalable_dimension
  service_namespace  = aws_appautoscaling_target.web[0].service_namespace

  target_tracking_scaling_policy_configuration {
    predefined_metric_specification {
      predefined_metric_type = "ALBRequestCountPerTarget"
      resource_label         = "${aws_lb.this.arn_suffix}/${aws_lb_target_group.web.arn_suffix}"
    }
    target_value       = var.autoscaling_requests_per_target
    scale_in_cooldown  = var.autoscaling_scale_in_cooldown
    scale_out_cooldown = var.autoscaling_scale_out_cooldown
  }
}
