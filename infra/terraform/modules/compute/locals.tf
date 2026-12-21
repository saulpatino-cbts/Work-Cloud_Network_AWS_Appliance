locals {
  cluster_name = "${var.name_prefix}-cluster"

  api_service_name = "${var.name_prefix}-api"
  web_service_name = "${var.name_prefix}-web"

  # Container names are load-bearing: the service load_balancer block references
  # them, so they must match the container_definitions name exactly.
  api_container_name = "cna-api"
  web_container_name = "cna-web"

  # HTTPS listener exists only when a cert ARN is supplied — an ACM cert is
  # created/validated externally (spec §12.2).
  https_enabled = var.alb_certificate_arn != null

  # ── Origin-verify enforcement (AWS ARCH-13) ────────────────────────────────
  # The HTTPS listener's default action and the one rule that gets past it.
  # Declared here rather than written at the call site, so the refusal is one
  # named thing: a plain 403 that says nothing about the app behind it.
  origin_verify_rule_priority       = 1
  origin_verify_denied_status       = "403"
  origin_verify_denied_content_type = "text/plain"
  origin_verify_denied_body         = "Forbidden"

  # Service Connect: the api publishes its named port under this discovery
  # name, so web tasks reach it at http://api:<api_target_port>. The URL is
  # injected into the web container as CNA_API_INTERNAL_URL (core contract).
  api_discovery_name = "api"
  api_internal_url   = "http://${local.api_discovery_name}:${var.api_target_port}"

  # The api and web services are target-tracking scaled and cannot come back
  # from zero (no metric datapoints without tasks), so their floor is always
  # at least one task.
  api_desired_count = max(1, var.api_min_count)
  web_desired_count = max(1, var.web_min_count)

  # ── ALB -> web encryption in transit (AWS #180, core CORE #251) ────────────
  # `off` keeps the web container on plain HTTP; `self-signed` makes the core
  # web image generate an in-memory ECDSA P-256 certificate at every start and
  # serve HTTPS on the same port. Everything that has to agree with the
  # container's listener is derived from the one variable here, so the target
  # group, its health check and the ECS container health check can never
  # disagree with what the container serves.
  #
  # The ALB does not validate target certificates, so a self-signed one is
  # enough: "The load balancer does not validate these certificates. Therefore,
  # you can use self-signed certificates or certificates that have expired."
  # https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-target-groups.html
  # (retrieved 2026-12-21).
  web_tls_enabled     = var.web_tls_mode == "self-signed"
  web_target_protocol = local.web_tls_enabled ? "HTTPS" : "HTTP"

  # HTTP/1.1 to the target in both modes: the container's TLS forwarder offers
  # no ALPN and no HTTP/2. "HTTP1" is also the AWS default, so stating it is no
  # diff on an existing HTTP target group.
  web_target_protocol_version = "HTTP1"

  # A target group's protocol cannot change in place; the provider replaces it.
  # The name carries the mode so that the replacement can be created BEFORE the
  # old one is destroyed (create_before_destroy on the resource): two target
  # groups may not share a name. `off` keeps the name every existing deployment
  # already has, so the default is no diff at all.
  web_target_group_name = local.web_tls_enabled ? "${var.name_prefix}-web-tls" : "${var.name_prefix}-web"

  # The ECS container health check must speak the container's protocol, or a
  # self-signed task is marked unhealthy and replaced forever. Off: the exact
  # command every deployment already runs. Self-signed: the same probe over
  # HTTPS with certificate verification off for this loopback call only — the
  # certificate is generated per start and there is no trust anchor to check
  # (the core's own runtime/healthcheck.mjs makes the same choice). Both keep
  # the same pass rule, status < 500, so the mode changes only the transport.
  # (A 503 therefore fails both; that this contradicts the main.tf comment is
  # tracked as AWS #189 and is not changed by #180.)
  web_container_health_command = local.web_tls_enabled ? (
    "node -e \"require('https').get({host:'127.0.0.1',port:${var.web_target_port},path:'/api/health',rejectUnauthorized:false,timeout:4000},r=>process.exit(r.statusCode<500?0:1)).on('timeout',()=>process.exit(1)).on('error',()=>process.exit(1))\""
    ) : (
    "node -e \"fetch('http://127.0.0.1:${var.web_target_port}/api/health').then(r=>process.exit(r.status<500?0:1)).catch(()=>process.exit(1))\""
  )

  # Container-definition env/secret shapes derived from the input maps.
  # CNA_WEB_TLS_MODE is set by this module, last in the merge, so a caller's
  # web_environment can never make the container's listener disagree with the
  # target group above. It goes to the web container only: the api is reached
  # over Service Connect, never through this target group.
  api_environment = [for k, v in var.api_environment : { name = k, value = v }]
  web_environment = [
    for k, v in merge(var.web_environment, {
      CNA_API_INTERNAL_URL = local.api_internal_url
      CNA_WEB_TLS_MODE     = var.web_tls_mode
    }) : { name = k, value = v }
  ]

  api_secrets = [for k, arn in var.api_secrets : { name = k, valueFrom = arn }]
  web_secrets = [for k, arn in var.web_secrets : { name = k, valueFrom = arn }]

  repository_credentials = var.dockerhub_secret_arn != null ? { credentialsParameter = var.dockerhub_secret_arn } : null

  # X-Ray daemon sidecar container definition (injected into each task when enabled).
  xray_sidecar = var.enable_xray ? {
    name      = "xray-daemon"
    image     = var.xray_daemon_image
    essential = false
    cpu       = 32
    memory    = 64
    portMappings = [
      { containerPort = 2000, protocol = "udp" }
    ]
    logConfiguration = {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = var.xray_log_group_name
        "awslogs-region"        = var.aws_region
        "awslogs-stream-prefix" = "xray"
      }
    }
  } : null

  # Environment variable injected into application containers to point SDK at local daemon.
  xray_env_var = var.enable_xray ? [{ name = "AWS_XRAY_DAEMON_ADDRESS", value = "127.0.0.1:2000" }] : []
}
