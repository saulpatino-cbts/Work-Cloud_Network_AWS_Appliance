locals {
  cluster_name = "${var.name_prefix}-cluster"

  api_service_name = "${var.name_prefix}-api"
  web_service_name = "${var.name_prefix}-web"

  # Container names are load-bearing: the service load_balancer block references
  # them, so they must match the container_definitions name exactly.
  api_container_name = "cna-api"
  web_container_name = "cna-web"
  # The one-off web-image keyring preflight (keyring_check.tf, AWS #231).
  keyring_check_container_name = "cna-keyring-check"
  byo_readiness_container_name = "cna-byo-readiness"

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

  web_target_type = "ip"

  # Every argument the provider replaces the target group for. In
  # hashicorp/aws 5.100.0 (internal/service/elbv2/target_group.go) port,
  # protocol, protocol_version, target_type, vpc_id, ip_address_type, name and
  # name_prefix are ForceNew; the resource sets no ip_address_type and no
  # name_prefix, so the first five are the whole list.
  web_target_group_identity = {
    port             = var.web_target_port
    protocol         = local.web_target_protocol
    protocol_version = local.web_target_protocol_version
    target_type      = local.web_target_type
    vpc_id           = var.vpc_id
  }

  # The shape every deployment has had so far: port 3000, HTTP1, ip targets.
  web_target_group_default_shape = (
    var.web_target_port == 3000 &&
    local.web_target_protocol_version == "HTTP1" &&
    local.web_target_type == "ip"
  )

  # The web target group carries create_before_destroy, so any replacement
  # creates the new group while the old one still holds its name, and AWS
  # refuses a duplicate name. The name must therefore change whenever an
  # argument in web_target_group_identity does:
  #   - default shape, mode off:         <prefix>-web (the name every existing
  #     deployment already has: an upgrade plans no replacement);
  #   - default shape, mode self-signed: <prefix>-tls (protocol differs);
  #   - anything else: <prefix>-<7 hex of sha1(identity)>, which changes with
  #     port, protocol, protocol_version, target_type or vpc_id, and is never
  #     `web` or `tls`. That form needs name_prefix <= 24 (precondition).
  # Not covered: moving the VPC while in the default shape keeps the fixed name
  # (README → "Encryption in transit inside the VPC").
  web_target_group_name = (
    local.web_target_group_default_shape
    ? (local.web_tls_enabled ? "${var.name_prefix}-tls" : "${var.name_prefix}-web")
    : "${var.name_prefix}-${substr(sha1(jsonencode(local.web_target_group_identity)), 0, 7)}"
  )

  # The ECS container health check must speak the container's protocol, or a
  # self-signed task is marked unhealthy and replaced forever. Off: the exact
  # command every deployment already runs. Self-signed: the same probe over
  # HTTPS with certificate verification off for this loopback call only — the
  # certificate is generated per start and there is no trust anchor to check
  # (the core's own runtime/healthcheck.mjs makes the same choice). Both keep
  # the same pass rule, so the mode changes only the transport: pass on any
  # status below 500 and on 503, which `/api/health` returns while the database
  # is unreachable (AWS #189). Liveness must not depend on the database, or a
  # database outage restarts the web tier; any other 5xx, a timeout or no
  # answer still fails.
  web_container_health_command = local.web_tls_enabled ? (
    "node -e \"require('https').get({host:'127.0.0.1',port:${var.web_target_port},path:'/api/health',rejectUnauthorized:false,timeout:4000},r=>process.exit(r.statusCode<500||r.statusCode===503?0:1)).on('timeout',()=>process.exit(1)).on('error',()=>process.exit(1))\""
    ) : (
    "node -e \"fetch('http://127.0.0.1:${var.web_target_port}/api/health').then(r=>process.exit(r.status<500||r.status===503?0:1)).catch(()=>process.exit(1))\""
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

  repository_credentials = var.image_repository == "" && var.dockerhub_secret_arn != null ? { credentialsParameter = var.dockerhub_secret_arn } : null

  # AWS #174, catalog v2: the variables keep the canonical docker.io reference
  # the core publishes; when the vendor ECR repository is configured the
  # tasks pull the same tag and digest from it (the digest is the image's
  # identity in both registries, and 210 compared it before this plan). A
  # reference that is not canonical fails the plan here rather than being
  # pulled from somewhere else.
  _canonical_image_tail = "^docker\\.io/[a-z0-9][a-z0-9_-]*/cna(:[A-Za-z0-9_.-]+@sha256:[0-9a-f]{64})$"
  pull_api_image        = var.image_repository == "" ? var.api_image : "${var.image_repository}${regex(local._canonical_image_tail, var.api_image)[0]}"
  pull_web_image        = var.image_repository == "" ? var.web_image : "${var.image_repository}${regex(local._canonical_image_tail, var.web_image)[0]}"
  pull_migrator_image   = var.image_repository == "" || var.migrator_image == null ? var.migrator_image : "${var.image_repository}${regex(local._canonical_image_tail, var.migrator_image)[0]}"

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
