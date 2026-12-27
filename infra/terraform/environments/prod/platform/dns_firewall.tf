# =============================================================================
# Route 53 Resolver DNS Firewall — egress domain allowlist (AWS #59, REVIEW.md
# R-006). Byte-identical in the dev and prod platform roots.
#
# Why DNS Firewall and not AWS Network Firewall. The app tier reaches the
# internet through the NAT gateway with an allow-all security-group egress rule
# (aws_vpc_security_group_egress_rule.app_all), so a compromised task could
# send data anywhere. Network Firewall would inspect the traffic itself (TLS
# SNI, IPs) but costs an hourly endpoint charge per AZ plus a per-GB processing
# charge and needs its own subnets and route-table rework. DNS Firewall works
# on the VPC Resolver, needs no routing change, and for this appliance's query
# volume costs cents a month ($0.60 per million queries inspected plus $0.0005
# per stored domain per month, Route 53 pricing read 2026-12-21:
# https://aws.amazon.com/route53/pricing/). For a customer-cloned,
# non-production deployment that is the proportionate control.
#
# What it does NOT stop, stated so nobody reads more into it: a connection to a
# literal IP address, a DNS query sent to a resolver other than the VPC
# Resolver, or DNS over HTTPS to an allowed host never reaches this rule group.
# It narrows name-based egress; it is not a packet filter.
#
# Mode (var.dns_firewall_mode):
#   alert (default) — every query that is not on the allowlist is let through
#     and logged with firewall_rule_action ALERT in the query log below. Nothing
#     can break, and the log shows exactly what the deployment resolves. AWS's
#     own guidance is to run a new blocking rule as Alert first:
#     https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-rule-actions.html
#     The VPC is set to fail OPEN in this mode: a rule group that blocks
#     nothing must not turn a DNS Firewall impairment into a SERVFAIL outage.
#   block — the same queries are answered NXDOMAIN, and the VPC fails CLOSED
#     (AWS's default: queries DNS Firewall cannot answer get SERVFAIL):
#     https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-vpc-configuration.html
#   off — no rule group, no association, no query log.
#
# The allowlist is derived from what the appliance actually resolves (README,
# "Egress DNS allowlist"):
#   AWS APIs            amazonaws.com, *.amazonaws.com (Bedrock, S3, Secrets
#                       Manager, Logs, STS, X-Ray, RDS endpoints, ECR)
#   Docker Hub          docker.io, *.docker.io (registry-1.docker.io and
#                       auth.docker.io: image pulls and cna-web's image-update
#                       check) plus the three exact layer-blob hosts Docker
#                       documents: production.cloudfront.docker.com (current
#                       allow-list page), production.cloudflare.docker.com
#                       (paid plans) and the
#                       docker-images-prod.<id>.r2.cloudflarestorage.com bucket
#                       (Personal and anonymous pulls). Exact names only, never
#                       a *.r2.cloudflarestorage.com or *.cloudfront.net
#                       wildcard. Read 2026-12-21:
#                       https://docs.docker.com/desktop/setup/allow-list/
#   ECR Public          public.ecr.aws (the pinned X-Ray daemon image). Its
#                       layer redirect host is not documented; confirm it from
#                       the alert-mode query log before switching to block.
#   Entra ID sign-in    login.microsoftonline.com, graph.microsoft.com
#   Azure discovery     management.azure.com, api.loganalytics.io (the cna
#                       scanner's azure-mgmt-* and LogsQueryClient defaults)
#   BYO AI providers    only when var.enable_byo_api is true (CNA_ENABLE_BYO_API,
#                       AWS #217) and var.byo_ai_providers is non-empty, which
#                       is byo-api only: api.anthropic.com for anthropic,
#                       api.openai.com for openai (the IDs core's
#                       CNA_BYO_AI_PROVIDERS accepts, reached with the default
#                       SDK base URLs), plus learn.microsoft.com for the Learn
#                       citations the BYO engines fetch (Core #305). That case
#                       also requires dns_firewall_mode = block (Core #179).
#                       Keys arrive only through the cna-web AI Engine page,
#                       never through a Terraform or workflow input.
#   VPC-internal names  *.internal
# plus var.dns_firewall_additional_domains for hosts only the customer knows
# (MCP endpoints, a CDN a registry redirects to). Review the ALERT entries in
# the query log, add what is legitimate, then switch to block.
# =============================================================================

locals {
  dns_firewall_enabled = var.dns_firewall_mode != "off"

  dns_firewall_allowed_domains = distinct(concat(
    [
      "amazonaws.com",
      "*.amazonaws.com",
      "docker.io",
      "*.docker.io",
      "production.cloudfront.docker.com",
      "production.cloudflare.docker.com",
      "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com",
      "public.ecr.aws",
      "login.microsoftonline.com",
      "graph.microsoft.com",
      "management.azure.com",
      "api.loganalytics.io",
      "*.internal",
    ],
    local.dns_firewall_byo_domains,
    var.dns_firewall_additional_domains,
  ))

  # AWS #217: BYO provider egress exists only when the deploy gate is on and a
  # provider is configured; in saas byo_ai_providers is [] and nothing is added.
  dns_firewall_byo_enabled = var.enable_byo_api && length(var.byo_ai_providers) > 0
  dns_firewall_byo_domains = local.dns_firewall_byo_enabled ? concat(
    [for p in var.byo_ai_providers : p == "anthropic" ? "api.anthropic.com" : "api.openai.com"],
    ["learn.microsoft.com"],
  ) : []
}

resource "aws_route53_resolver_firewall_domain_list" "allowed" {
  count   = local.dns_firewall_enabled ? 1 : 0
  name    = "${local.name_prefix}-egress-allowed"
  domains = local.dns_firewall_allowed_domains

  tags = { Name = "${local.name_prefix}-egress-allowed" }
}

# "*" matches every domain; it sits behind the allow rule so only what the
# allowlist did not match reaches it.
resource "aws_route53_resolver_firewall_domain_list" "everything_else" {
  count   = local.dns_firewall_enabled ? 1 : 0
  name    = "${local.name_prefix}-egress-everything-else"
  domains = ["*"]

  tags = { Name = "${local.name_prefix}-egress-everything-else" }
}

resource "aws_route53_resolver_firewall_rule_group" "egress" {
  count = local.dns_firewall_enabled ? 1 : 0
  name  = "${local.name_prefix}-egress"

  tags = { Name = "${local.name_prefix}-egress" }
}

resource "aws_route53_resolver_firewall_rule" "allow_listed" {
  count                   = local.dns_firewall_enabled ? 1 : 0
  name                    = "${local.name_prefix}-allow-listed"
  action                  = "ALLOW"
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.allowed[0].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.egress[0].id
  priority                = 100
}

resource "aws_route53_resolver_firewall_rule" "everything_else" {
  count                   = local.dns_firewall_enabled ? 1 : 0
  name                    = "${local.name_prefix}-everything-else"
  action                  = var.dns_firewall_mode == "block" ? "BLOCK" : "ALERT"
  block_response          = var.dns_firewall_mode == "block" ? "NXDOMAIN" : null
  firewall_domain_list_id = aws_route53_resolver_firewall_domain_list.everything_else[0].id
  firewall_rule_group_id  = aws_route53_resolver_firewall_rule_group.egress[0].id
  priority                = 200
}

resource "aws_route53_resolver_firewall_rule_group_association" "egress" {
  count                  = local.dns_firewall_enabled ? 1 : 0
  name                   = "${local.name_prefix}-egress"
  firewall_rule_group_id = aws_route53_resolver_firewall_rule_group.egress[0].id
  vpc_id                 = aws_vpc.this.id
  priority               = 1000
  # Left off so 330-teardown can disassociate the group and destroy the VPC.
  mutation_protection = "DISABLED"

  tags = { Name = "${local.name_prefix}-egress" }

  depends_on = [
    aws_route53_resolver_firewall_rule.allow_listed,
    aws_route53_resolver_firewall_rule.everything_else,
  ]
}

resource "aws_route53_resolver_firewall_config" "this" {
  count              = local.dns_firewall_enabled ? 1 : 0
  resource_id        = aws_vpc.this.id
  firewall_fail_open = var.dns_firewall_mode == "block" ? "DISABLED" : "ENABLED"
}

# ─── Resolver query log ───────────────────────────────────────────────────────
# DNS Firewall writes ALERT and BLOCK decisions only into the Resolver query
# log (firewall_rule_action, firewall_domain_list_id); without this there is no
# record of what alert mode saw. Same retention as the flow logs.
# https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/firewall-resolver-query-logs-configuring.html
resource "aws_cloudwatch_log_group" "dns_query" {
  count             = local.dns_firewall_enabled ? 1 : 0
  name              = "/vpc/resolver-query-logs/${local.name_prefix}"
  retention_in_days = var.flow_log_retention_days

  tags = { Name = "${local.name_prefix}-resolver-query-logs" }
}

resource "aws_route53_resolver_query_log_config" "this" {
  count           = local.dns_firewall_enabled ? 1 : 0
  name            = "${local.name_prefix}-resolver-query-logs"
  destination_arn = aws_cloudwatch_log_group.dns_query[0].arn

  tags = { Name = "${local.name_prefix}-resolver-query-logs" }
}

resource "aws_route53_resolver_query_log_config_association" "this" {
  count                        = local.dns_firewall_enabled ? 1 : 0
  resolver_query_log_config_id = aws_route53_resolver_query_log_config.this[0].id
  resource_id                  = aws_vpc.this.id
}
