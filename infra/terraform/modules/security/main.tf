# =============================================================================
# Security (edge) — WAF + CloudFront over the single ALB origin
# (source: migrate/cloudfront.tf). Mirrors the Azure security module (Front Door
# + WAF). The WAF is CLOUDFRONT-scoped and therefore created in us-east-1 via
# the aws.us_east_1 provider alias (spec §12.3).
# =============================================================================

# ─── WAFv2 web ACL (CLOUDFRONT scope, us-east-1) ──────────────────────────────
#
# AWS ARCH-27, no plan-time lookup — read this before adding one.
#
# ARCH-26 moved the CloudFront managed policies onto data sources so a wrong ID
# fails at plan instead of mid-apply (see further down this file). The same
# move is NOT available for the managed rule-group names in
# local.waf_managed_rules at this repository's provider version, and the
# attempt was made and reverted rather than guessed at:
#
#   * `aws_wafv2_rule_group` (data source) takes name, scope and region, and
#     has no vendor_name. Its page says only "retrieves the summary of a WAFv2
#     Rule Group" and never mentions ownership, so "it covers only
#     CUSTOMER-managed groups" is an INFERENCE from the missing argument, not
#     something the documentation states.
#   * `aws_wafv2_managed_rule_group` (data source) is the right one — it takes
#     name, vendor_name and scope, and calls DescribeManagedRuleGroup — but it
#     first shipped in hashicorp/aws v6.29.0 (provider CHANGELOG, "6.29.0
#     (January 28, 2026)", New Data Source). Every root here pins `~> 5.0`;
#     adding the data source and running `terraform validate` on
#     environments/dev/workload on 2026-12-12 was rejected outright: "The
#     provider hashicorp/aws does not support data source
#     aws_wafv2_managed_rule_group". That init resolved v5.100.0 locally — no
#     .terraform.lock.hcl is committed anywhere in this repository, so `~> 5.0`
#     floats and the exact 5.x is per-run, not a property of the tree.
#     Crossing the 5.x -> 6.x major is a change to every root and both
#     appliances, not part of ARCH-27. (Upstream is already at 6.75.0, so this
#     gap is a consequence of a stale pin as much as of the provider.)
#   * `managed_rule_group_statement` itself documents no provider-side
#     validation of `name` — again an inference from its absence from the page,
#     consistent with the observed validate behaviour.
#
# So a wrong rule-group name here is still only rejected at CreateWebACL, and
# the OFFLINE guard scripts/ci/test_waf_managed_rule_groups.py is the whole of
# the protection: it pins every name in the tree to the AWS page it was quoted
# from. That guard also reads the provider constraint in every root, and the
# moment one of them can resolve a provider carrying the data source it stops
# accepting this note and demands the lookup instead — so the gap does not
# outlive its reason.
resource "aws_wafv2_web_acl" "platform" {
  provider    = aws.us_east_1
  name        = "${var.name_prefix}-waf"
  description = "CNA platform edge WAF"
  scope       = "CLOUDFRONT"

  default_action {
    allow {}
  }

  # ─── Portal token path: label only, never decide (AWS #167) ─────────────────
  # The core's 30-day client portal link is GET /api/portal/<token> (and
  # .../<token>/d/<name>): an HMAC-signed bearer token IN THE URL PATH. WAF log
  # records carry httpRequest.uri, so every portal request would otherwise put
  # a live token in the aws-waf-logs-* group for log_retention_days. This rule
  # does nothing but attach local.portal_token_path_label; the logging filter on
  # aws_wafv2_web_acl_logging_configuration.platform below DROPS every record
  # carrying it. Sources, read 2026-12-21:
  #   Count is non-terminating; evaluation continues and the rule can add labels
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-action.html
  #   Logging filters keep or drop records by rule action and by label
  #   https://docs.aws.amazon.com/waf/latest/developerguide/logging-management-configure.html
  #   https://docs.aws.amazon.com/waf/latest/APIReference/API_LoggingFilter.html
  #
  # Priority 0, below every other rule (auth Allow rules 1-3, managed groups
  # 10-30): WAF evaluates in priority order and an Allow or Block terminates
  # evaluation, so the label must be attached before any rule can decide. As a
  # Count it changes no allow/block outcome.
  #
  # Two statements, OR'd; either one labels:
  #   * REGEX on the URL-decoded, lower-cased, NOT normalised path: a path
  #     segment `api` followed, anywhere later, by a path segment `portal`,
  #     with `/` or `\` as separators. Normalisation only ever REMOVES
  #     segments, so every path the web tier resolves to /api/portal/<token>
  #     holds both segments literally, in that order, whatever dot segments,
  #     doubled slashes or backslashes surround them. This branch sees
  #     `/api//portal/<token>/%2e%2e/%2e%2e/health` and
  #     `/api/portal/<token>/%2e%2e/%2e%2e/health`, which normalise to
  #     /api/health (reviews of #186 and #195). WAF has no transformation
  #     that collapses slashes without also resolving back-references, so a
  #     regex is the way to accept a noncanonical prefix without trusting the
  #     suffix. Non-capturing groups only: AWS WAF does not support capturing
  #     subexpressions.
  #   * CONTAINS "/api/portal/" after URL_DECODE, NORMALIZE_PATH_WIN,
  #     LOWERCASE. NORMALIZE_PATH_WIN turns `\` into `/` and then applies
  #     NORMALIZE_PATH, so `\api\portal\<token>` and `/api%5cportal%5c<token>`
  #     are caught as well (security review of #195). Kept as a second,
  #     independent form of the same test.
  # CONTAINS, not STARTS_WITH: NORMALIZE_PATH leaves leading duplicate slashes
  # alone, so `//api/portal/..` would slip a STARTS_WITH match. Over-matching
  # (e.g. /api/<x>/portal/<y>) only drops a few more log records.
  # WCU: regex 3 + 2 transformations x 10 = 23; CONTAINS 10 + 3 x 10 = 40;
  # an OR costs the sum of its statements: 63 WCU, well inside the 1,500 WCU
  # web ACL base price tier. Sources, read 2026-12-21:
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-regex-match.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-regex-pattern-support.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/aws-waf-capacity-units.html
  #
  # Sampling is OFF for this rule: redaction and logging filters do not apply
  # to sampled requests ("has no impact on request sampling"), and a rule's own
  # samples would be a portal-only token list. The web ACL's sampling (below)
  # can still hold a portal URI for up to 3 hours, readable only by a
  # principal with wafv2:GetSampledRequests — a residual, documented in the
  # README. Metrics stay on: the request count is the forensic signal that is
  # kept.
  rule {
    name     = "portal-token-path-label"
    priority = 0

    action {
      count {}
    }

    rule_label {
      name = local.portal_token_path_label
    }

    statement {
      or_statement {
        statement {
          regex_match_statement {
            regex_string = "(?:^|[/\\\\])api(?:[/\\\\].*)?[/\\\\]portal(?:[/\\\\]|$)"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "URL_DECODE"
            }
            text_transformation {
              priority = 1
              type     = "LOWERCASE"
            }
          }
        }
        statement {
          byte_match_statement {
            search_string         = "/api/portal/"
            positional_constraint = "CONTAINS"
            field_to_match {
              uri_path {}
            }
            text_transformation {
              priority = 0
              type     = "URL_DECODE"
            }
            text_transformation {
              priority = 1
              type     = "NORMALIZE_PATH_WIN"
            }
            text_transformation {
              priority = 2
              type     = "LOWERCASE"
            }
          }
        }
      }
    }

    visibility_config {
      sampled_requests_enabled   = false
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-portal-token-path"
    }
  }

  # ─── Auth.js v5 exclusion rules (mirrors Azure Front Door WAF exclusions) ───
  # Auth.js v5 Server Actions POST to /auth/signin with a Next-Action header and
  # text/plain body. OAuth callbacks arrive at /api/auth/callback/* with long
  # JWT-like ?code= and ?state= params. These trigger SQLI and anomaly-scoring
  # rules in the managed rule groups below.
  #
  # Strategy: Allow auth paths ONLY for specific field patterns that are known
  # false-positive sources, using scope-down statements to limit the exemption.
  # This mirrors Azure's approach of field-specific exclusions rather than a
  # blanket path-based Allow.
  #
  # AWS #198: an Allow ends evaluation, so the managed groups below never see a
  # request one of these rules allows. The path test is a LOWERCASE-only
  # STARTS_WITH, so `/auth/../api/x` used to qualify while the origin resolves
  # it to /api/x. Every rule therefore also requires, as two not_statements in
  # its and_statement, that the URL_DECODE-d path contains neither ".." nor "%":
  #   * ".." after one decode covers `..`, `%2e%2e`, `.%2e`, `..%2f` and the
  #     backslash forms (`\auth\..\api` already fails the prefix test, and
  #     `/auth/..\api` still contains "..");
  #   * "%" after one decode covers every deeper encoding (`%252e`, `%u002e`):
  #     anything still percent-encoded after one decode is refused, at any depth.
  # Auth.js paths are plain ASCII and never contain either, so a legitimate
  # request is unaffected; a refused one loses only the Allow and is then
  # inspected by the managed groups (fail closed, at worst a false positive).
  # Not chosen: URL_DECODE + NORMALIZE_PATH_WIN + LOWERCASE on the prefix. It
  # makes the WAF resolve the path its own way, which opens the reverse case:
  # `/api/x/..%2f..%2fauth/x` normalises to `/auth/x` and is Allowed while an
  # origin that does not decode %2f routes it under /api. It also adds 60 WCU
  # across the six prefix tests and would push the ACL past 1,500.
  # scripts/ci/test_waf_allow_scope_down.py pins the exclusion on every Allow
  # rule and simulates the bypass paths.
  # WCU per rule: + 2 x (CONTAINS 10 + URL_DECODE 10) = 40, so +120 in all. The
  # web ACL total is 1,409 if a NONE transformation is free and 1,459 if it
  # costs 10 like the others (portal 63; rules 27-57, 74-84, 25-35 before; the
  # managed groups 700 + 200 + 200), under the 1,500 WCU base price tier.
  # Sources, read 2026-12-21:
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-not.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-size-constraint-match.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html
  #   https://docs.aws.amazon.com/waf/latest/developerguide/aws-waf-capacity-units.html

  # Rule 1: Allow OAuth callback query params (code, state, session_state) on auth paths
  rule {
    name     = "auth-allow-oauth-query-params"
    priority = 1

    action {
      allow {}
    }

    statement {
      and_statement {
        statement {
          or_statement {
            statement {
              byte_match_statement {
                search_string         = "/auth/"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/api/auth/"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = ".."
                positional_constraint = "CONTAINS"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "URL_DECODE"
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = "%"
                positional_constraint = "CONTAINS"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "URL_DECODE"
                }
              }
            }
          }
        }
        statement {
          or_statement {
            statement {
              size_constraint_statement {
                comparison_operator = "GT"
                size                = 0
                field_to_match {
                  single_query_argument {
                    name = "code"
                  }
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              size_constraint_statement {
                comparison_operator = "GT"
                size                = 0
                field_to_match {
                  single_query_argument {
                    name = "state"
                  }
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              size_constraint_statement {
                comparison_operator = "GT"
                size                = 0
                field_to_match {
                  single_query_argument {
                    name = "session_state"
                  }
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
          }
        }
      }
    }

    visibility_config {
      sampled_requests_enabled   = true
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-auth-oauth-params"
    }
  }

  # Rule 2: Allow auth paths with authjs cookies (these trip anomaly scoring)
  rule {
    name     = "auth-allow-session-cookies"
    priority = 2

    action {
      allow {}
    }

    statement {
      and_statement {
        statement {
          or_statement {
            statement {
              byte_match_statement {
                search_string         = "/auth/"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/api/auth/"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = ".."
                positional_constraint = "CONTAINS"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "URL_DECODE"
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = "%"
                positional_constraint = "CONTAINS"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "URL_DECODE"
                }
              }
            }
          }
        }
        statement {
          or_statement {
            statement {
              byte_match_statement {
                search_string         = "authjs."
                positional_constraint = "CONTAINS"
                field_to_match {
                  single_header {
                    name = "cookie"
                  }
                }
                text_transformation {
                  priority = 0
                  type     = "NONE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "__secure-authjs."
                positional_constraint = "CONTAINS"
                field_to_match {
                  single_header {
                    name = "cookie"
                  }
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "__host-authjs."
                positional_constraint = "CONTAINS"
                field_to_match {
                  single_header {
                    name = "cookie"
                  }
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
          }
        }
      }
    }

    visibility_config {
      sampled_requests_enabled   = true
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-auth-session-cookies"
    }
  }

  # Rule 3: Allow auth paths with Next-Action header (Server Actions marker)
  rule {
    name     = "auth-allow-next-action-header"
    priority = 3

    action {
      allow {}
    }

    statement {
      and_statement {
        statement {
          or_statement {
            statement {
              byte_match_statement {
                search_string         = "/auth/"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
            statement {
              byte_match_statement {
                search_string         = "/api/auth/"
                positional_constraint = "STARTS_WITH"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "LOWERCASE"
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = ".."
                positional_constraint = "CONTAINS"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "URL_DECODE"
                }
              }
            }
          }
        }
        statement {
          not_statement {
            statement {
              byte_match_statement {
                search_string         = "%"
                positional_constraint = "CONTAINS"
                field_to_match {
                  uri_path {}
                }
                text_transformation {
                  priority = 0
                  type     = "URL_DECODE"
                }
              }
            }
          }
        }
        statement {
          size_constraint_statement {
            comparison_operator = "GT"
            size                = 0
            field_to_match {
              single_header {
                name = "next-action"
              }
            }
            text_transformation {
              priority = 0
              type     = "NONE"
            }
          }
        }
      }
    }

    visibility_config {
      sampled_requests_enabled   = true
      cloudwatch_metrics_enabled = true
      metric_name                = "${var.name_prefix}-auth-next-action"
    }
  }

  # ─── AWS Managed Rule Groups ────────────────────────────────────────────────
  dynamic "rule" {
    for_each = { for r in local.waf_managed_rules : r.name => r }

    content {
      name     = rule.value.name
      priority = rule.value.priority

      override_action {
        dynamic "none" {
          for_each = var.waf_override_action == "none" ? [1] : []
          content {}
        }
        dynamic "count" {
          for_each = var.waf_override_action == "count" ? [1] : []
          content {}
        }
      }

      statement {
        managed_rule_group_statement {
          # Not resolved at plan: see the ARCH-27 note at the top of this file
          # for why, and for the one condition under which that changes.
          name        = rule.value.rule_group
          vendor_name = "AWS"
        }
      }

      visibility_config {
        sampled_requests_enabled   = true
        cloudwatch_metrics_enabled = true
        metric_name                = rule.value.metric_name
      }
    }
  }

  visibility_config {
    sampled_requests_enabled   = true
    cloudwatch_metrics_enabled = true
    metric_name                = "${var.name_prefix}-waf"
  }

  tags = merge(var.tags, { Name = "${var.name_prefix}-waf" })
}

# ─── WAF web-ACL logging (CloudWatch Logs, us-east-1) ─────────────────────────
# A CLOUDFRONT-scoped web ACL can only log to a destination in us-east-1, and
# WAF requires the log-group name to start with "aws-waf-logs-". The platform's
# customer-managed KMS key lives in the deployment region and cannot encrypt a
# log group in another one, so this group uses the CloudWatch Logs service key.
# The cookie and authorization headers are redacted before delivery so a
# session token never lands in a log line.
resource "aws_cloudwatch_log_group" "waf" {
  count             = var.enable_edge_logging ? 1 : 0
  provider          = aws.us_east_1
  name              = "aws-waf-logs-${var.name_prefix}"
  retention_in_days = var.log_retention_days

  tags = merge(var.tags, { Name = "${var.name_prefix}-waf-logs" })
}

resource "aws_wafv2_web_acl_logging_configuration" "platform" {
  count                   = var.enable_edge_logging ? 1 : 0
  provider                = aws.us_east_1
  resource_arn            = aws_wafv2_web_acl.platform.arn
  log_destination_configs = [aws_cloudwatch_log_group.waf[0].arn]

  redacted_fields {
    single_header {
      name = "cookie"
    }
  }

  redacted_fields {
    single_header {
      name = "authorization"
    }
  }

  # AWS #167: drop every record the portal-token-path rule labelled, whatever
  # the terminating action — ALLOW, BLOCK or a managed-rule false positive alike.
  # A blocked portal request can still carry a valid token, and WAF cannot
  # redact the path of one record and not another: RedactedFields applies to
  # every record (UriPath redaction would blank the path of ALL requests and
  # with it the forensic value of the whole log). Every other record is kept
  # as before. The CloudWatch metric of the label rule still counts portal
  # requests, and CloudFront standard logs v2 still record them, without the
  # path, query or Referer (aws_cloudwatch_log_delivery.edge_access below).
  # label_name must be fully qualified.
  # Sources, read 2026-12-21:
  #   https://docs.aws.amazon.com/waf/latest/APIReference/API_LoggingFilter.html
  #   https://docs.aws.amazon.com/waf/latest/APIReference/API_LabelNameCondition.html
  #   https://docs.aws.amazon.com/waf/latest/APIReference/API_LoggingConfiguration.html
  logging_filter {
    default_behavior = "KEEP"

    filter {
      behavior    = "DROP"
      requirement = "MEETS_ANY"

      condition {
        label_name_condition {
          label_name = "awswaf:${data.aws_caller_identity.edge.account_id}:webacl:${aws_wafv2_web_acl.platform.name}:${local.portal_token_path_label}"
        }
      }
    }
  }
}

# The account the CLOUDFRONT-scoped web ACL lives in, for the fully qualified
# label name above. Same provider alias as the web ACL.
data "aws_caller_identity" "edge" {
  provider = aws.us_east_1
}

# ─── No S3 origin, and therefore no origin access control ─────────────────────
# This distribution has one origin, the ALB, and one behaviour that targets it.
# Until AWS ARCH-04 it also declared an aws_cloudfront_origin_access_control and
# an S3 bucket policy granting cloudfront.amazonaws.com s3:GetObject on a
# static-site bucket. Nothing referenced either: no origin block carried an
# origin_access_control_id, no behaviour targeted an S3 origin, and no producer
# ever wrote to the bucket. Both were removed rather than wired up:
#
#   * The delivery portal is published by `cna publish` (workflow 320) to
#     CNA_PUBLISH_BUCKET, which is configured outside this Terraform and served
#     by its own time-limited URLs. The static-site bucket duplicated nothing
#     that is actually delivered.
#   * Wiring it up would have ADDED a path: an unauthenticated S3 behaviour on
#     a distribution whose only other behaviour goes to the Entra-protected app.
#     That is a new exposure invented to justify dead code, not a fix.
#   * Dead security configuration is worse than none. An OAC and a
#     cloudfront.amazonaws.com bucket grant read, to an auditor and to the next
#     engineer, as "the static site is locked down to CloudFront" — a control
#     over a bucket that is not served at all.
#
# scripts/ci/test_cloudfront_origin_wiring.py fails if an OAC or a CloudFront
# bucket grant comes back without an origin that uses it. If the portal should
# one day be served from S3, add the origin, the behaviour and the OAC in one
# change; the guard is what makes "in one change" enforceable.

# ─── Optional DNS-validated CloudFront certificate (AWS #51) ──────────────────
#
# Default off. Created only when the customer supplies route53_zone_id, a public
# hosted zone they own that is authoritative for custom_domain_name; the usual
# path stays a certificate they issue themselves and pass as acm_certificate_arn.
#
# CloudFront only accepts ACM certificates requested in us-east-1, hence the
# aliased provider on the certificate and on the validation waiter:
#   https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html
# ACM proves control of the name with one CNAME per domain and renews
# automatically while that record stays in place, so the record is kept for the
# life of the certificate:
#   https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html
# The record is the only write into the customer's zone. The deploy role may
# change only CNAME records whose name starts with "_" (route53 condition keys,
# modules/identity/main.tf Route53CertificateValidationRecords), and no alias
# for custom_domain_name itself is created here.
resource "aws_acm_certificate" "cloudfront" {
  count             = local.managed_certificate ? 1 : 0
  provider          = aws.us_east_1
  domain_name       = lower(var.custom_domain_name)
  validation_method = "DNS"

  tags = merge(var.tags, { Name = "${var.name_prefix}-cdn-cert" })

  lifecycle {
    create_before_destroy = true
  }
}

# The certificate names exactly one domain (no subject alternative names), so
# ACM returns exactly one validation option. `count` rather than a `for_each`
# keyed on domain_validation_options keeps the instance key static: the
# option set is only known after the certificate request, and a key derived
# from it would make the first plan depend on the provider pre-computing it.
resource "aws_route53_record" "cloudfront_certificate_validation" {
  count = local.managed_certificate ? 1 : 0

  zone_id         = var.route53_zone_id
  name            = one(aws_acm_certificate.cloudfront[0].domain_validation_options).resource_record_name
  type            = one(aws_acm_certificate.cloudfront[0].domain_validation_options).resource_record_type
  records         = [one(aws_acm_certificate.cloudfront[0].domain_validation_options).resource_record_value]
  ttl             = 300
  allow_overwrite = true
}

resource "aws_acm_certificate_validation" "cloudfront" {
  count                   = local.managed_certificate ? 1 : 0
  provider                = aws.us_east_1
  certificate_arn         = aws_acm_certificate.cloudfront[0].arn
  validation_record_fqdns = aws_route53_record.cloudfront_certificate_validation[*].fqdn
}

# ─── AWS-managed CloudFront policies ──────────────────────────────────────────
# Looked up by their documented ID rather than used as bare literals, so a wrong
# ID fails at PLAN with "no matching policy found" instead of mid-apply at
# CreateDistribution. That is the whole difference AWS ARCH-26 turned on: both
# IDs were wrong, nothing resolved them before apply, and the first deploy of
# the appliance would have failed partway through creating the distribution.
#
# By id, not by name: the ID is quoted verbatim from the AWS page (see
# locals.tf), whereas the lookup name would be an inferred string. This keeps
# the documented value AND gains the plan-time check.
#
# Gated with the distribution — no distribution, no API call.
data "aws_cloudfront_cache_policy" "caching_disabled" {
  count = var.enable_cloudfront ? 1 : 0

  id = local.cache_policy_caching_disabled_id
}

data "aws_cloudfront_origin_request_policy" "all_viewer_except_host" {
  count = var.enable_cloudfront ? 1 : 0

  id = local.origin_request_all_viewer_no_host_id
}

# ─── CloudFront distribution ──────────────────────────────────────────────────
resource "aws_cloudfront_distribution" "platform" {
  count = var.enable_cloudfront ? 1 : 0

  enabled         = true
  is_ipv6_enabled = true
  comment         = "${var.name_prefix} platform CDN"
  price_class     = var.cloudfront_price_class
  web_acl_id      = aws_wafv2_web_acl.platform.arn
  aliases         = local.aliases

  origin {
    domain_name = var.alb_dns_name
    origin_id   = local.alb_origin_id

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "https-only"
      origin_ssl_protocols   = ["TLSv1.2"]
    }

    # AWS ARCH-13 — the half of the control that lives at the edge. CloudFront
    # adds this header to every request it makes to the origin; a viewer cannot
    # influence it, and a viewer who sends a header of the same name has it
    # overwritten here. The ALB's HTTPS listener forwards to a target group
    # only on this header (modules/compute,
    # aws_lb_listener_rule.origin_verify), so a request reaching the ALB from
    # anywhere else — including from somebody else's CloudFront distribution,
    # which the origin-facing prefix list cannot tell apart from ours — is
    # refused with a 403 before it reaches a target.
    #
    # The value is generated in modules/runtime and resolved by the root. It is
    # never a literal here, in a tfvars file, in a workflow input, or on a
    # command line.
    custom_header {
      name  = var.origin_verify_header_name
      value = var.origin_verify_value
    }
  }

  default_cache_behavior {
    allowed_methods          = ["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]
    cached_methods           = ["GET", "HEAD"]
    target_origin_id         = local.alb_origin_id
    viewer_protocol_policy   = "redirect-to-https"
    compress                 = true
    cache_policy_id          = data.aws_cloudfront_cache_policy.caching_disabled[0].id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer_except_host[0].id
  }

  # No logging_config here, on purpose (AWS #167). Legacy standard logging has
  # no field selection, so cs-uri-stem — and with it the portal token in
  # /api/portal/<token> — was in every portal request's line. Access logs now
  # go through standard logging v2 (aws_cloudwatch_log_delivery.edge_access
  # below), which leaves the path, query, Referer and cookie fields out.
  # Enabling v2 does not disable legacy logging, so legacy logging must stay
  # off; test_portal_token_log_protection.py fails if logging_config returns.

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  # ─── Viewer TLS floor, and the condition under which it is TLSv1 ────────────
  # Board AWS ARCH-10 (#79). The `TLSv1` arm is NOT a loosening anyone chose and
  # NOT a setting this module can raise: with the default *.cloudfront.net
  # certificate AWS fixes the viewer security policy itself. Verified against
  # current AWS documentation on 2026-12-12:
  #
  #   "If the distribution uses the CloudFront domain name such as
  #    d111111abcdef8.cloudfront.net (you set CloudFrontDefaultCertificate to
  #    true), CloudFront automatically sets the security policy to TLSv1
  #    regardless of the value that you set here."
  #   https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ViewerCertificate.html
  #
  #   A policy such as TLSv1.2_2021 is selectable only with a custom certificate
  #   and sni-only.
  #   https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistValuesGeneral.html
  #
  # So the literal written here must stay `TLSv1` on the default-certificate
  # arm. Writing `TLSv1.2_2021` on both arms would read as a hardened appliance
  # and change nothing AWS does — the silently ineffective setting this finding
  # was raised to prevent. The honest record is this comment plus
  # scripts/ci/test_cloudfront_viewer_tls.py, which fails the build if either
  # arm moves, and the operator-facing statement in README.md → "Viewer TLS
  # floor on the CloudFront distribution".
  #
  # THE EXPOSURE, stated plainly: an appliance deployed WITHOUT
  # var.acm_certificate_arn or var.route53_zone_id (AWS #51) accepts TLSv1.0
  # and TLSv1.1 from viewers on its *.cloudfront.net name. Supplying a custom domain and a us-east-1 ACM
  # certificate is the only way to raise that floor on a standard distribution.
  # Whether prod must do so is board AWS R-004 (#57), a human decision.
  viewer_certificate {
    cloudfront_default_certificate = local.viewer_certificate_arn == null
    acm_certificate_arn            = local.viewer_certificate_arn
    ssl_support_method             = local.viewer_certificate_arn != null ? "sni-only" : null
    minimum_protocol_version       = local.viewer_certificate_arn != null ? "TLSv1.2_2021" : "TLSv1"
  }

  tags = merge(var.tags, { Name = "${var.name_prefix}-cdn" })
}

# ─── CloudFront standard logging v2 (AWS #167) ───────────────────────────────
# Access logs reach the storage module's edge log bucket through CloudWatch
# Logs vended log delivery instead of legacy logging_config, because only v2
# can choose the fields. record_fields is an allow-list that leaves out
#   cs-uri-stem   the request path, which holds the portal token in
#                 /api/portal/<token> (core #260);
#   cs-uri-query  the query string;
#   cs(Referer)   the page that sent the request: a browser can send the portal
#                 page's own URL, token included;
#   cs(Cookie)    the Auth.js session cookie (legacy include_cookies = false);
#   fle-encrypted-fields  field-level encryption is not used here.
# The list applies to every request, not only portal ones: no edge log holds a
# path. The WAF log still records non-portal paths for forensics.
# test_portal_token_log_protection.py fails if any of the first four returns,
# if record_fields stops being a literal list, or if logging_config returns.
#
# CloudFront requires every v2 API call in us-east-1, whatever the bucket's
# Region, so source, destination and delivery use the edge alias. Output is
# w3c, the legacy format; it cannot be changed after the destination exists.
# The bucket stays SSE-S3, so no KMS key policy is needed. A separate prefix
# keeps v2 objects apart from any legacy ones, as AWS recommends; the bucket's
# lifecycle (edge_access_log_retention_days) still expires them.
# Settings can take up to 12 hours to take effect. Sources, read 2026-12-26:
#   https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging.html
#   https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-V2-S3.html
#   hashicorp/aws v5.100.0 (the version in every .terraform.lock.hcl):
#   website/docs/r/cloudwatch_log_delivery{,_source,_destination}.html.markdown
resource "aws_cloudwatch_log_delivery_source" "edge_access" {
  count    = local.edge_access_logging ? 1 : 0
  provider = aws.us_east_1

  name         = "${var.name_prefix}-cf-access"
  log_type     = "ACCESS_LOGS"
  resource_arn = aws_cloudfront_distribution.platform[0].arn

  tags = var.tags
}

resource "aws_cloudwatch_log_delivery_destination" "edge_access" {
  count    = local.edge_access_logging ? 1 : 0
  provider = aws.us_east_1

  name          = "${var.name_prefix}-cf-access-s3"
  output_format = "w3c"

  delivery_destination_configuration {
    destination_resource_arn = "${var.log_bucket_arn}/${var.cloudfront_log_prefix}"
  }

  tags = var.tags

  lifecycle {
    precondition {
      condition     = var.log_bucket_arn != null && var.log_bucket_id != null
      error_message = "log_bucket_arn and log_bucket_id are required when enable_cloudfront and enable_edge_logging are both true."
    }
  }
}

# The bucket policy statement AWS documents for vended log delivery to S3,
# scoped to this account and to this delivery source. The bucket is in the
# workload Region, so the policy uses the default provider; the condition
# names the us-east-1 account through the edge identity. The statement keeps
# AWS's own Sid so that, if the deploy role's s3:PutBucketPolicy lets
# CloudWatch Logs check the policy, it finds the grant already in place.
resource "aws_s3_bucket_policy" "edge_access_logs" {
  count  = local.edge_access_logging ? 1 : 0
  bucket = var.log_bucket_id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AWSLogDeliveryWrite"
        Effect    = "Allow"
        Principal = { Service = "delivery.logs.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${var.log_bucket_arn}/*"
        Condition = {
          StringEquals = {
            "s3:x-amz-acl"      = "bucket-owner-full-control"
            "aws:SourceAccount" = data.aws_caller_identity.edge.account_id
          }
          ArnLike = {
            "aws:SourceArn" = aws_cloudwatch_log_delivery_source.edge_access[0].arn
          }
        }
      },
    ]
  })
}

resource "aws_cloudwatch_log_delivery" "edge_access" {
  count    = local.edge_access_logging ? 1 : 0
  provider = aws.us_east_1

  delivery_source_name     = aws_cloudwatch_log_delivery_source.edge_access[0].name
  delivery_destination_arn = aws_cloudwatch_log_delivery_destination.edge_access[0].arn

  # Allow-list, in the order AWS lists the fields. Literal on purpose: the
  # guard must be able to read it. Never add cs-uri-stem, cs-uri-query,
  # cs(Referer) or cs(Cookie).
  record_fields = [
    "date",
    "time",
    "x-edge-location",
    "sc-bytes",
    "c-ip",
    "cs-method",
    "cs(Host)",
    "sc-status",
    "cs(User-Agent)",
    "x-edge-result-type",
    "x-edge-request-id",
    "x-host-header",
    "cs-protocol",
    "cs-bytes",
    "time-taken",
    "x-forwarded-for",
    "ssl-protocol",
    "ssl-cipher",
    "x-edge-response-result-type",
    "cs-protocol-version",
    "fle-status",
    "c-port",
    "time-to-first-byte",
    "x-edge-detailed-result-type",
    "sc-content-type",
    "sc-content-len",
    "sc-range-start",
    "sc-range-end",
    "c-country",
    "cache-behavior-path-pattern",
  ]

  tags = var.tags

  depends_on = [aws_s3_bucket_policy.edge_access_logs]
}
