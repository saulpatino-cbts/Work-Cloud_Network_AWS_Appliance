locals {
  alb_origin_id = "alb"

  # AWS #167: CloudFront access logs (standard logging v2) exist only with a
  # distribution and edge logging both on. Booleans only, so count is known.
  edge_access_logging = var.enable_cloudfront && var.enable_edge_logging

  # Preflight accepts mixed case; only the CloudFront alias requires lowercase.
  aliases = var.custom_domain_name != "" ? [lower(var.custom_domain_name)] : []

  # AWS #51: the certificate CloudFront serves. A customer-supplied us-east-1
  # ARN, or, when route53_zone_id is set, the certificate this module requested
  # and validated in that zone. The validation resource's ARN is used, not the
  # certificate's, so CloudFront is never pointed at a certificate that is
  # still PENDING_VALIDATION. Null means the default *.cloudfront.net
  # certificate; scripts/ci/test_cloudfront_viewer_tls.py pins that every
  # attribute of viewer_certificate follows this one reference.
  managed_certificate    = var.enable_cloudfront && var.route53_zone_id != null
  viewer_certificate_arn = local.managed_certificate ? aws_acm_certificate_validation.cloudfront[0].certificate_arn : var.acm_certificate_arn

  # AWS-managed CloudFront policy IDs (stable, region-agnostic). These are
  # fixed, AWS-published values — do not hand-type them. Both were once wrong
  # (AWS ARCH-26): each kept only the real ID's first group and diverged after
  # it, so the first `terraform apply` would have been rejected by CloudFront.
  # scripts/ci/test_cloudfront_managed_policies.py pins them to these values.
  #
  # CachingDisabled:
  #   https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-cache-policies.html
  # AllViewerExceptHostHeader:
  #   https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/using-managed-origin-request-policies.html
  cache_policy_caching_disabled_id     = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad" # CachingDisabled
  origin_request_all_viewer_no_host_id = "b689b0a8-53d0-40ab-baf2-68738e2966ac" # AllViewerExceptHostHeader

  # AWS-managed WAF rule groups. Same class of value as the CloudFront policy
  # IDs above (AWS ARCH-27): AWS publishes these names, we do not choose them,
  # and WAF only rejects an unknown one when the web ACL is created — mid-apply.
  # Each `rule_group` below is quoted VERBATIM from the AWS page named beside
  # it, read on 2026-12-12; none is inferred, abbreviated or reconstructed from
  # the human-readable group title. The capitalisation is part of the value:
  # "SQLi", not "Sqli". scripts/ci/test_waf_managed_rule_groups.py pins every
  # one of them to its cited page, and sweeps the whole Terraform tree so a
  # fourth group cannot enter the repository without its citation.
  #
  # Baseline rule groups (CommonRuleSet, KnownBadInputsRuleSet):
  #   https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-baseline.html
  # Use-case specific rule groups (SQLiRuleSet):
  #   https://docs.aws.amazon.com/waf/latest/developerguide/aws-managed-rule-groups-use-case.html
  waf_managed_rules = [
    {
      name     = "aws-managed-common"
      priority = 10
      # Core rule set (CRS), baseline page, 700 WCU. Verbatim.
      rule_group  = "AWSManagedRulesCommonRuleSet"
      metric_name = "${var.name_prefix}-common-rules"
    },
    {
      name     = "aws-managed-known-bad-inputs"
      priority = 20
      # Known bad inputs, baseline page, 200 WCU. Verbatim.
      rule_group  = "AWSManagedRulesKnownBadInputsRuleSet"
      metric_name = "${var.name_prefix}-bad-inputs"
    },
    {
      name     = "aws-managed-sqli"
      priority = 30
      # SQL database, use-case page, 200 WCU. Verbatim.
      rule_group  = "AWSManagedRulesSQLiRuleSet"
      metric_name = "${var.name_prefix}-sqli"
    },
  ]

  # Auth.js v5 paths that trigger false positives in WAF managed rules.
  # Mirrors Azure Front Door WAF's field-specific exclusions.
  auth_paths = ["/auth/*", "/api/auth/*"]

  # AWS #167. Label the portal-token-path rule adds to every request whose path
  # holds `/api/portal/` (the core's 30-day HMAC portal link), and the label the
  # WAF logging filter drops records by. A rule_label is written unqualified; a
  # logging filter's label_name_condition needs the fully qualified form
  # `awswaf:<account id>:webacl:<web ACL name>:<label>`, which is built from
  # this value in main.tf. Neither part may use a reserved string (awswaf, aws,
  # waf, rulegroup, webacl, regexpatternset, ipset, managed), read 2026-12-21:
  #   https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-label-requirements.html
  # scripts/ci/test_portal_token_log_protection.py pins the rule and the filter
  # to this one value.
  portal_token_path_label = "cna:portal-token-path"
}
