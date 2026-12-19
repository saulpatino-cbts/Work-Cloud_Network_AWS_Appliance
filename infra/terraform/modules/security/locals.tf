locals {
  alb_origin_id = "alb"

  # Preflight accepts mixed case; only the CloudFront alias requires lowercase.
  aliases = var.custom_domain_name != "" ? [lower(var.custom_domain_name)] : []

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
}
