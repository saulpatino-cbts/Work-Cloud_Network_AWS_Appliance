# AWS #217 (AWS R-021, mirror of Azure #173): BYO provider egress is on the
# DNS Firewall allowlist only when the deploy gate is on and a provider is
# configured, it brings learn.microsoft.com with it (Core #305), and it requires
# dns_firewall_mode = block (owner decision on Core #179). Plan-only, against a
# mocked provider: no AWS account is touched.
mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }

  mock_data "aws_availability_zones" {
    defaults = { names = ["eu-west-1a", "eu-west-1b", "eu-west-1c"] }
  }

  mock_data "aws_ec2_managed_prefix_list" {
    defaults = { id = "pl-00000000" }
  }

  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

variables {
  region       = "eu-west-1"
  region_short = "euw1"
}

run "saas_allows_no_byo_hosts" {
  command = plan

  variables {
    dns_firewall_mode = "alert"
  }

  assert {
    condition = length(setintersection(
      toset(local.dns_firewall_allowed_domains),
      toset(["api.anthropic.com", "api.openai.com", "learn.microsoft.com"]),
    )) == 0
    error_message = "saas must not allow any BYO provider host or learn.microsoft.com."
  }
}

run "gate_on_without_providers_adds_nothing" {
  command = plan

  variables {
    dns_firewall_mode = "alert"
    enable_byo_api    = true
    byo_ai_providers  = []
  }

  assert {
    condition     = !contains(local.dns_firewall_allowed_domains, "learn.microsoft.com")
    error_message = "With no provider configured the gate alone must not open egress."
  }
}

run "providers_without_gate_add_nothing" {
  command = plan

  variables {
    dns_firewall_mode = "alert"
    byo_ai_providers  = ["anthropic", "openai"]
  }

  assert {
    condition = length(setintersection(
      toset(local.dns_firewall_allowed_domains),
      toset(["api.anthropic.com", "api.openai.com", "learn.microsoft.com"]),
    )) == 0
    error_message = "Without enable_byo_api no provider host may be allowed."
  }
}

run "byo_anthropic_allows_only_its_host_and_learn" {
  command = plan

  variables {
    dns_firewall_mode = "block"
    enable_byo_api    = true
    byo_ai_providers  = ["anthropic"]
  }

  assert {
    condition     = contains(local.dns_firewall_allowed_domains, "api.anthropic.com")
    error_message = "byo-api with anthropic must allow api.anthropic.com."
  }

  assert {
    condition     = contains(local.dns_firewall_allowed_domains, "learn.microsoft.com")
    error_message = "byo-api must allow learn.microsoft.com (Core #305)."
  }

  assert {
    condition     = !contains(local.dns_firewall_allowed_domains, "api.openai.com")
    error_message = "Only configured providers may be allowed."
  }
}

run "byo_both_providers" {
  command = plan

  variables {
    dns_firewall_mode = "block"
    enable_byo_api    = true
    byo_ai_providers  = ["openai", "anthropic"]
  }

  assert {
    condition = length(setintersection(
      toset(local.dns_firewall_allowed_domains),
      toset(["api.anthropic.com", "api.openai.com", "learn.microsoft.com"]),
    )) == 3
    error_message = "byo-api with both providers must allow both hosts and learn.microsoft.com."
  }
}

run "byo_egress_refused_in_alert_mode" {
  command = plan

  variables {
    dns_firewall_mode = "alert"
    enable_byo_api    = true
    byo_ai_providers  = ["openai"]
  }

  expect_failures = [var.byo_ai_providers]
}

run "byo_egress_refused_with_firewall_off" {
  command = plan

  variables {
    dns_firewall_mode = "off"
    enable_byo_api    = true
    byo_ai_providers  = ["openai"]
  }

  expect_failures = [var.byo_ai_providers]
}

run "unknown_provider_refused" {
  command = plan

  variables {
    dns_firewall_mode = "block"
    enable_byo_api    = true
    byo_ai_providers  = ["bedrock"]
  }

  expect_failures = [var.byo_ai_providers]
}

run "additional_domains_cannot_name_a_byo_host" {
  command = plan

  variables {
    dns_firewall_mode               = "alert"
    dns_firewall_additional_domains = ["mcp.example.com", "API.OpenAI.com"]
  }

  expect_failures = [var.dns_firewall_additional_domains]
}

run "additional_domains_cannot_wildcard_a_byo_host" {
  command = plan

  variables {
    dns_firewall_mode               = "alert"
    dns_firewall_additional_domains = ["*.microsoft.com"]
  }

  expect_failures = [var.dns_firewall_additional_domains]
}

run "additional_domains_unrelated_wildcard_allowed" {
  command = plan

  variables {
    dns_firewall_mode               = "alert"
    dns_firewall_additional_domains = ["*.example.com", "openai.example.com"]
  }

  assert {
    condition     = !contains(local.dns_firewall_allowed_domains, "api.openai.com")
    error_message = "An unrelated additional domain must not open BYO egress."
  }
}
