# =============================================================================
# AI — Bedrock model management + invoke permissions. Mirrors the Azure ai
# module (AI Foundry account + chat model deployment). This module:
#   1. Creates an IAM policy document for bedrock:InvokeModel (consumed by identity)
#   2. Optionally provisions an application inference profile from the
#      customer-selected model or system-defined inference-profile source
#   3. Optionally provisions on-demand throughput for the chat model
#   4. Optionally creates a Bedrock guardrail for content filtering
#
# MODEL ACCESS (AWS #58, REVIEW.md R-005). In commercial Regions, serverless
# foundation models are now available to an account without a console opt-in.
# Two first-use steps remain, and no Terraform resource covers either:
#   * a model sold through AWS Marketplace starts its subscription on the first
#     invocation, which needs aws-marketplace:Subscribe on the CALLER; and
#   * Anthropic models older than Claude Opus 4.7 need the one-time First Time
#     Use form, once per account or once at the organization management account.
#   https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html
# The ECS task role is deliberately NOT given aws-marketplace:* (least
# privilege). A customer administrator does the first invocation in the
# Bedrock console, and 210's Converse probe (scripts/ci/probe_bedrock_path.py)
# is the live acceptance test.
# =============================================================================

data "aws_partition" "current" {}
data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

# ─── IAM policy document (consumed by identity module) ────────────────────────
# AWS #58 (REVIEW.md R-005). The invoke grant follows the AWS prerequisites for
# inference profiles, read on 2026-12-21:
#   https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html
# Converse uses bedrock:InvokeModel and ConverseStream uses
# bedrock:InvokeModelWithResponseStream, so those two actions are all a caller
# needs. A request through an inference profile needs that action on the
# profile AND on the foundation model in every destination Region. The
# Region-less foundation-model ARN covers global profiles, and since AWS #177 it
# is granted only for a global source; a regional source is granted no other
# Region (see local.routed_model_ids).
#
# The application profile is granted by its REAL ARN. It used to be granted as
# `inference-profile/<name_prefix>-*`, but an application profile's ARN is
# `application-inference-profile/<generated-id>`, so the grant never matched
# and every invocation through the profile the app is told to use was denied.
data "aws_iam_policy_document" "bedrock_invoke" {
  statement {
    sid    = "InvokeConfiguredSource"
    effect = "Allow"
    actions = [
      "bedrock:InvokeModel",
      "bedrock:InvokeModelWithResponseStream",
    ]
    resources = local.direct_invocable_arns
  }

  dynamic "statement" {
    for_each = var.enable_inference_profile ? [1] : []
    content {
      sid    = "InvokeApplicationInferenceProfile"
      effect = "Allow"
      actions = [
        "bedrock:InvokeModel",
        "bedrock:InvokeModelWithResponseStream",
        "bedrock:GetInferenceProfile",
      ]
      resources = [aws_bedrock_inference_profile.chat[0].arn]
    }
  }

  # The foundation model in each destination Region, ONLY when reached through
  # one of this deployment's inference profiles. Without the condition, the
  # `*` Region would let the task call the model directly in any Region.
  dynamic "statement" {
    for_each = length(local.routed_foundation_model_arns) > 0 ? [1] : []
    content {
      sid    = "InvokeFoundationModelThroughProfile"
      effect = "Allow"
      actions = [
        "bedrock:InvokeModel",
        "bedrock:InvokeModelWithResponseStream",
      ]
      resources = local.routed_foundation_model_arns

      condition {
        test     = "StringLike"
        variable = "bedrock:InferenceProfileArn"
        values = concat(
          local.system_profile_arns,
          var.enable_inference_profile ? [aws_bedrock_inference_profile.chat[0].arn] : [],
        )
      }
    }
  }
}
# ─── Application Inference Profile ────────────────────────────────────────────
# AWS supports creating an application profile from a foundation model that
# supports on-demand inference in this Region, or a system-defined profile when
# the model is served only through a profile. The app prefers this profile ARN.
resource "aws_bedrock_inference_profile" "chat" {
  count = var.enable_inference_profile ? 1 : 0

  name        = local.inference_profile_name
  description = "CNA ${var.environment} application inference profile"
  # `type` is read-only on this resource: a profile you create is APPLICATION
  # by definition (SYSTEM_DEFINED profiles are AWS-managed and only referenced).

  model_source {
    copy_from = local.chat_model_arn
  }

  tags = merge(var.tags, { Name = local.inference_profile_name })
}

# ─── Provisioned Model Throughput (optional, prod-grade) ──────────────────────
# Mirrors Azure's cognitive_deployment capacity/SKU. Provides dedicated
# throughput for predictable latency. Disabled by default (on-demand is fine for
# dev); enable in prod for SLA-backed performance.
resource "aws_bedrock_provisioned_model_throughput" "chat" {
  count = var.enable_provisioned_throughput ? 1 : 0

  provisioned_model_name = "${var.name_prefix}-chat-pmt"
  model_arn              = local.chat_model_arn
  model_units            = var.provisioned_model_units

  # Provisioned throughput has a commitment period; lifecycle prevents
  # accidental destruction that would lose the commitment.
  lifecycle {
    prevent_destroy = false # Set to true in prod after first apply

    # Provisioned Throughput is bought against a foundation model; AWS does not
    # support it through an inference profile.
    #   https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html
    precondition {
      condition     = !local.chat_source_is_profile
      error_message = "enable_provisioned_throughput needs a foundation-model source (model ID or foundation-model ARN), not a system-defined inference profile."
    }
  }

  tags = merge(var.tags, { Name = "${var.name_prefix}-chat-pmt" })
}

# ─── Bedrock Guardrail ────────────────────────────────────────────────────────
resource "aws_bedrock_guardrail" "this" {
  count = var.enable_guardrail ? 1 : 0

  name                      = "${var.name_prefix}-guardrail"
  description               = "CNA platform content guardrail — blocks harmful inputs/outputs"
  blocked_input_messaging   = "This request was blocked by the content guardrail."
  blocked_outputs_messaging = "The response was blocked by the content guardrail."

  tags = merge(var.tags, { Name = "${var.name_prefix}-guardrail" })
}
