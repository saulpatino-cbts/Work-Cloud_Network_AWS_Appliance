resource "terraform_data" "ai_config_epoch" {
  triggers_replace = {
    mode = var.ai_mode
    # The epoch tracks the provider SET, not its order: reordering
    # CNA_BYO_AI_PROVIDERS changes only Core's tie-break, not which keys are
    # valid, so it must not invalidate stored keys. The env var is never sorted.
    providers = sort(local.effective_byo_ai_providers)
  }
}

locals {
  # Image-update check contract (apps/cna-web/lib/image-update.ts): the web
  # tier compares its baked build SHA with the newest published build under the
  # image's floating tag and links to this repository's 230/210 workflows.
  image_update_env_vars = {
    CNA_WEB_IMAGE               = var.web_image
    CNA_IMAGE_REGISTRY_USERNAME = var.dockerhub_username
    CNA_APPLIANCE_REPO          = "${var.github_owner}/${var.github_repository}"
  }

  name_prefix = "${var.project_name}-${var.environment}-${var.region_short}"
  tags = {
    Environment = title(var.environment)
    CostCenter  = "CNA"
    Owner       = "cna-platform"
    Project     = var.project_name
    ManagedBy   = "terraform"
  }

  # ── AI mode ─────────────────────────────────────────────────────────────────
  ai_saas = var.ai_mode == "saas"
  # Order is preserved (AWS #217 contract parity with Azure #153; AWS #52
  # audit): the list order is Core's tie-break when both BYO keys are present,
  # so it is passed through as configured, only de-duplicated.
  effective_byo_ai_providers = local.ai_saas ? [] : distinct(var.byo_ai_providers)

  # Mode-independent runtime contract, injected into both services. The
  # app resolves its engine family from these (apps/cna-web/lib/ai-engine-rules.ts,
  # cna/ai_engine/chat_agent.py).
  ai_mode_env_vars = {
    CNA_AI_MODE           = var.ai_mode
    CNA_AI_CONFIG_EPOCH   = terraform_data.ai_config_epoch.id
    CNA_APPLIANCE_CLOUD   = "aws"
    CNA_AI_ENGINE_DEFAULT = var.ai_engine_default
  }
  byo_ai_env_vars = var.ai_mode == "byo-api" ? {
    CNA_BYO_AI_PROVIDERS = jsonencode(local.effective_byo_ai_providers)
  } : {}

  # saas-only env. The model source is explicitly selected for the target
  # Region/account; the app prefers the application-profile ARN when present
  # and falls back to the configured foundation-model or system-profile ARN.
  bedrock_inference_profile_arn = one(module.ai[*].inference_profile_arn)
  bedrock_env_vars = local.ai_saas ? {
    CNA_BEDROCK_MODEL_ID              = local.bedrock_inference_profile_arn != null ? local.bedrock_inference_profile_arn : one(module.ai[*].chat_model_arn)
    CNA_BEDROCK_INFERENCE_PROFILE_ARN = local.bedrock_inference_profile_arn != null ? local.bedrock_inference_profile_arn : ""
  } : {}
}
