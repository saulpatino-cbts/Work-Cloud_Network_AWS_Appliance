locals {
  partition  = data.aws_partition.current.partition
  region     = data.aws_region.current.name
  account_id = data.aws_caller_identity.current.account_id

  # ─── Model / profile source normalisation (AWS #58, REVIEW.md R-005) ────────
  # A customer may supply any one of four shapes; each becomes an exact ARN:
  #
  #   anthropic.claude-...-v1:0                  -> foundation-model ARN, this Region
  #   us.anthropic.claude-...-v1:0               -> system-defined inference-profile ARN,
  #                                                 this account and Region
  #   arn:...:foundation-model/<model-id>        -> used verbatim
  #   arn:...:inference-profile/<geo>.<model-id> -> used verbatim
  #
  # A bare system-defined profile ID used to be turned into a foundation-model
  # ARN, which does not exist, so the app profile, the IAM grant and the probe
  # all pointed at nothing. A system-defined profile ID is a foundation-model ID
  # with a geography prefix. The prefixes are the ones AWS documents for
  # geographic and global cross-Region inference, read on 2026-12-21:
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html
  # No foundation-model ID begins with one of them (they begin with a provider
  # name such as anthropic., amazon., meta.), so the match is unambiguous.
  profile_id_pattern = "^(us|us-gov|eu|apac|jp|au|ca|global)\\.([A-Za-z0-9][A-Za-z0-9._:-]*)$"

  model_sources = [
    for raw in var.model_ids : {
      value = trimspace(raw)
      kind = (
        can(regex(":foundation-model/", trimspace(raw))) ? "foundation-model" :
        can(regex(":inference-profile/", trimspace(raw))) ? "inference-profile" :
        can(regex(local.profile_id_pattern, trimspace(raw))) ? "inference-profile" :
        "foundation-model"
      )
      # The foundation-model ID underneath, with any geography prefix removed.
      model_id = (
        can(regex(":foundation-model/", trimspace(raw))) ? regex(":foundation-model/(.+)$", trimspace(raw))[0] :
        can(regex(":inference-profile/", trimspace(raw))) ? (
          can(regex(local.profile_id_pattern, regex(":inference-profile/(.+)$", trimspace(raw))[0]))
          ? regex(local.profile_id_pattern, regex(":inference-profile/(.+)$", trimspace(raw))[0])[1]
          : regex(":inference-profile/(.+)$", trimspace(raw))[0]
        ) :
        can(regex(local.profile_id_pattern, trimspace(raw))) ? regex(local.profile_id_pattern, trimspace(raw))[1] :
        trimspace(raw)
      )
      arn = (
        startswith(trimspace(raw), "arn:") ? trimspace(raw) :
        can(regex(local.profile_id_pattern, trimspace(raw)))
        ? "arn:${local.partition}:bedrock:${local.region}:${local.account_id}:inference-profile/${trimspace(raw)}"
        : "arn:${local.partition}:bedrock:${local.region}::foundation-model/${trimspace(raw)}"
      )
    }
  ]

  model_source_arns = [for s in local.model_sources : s.arn]

  # The primary model/profile source (first in the list) for the application profile.
  chat_model_arn = local.model_source_arns[0]

  # True when the primary source is a system-defined (cross-Region or global)
  # inference profile. Provisioned Throughput cannot be bought against one.
  chat_source_is_profile = local.model_sources[0].kind == "inference-profile"

  # System-defined profiles among the sources. Requests sent through one are
  # routed to the foundation model in any destination Region of that profile,
  # so the caller also needs InvokeModel on the foundation model there.
  system_profile_arns = [for s in local.model_sources : s.arn if s.kind == "inference-profile"]

  # Foundation models reachable only through a profile, written for every
  # Region (`*`) and, for global profiles, for the Region-less ARN AWS
  # documents. Granted only with a bedrock:InferenceProfileArn condition, so
  # they cannot be invoked directly in another Region.
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html
  routed_model_ids = distinct([
    for s in local.model_sources : s.model_id
    if s.kind == "inference-profile" || var.enable_inference_profile
  ])
  routed_foundation_model_arns = flatten([
    for id in local.routed_model_ids : [
      "arn:${local.partition}:bedrock:*::foundation-model/${id}",
      "arn:${local.partition}:bedrock:::foundation-model/${id}",
    ]
  ])

  # Inference profile name follows the Azure deployment naming convention:
  # a stable, human-readable name the app references.
  inference_profile_name = "${var.name_prefix}-${var.chat_profile_name}"

  provisioned_arns = var.enable_provisioned_throughput ? [
    "arn:${local.partition}:bedrock:${local.region}:${local.account_id}:provisioned-model/${var.name_prefix}-chat-pmt"
  ] : []

  # The sources the task invokes directly: the customer's model or system
  # profile, plus provisioned throughput when bought. The application
  # inference profile is granted separately, by its real ARN.
  direct_invocable_arns = concat(local.model_source_arns, local.provisioned_arns)
}
