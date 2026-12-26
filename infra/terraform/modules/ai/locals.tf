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
  # `in.` (India) was added for AWS #177: the geographic cross-Region page,
  # read on 2026-12-26, names it beside us., eu. and apac.
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html
  profile_id_pattern = "^(us|us-gov|eu|apac|jp|au|ca|in|global)\\.([A-Za-z0-9][A-Za-z0-9._:-]*)$"

  # ─── Processing scope (AWS #177, parity with Azure #138) ─────────────────────
  # Where a request through this source can be processed:
  #   regional  - a foundation model (ID or ARN): the one Region it names;
  #   geography - a system-defined profile with a geographic prefix: Regions
  #               inside that geography only;
  #   global    - a `global.` profile: any commercial Region. Also any profile
  #               whose prefix is not one of the documented geographies, so an
  #               unknown prefix fails closed rather than being read as local.
  # AWS states the destination list per profile and source Region is the
  # authority, not the prefix; the prefix is what can be checked offline.
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html
  global_profile_pattern = "^global\\."

  model_sources = [
    for raw in var.model_ids : {
      value = trimspace(raw)
      # The profile ID itself (`<prefix>.<model-id>`), for a profile source.
      profile_id = (
        can(regex(":inference-profile/", trimspace(raw))) ? regex(":inference-profile/(.+)$", trimspace(raw))[0] :
        can(regex(local.profile_id_pattern, trimspace(raw))) ? trimspace(raw) :
        ""
      )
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

  # Each source with its processing scope (see local.global_profile_pattern).
  scoped_sources = [
    for s in local.model_sources : merge(s, {
      scope = (
        s.kind == "foundation-model" ? "regional" :
        can(regex(local.global_profile_pattern, s.profile_id)) ? "global" :
        can(regex(local.profile_id_pattern, s.profile_id)) ? "geography" :
        "global"
      )
    })
  ]

  # The broadest scope among the sources. The application inference profile
  # copies the primary source, so it routes exactly as that source does: a
  # profile made from a foundation model stays in this Region, one made from a
  # system-defined profile keeps that profile's destination Regions.
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-create.html
  processing_scope = (
    contains([for s in local.scoped_sources : s.scope], "global") ? "global" :
    contains([for s in local.scoped_sources : s.scope], "geography") ? "geography" :
    "regional"
  )

  # System-defined profiles among the sources. Requests sent through one are
  # routed to the foundation model in any destination Region of that profile,
  # so the caller also needs InvokeModel on the foundation model there.
  system_profile_arns = [for s in local.model_sources : s.arn if s.kind == "inference-profile"]

  # Foundation models reachable only through a profile, granted only with a
  # bedrock:InferenceProfileArn condition, so they cannot be invoked directly
  # in another Region. Narrowed per scope (AWS #177):
  #   regional  - none. The configured foundation model in this Region is
  #               already granted directly, and an application profile copied
  #               from it routes nowhere else.
  #   geography - the model in every Region (`*`): destination Regions are
  #               per profile and source Region, unknown offline.
  #   global    - that, plus the Region-less ARN AWS requires for global
  #               routing. Only global sources get it.
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html
  #   https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html
  routed_model_ids = distinct([
    for s in local.scoped_sources : s.model_id if s.scope != "regional"
  ])
  global_model_ids = distinct([
    for s in local.scoped_sources : s.model_id if s.scope == "global"
  ])
  routed_foundation_model_arns = concat(
    [for id in local.routed_model_ids : "arn:${local.partition}:bedrock:*::foundation-model/${id}"],
    [for id in local.global_model_ids : "arn:${local.partition}:bedrock:::foundation-model/${id}"],
  )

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
