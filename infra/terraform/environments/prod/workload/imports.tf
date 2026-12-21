# ─── Adopt the bootstrap-created deploy identity (board AWS R-003, T-105) ─────
# scripts/Initialize-CnaAwsGitHubSecrets.ps1 creates the GitHub OIDC provider
# and the <name_prefix>-github-deploy role before the first apply, because CI
# cannot authenticate without them. modules/identity declares both, so the first
# apply must ADOPT them, not create duplicates (AWS allows one GitHub OIDC
# provider per account; a second create fails with EntityAlreadyExists).
#
# These import blocks do that inside the normal 210 plan/apply, so the customer
# no longer has to run `terraform import` locally against the remote state
# with administrator credentials. Terraform's import contract:
#   * an import block whose target is already in state is a no-op, so every
#     plan after the first is unaffected (350/360 drift stays clean);
#   * the id must be known at plan time, which data sources and locals are;
#   * a `plan -destroy` ignores import blocks, so 330's "forget the identity,
#     keep the resource" sequence is unchanged, and the next 210 re-adopts the
#     kept identity, as the teardown comment promises.
# Reference (read 2026-12-21):
# https://developer.hashicorp.com/terraform/language/block/import
#
# The id of each block is derived from the same name_prefix the bootstrap
# script uses (<project>-<environment>-<region_short>), never a literal. If the
# bootstrap was run with a different -ProjectName or -RegionShort than this
# root's variables, the plan fails with "Cannot import non-existent remote
# object", which is the correct, fail-closed outcome.
data "aws_partition" "current" {}

data "aws_caller_identity" "current" {}

import {
  to = module.identity.aws_iam_openid_connect_provider.github
  id = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:oidc-provider/token.actions.githubusercontent.com"
}

import {
  to = module.identity.aws_iam_role.github_deploy
  id = "${local.name_prefix}-github-deploy"
}
