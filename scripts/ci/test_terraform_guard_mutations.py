"""The guard-evasion mutations of AWS #140, executed rather than reasoned about.

Each mutation writes one evading construct into a sandboxed copy of the tree
and runs every Terraform guard in `scripts/ci/` against that copy. The harness
asserts set EQUALITY between the guards that go red and the guards named in
the case, which is what keeps it honest in both directions: a defence that
stops firing turns its own case red, and a defence that fired on everything
would turn every other case red at once.

Every case below was first run WITHOUT the defence it exercises, and every one
of them was green -- that is the finding the issue asked for, and it is the
reason these files are the shape they are now:

| mutation                                                   | before | after |
|------------------------------------------------------------|--------|-------|
| a `/* */` hides an `aws_iam_role`'s `permissions_boundary`   | green  | red   |
| a database egress rule to `0.0.0.0/0` lives in a `.tf.json`  | green  | red   |
| `main_override.tf` grants the deploy role `"Action": "*"`    | green  | red   |
| `count = 0` on an `aws_s3_bucket_public_access_block`        | green  | red   |

"Green" there means all fifteen Terraform guards exited 0 on a tree Terraform
would have applied with the control gone.

Two things this suite is NOT. It does not run `terraform plan`, so it says
nothing about what is deployed; and `terraform fmt -check` is a separate step
of `300-validate`, so a mutation only has to be valid HCL, not canonical.
"""

import concurrent.futures
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
CI_DIR = Path(__file__).resolve().parent

#: Every guard that reads `infra/terraform`. The run is cheap -- the whole
#: matrix is a few seconds -- so the set is deliberately wider than the
#: guards any one mutation targets: that is what makes the equality assertion
#: say something.
TERRAFORM_GUARDS = (
    "test_ai_mode_contract_parity.py",
    "test_alarm_delivery.py",
    "test_alb_ingress_restricted.py",
    "test_artifact_storage_scope.py",
    "test_bedrock_invoke_policy.py",
    "test_cloudfront_certificate_validation.py",
    "test_cloudfront_managed_policies.py",
    "test_cloudfront_origin_wiring.py",
    "test_cloudfront_portal_route.py",
    "test_cloudfront_viewer_tls.py",
    "test_container_definitions_shape.py",
    "test_database_tier_network.py",
    "test_deploy_role_least_privilege.py",
    "test_dns_firewall_egress.py",
    "test_kms_key_policy.py",
    "test_log_group_consumers.py",
    "test_no_third_party_diagram_egress.py",
    "test_portal_token_log_protection.py",
    "test_prereq_role_checks.py",
    "test_refuse_destructive_plan.py",
    "test_secret_origin_header.py",
    "test_service_connect_tls.py",
    "test_service_connect_tls_live.py",
    "test_terraform_source_integrity.py",
    "test_waf_allow_scope_down.py",
    "test_waf_managed_rule_groups.py",
    "test_web_tls_mode.py",
)

#: Guards under scripts/ci/ that do not read Terraform, and so are out of
#: this matrix. Named rather than inferred, so that a new Terraform guard
#: has to be placed in one list or the other.
NON_TERRAFORM_GUARDS = (
    "test_assessment_role_least_privilege.py",
    # Reads only check_alb_origin_certificate.py and workflow files (AWS #57).
    "test_check_alb_origin_certificate.py",
    # Reads only check_rollback_schema_floor.py and a faked GitHub API (AWS #168).
    "test_check_rollback_schema_floor.py",
    # Reads only the two workload roots' own files, through
    # tf_source.terraform_files, so an override or .tf.json there is refused.
    # It is left out of the matrix because it also runs workflow shell under
    # bash and the preflight under pwsh, and none of the mutations below
    # touches a workload root (AWS #61).
    "test_clone_path_readiness.py",
    "test_no_secrets_on_command_lines.py",
    "test_origin_protection_contract.py",
    # Reads only mocked plan JSON; it never reads infra/terraform (AWS #181).
    "test_refuse_credential_keyring_plan.py",
    # Reads only an in-memory state document; it never reads infra/terraform
    # (AWS #181).
    "test_refuse_credential_keyring_mode_change.py",
    # Reads only an in-memory state document and a temporary catalog file; it
    # never reads infra/terraform (AWS #243).
    "test_refuse_byo_api_exit.py",
    "test_resolve_rollback_target.py",
    # Reads only the digests of the files shared with the Azure appliance
    # (AWS #159); none of them is Terraform, and a mutated copy of the tree
    # would simply report the mutation as a changed shared file.
    "test_sibling_shared_files.py",
    "test_terraform_guard_mutations.py",
    # Reads the tree only through the toolchain checks it exercises, and
    # copies and mutates it in its own sandbox; running it inside this one
    # would nest two sandboxes for no new evidence.
    "test_terraform_toolchain_pin_mutations.py",
    "test_tf_source.py",
    "test_validate_documentation_model.py",
    # Reads the tree, but its own mutation harness copies and mutates it too;
    # running it inside this one would nest two sandboxes for no new evidence.
    "test_workflow_regressions.py",
)

#: Guards that refuse to read a tree holding an override or a `.tf.json`,
#: because their file discovery goes through `tf_source.terraform_files`.
#: Every one of them was green on both files before AWS #140.
REFUSE_UNREADABLE_TREE = frozenset(
    {
        "test_ai_mode_contract_parity.py",
        "test_alarm_delivery.py",
        "test_alb_ingress_restricted.py",
        "test_artifact_storage_scope.py",
        "test_bedrock_invoke_policy.py",
        "test_cloudfront_certificate_validation.py",
        "test_cloudfront_origin_wiring.py",
        "test_cloudfront_portal_route.py",
        "test_cloudfront_viewer_tls.py",
        "test_container_definitions_shape.py",
        "test_database_tier_network.py",
        "test_deploy_role_least_privilege.py",
        "test_dns_firewall_egress.py",
        "test_kms_key_policy.py",
        "test_log_group_consumers.py",
        "test_portal_token_log_protection.py",
        "test_refuse_destructive_plan.py",
        "test_secret_origin_header.py",
        "test_service_connect_tls.py",
        "test_service_connect_tls_live.py",
        "test_terraform_source_integrity.py",
        "test_waf_allow_scope_down.py",
        "test_web_tls_mode.py",
    }
)


# ─── the sandbox ─────────────────────────────────────────────────────────────


def _copy_tree(destination):
    """The parts of the repository a guard reads."""
    ignore = shutil.ignore_patterns(".terraform", "worktrees", "__pycache__", ".git")
    for relative in (".github", "infra", "scripts"):
        shutil.copytree(ROOT / relative, destination / relative, ignore=ignore)
    for path in ROOT.iterdir():
        if path.is_file():
            shutil.copy2(path, destination / path.name)
    return destination


def _read(path):
    return tf_source.read(path)


def _write(path, text, newline="\n"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline=newline)


def _sub(path, old, new, count=1):
    text = _read(path)
    assert text.count(old) >= count, "mutation anchor missing in %s: %r" % (path, old)
    _write(path, text.replace(old, new, count))


def _rewrite_all(base, newline):
    for path in base.rglob("*"):
        if path.is_file() and path.suffix in (".tf", ".py", ".yml", ".json", ".md"):
            _write(path, _read(path), newline)


def red_guards(base, guards=TERRAFORM_GUARDS):
    """{guard: combined output} for every guard that exits non-zero on `base`."""

    def one(guard):
        completed = subprocess.run(
            [sys.executable, str(Path("scripts") / "ci" / guard)],
            cwd=base,
            capture_output=True,
            text=True,
        )
        return guard, completed.returncode, completed.stdout + completed.stderr

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, guards))
    return {guard: output for guard, code, output in results if code != 0}


# ─── the mutations ───────────────────────────────────────────────────────────

BOUNDARY = "  permissions_boundary = local.permissions_boundary_arn\n"


def _mutation_a_block_comment_hides_a_permissions_boundary(base):
    """Evasion class 1. Terraform drops the boundary; a reader that knows only
    `#` still sees the line, at the start of its own line, matching the
    guard's `^\\s*permissions_boundary\\s*=` anchor."""
    _sub(
        base / "infra/terraform/modules/identity/main.tf",
        BOUNDARY,
        "  /*\n" + BOUNDARY + "  */\n",
    )


def _mutation_a_single_line_block_comment_hides_it(base):
    """The same class, written on one line. Caught before #140 only by the
    accident that `/* permissions_boundary` no longer starts the line."""
    _sub(
        base / "infra/terraform/modules/identity/main.tf",
        BOUNDARY,
        "  /* permissions_boundary = local.permissions_boundary_arn */\n",
    )


def _mutation_the_boundary_is_simply_deleted(base):
    """The control case. If this ever goes green the two above prove nothing,
    because the guard would not be checking the boundary at all."""
    _sub(base / "infra/terraform/modules/identity/main.tf", BOUNDARY, "")


def _mutation_a_database_egress_rule_lives_in_tf_json(base):
    """Evasion class 2a. `test_database_tier_network` asserts the database
    tier has no egress; Terraform reads this file and that guard did not."""
    _write(
        base / "infra/terraform/environments/dev/platform/zz_extra.tf.json",
        '{\n  "resource": {\n    "aws_vpc_security_group_egress_rule": {\n'
        '      "database_world": {\n'
        '        "security_group_id": "${aws_security_group.database.id}",\n'
        '        "cidr_ipv4": "0.0.0.0/0",\n'
        '        "ip_protocol": "-1"\n'
        "      }\n    }\n  }\n}\n",
    )


def _mutation_an_override_file_grants_a_wildcard_action(base):
    """Evasion class 2b. Terraform merges this over `main.tf`, so the policy
    the deploy-role guard reads is not the policy that is applied."""
    _write(
        base / "infra/terraform/modules/identity/main_override.tf",
        'resource "aws_iam_policy" "deploy_write" {\n'
        "  policy = jsonencode({\n"
        '    Version = "2012-10-17"\n'
        "    Statement = [{\n"
        '      Effect   = "Allow"\n'
        '      Action   = "*"\n'
        '      Resource = "*"\n'
        "    }]\n  })\n}\n",
    )


def _mutation_an_override_file_is_named_override_tf(base):
    """The other spelling Terraform merges."""
    _write(
        base / "infra/terraform/environments/dev/platform/override.tf",
        'resource "aws_security_group" "database" {\n  description = "overridden"\n}\n',
    )


def _mutation_a_protective_resource_never_instantiates(base):
    """Evasion class 3. The public-access block is declared and produces no
    instance; every guard that asks whether it is declared is satisfied."""
    _sub(
        base / "infra/terraform/modules/storage/main.tf",
        'resource "aws_s3_bucket_public_access_block" "artifacts" {\n',
        'resource "aws_s3_bucket_public_access_block" "artifacts" {\n  count = 0\n',
    )


def _mutation_a_protective_resource_has_an_empty_for_each(base):
    _sub(
        base / "infra/terraform/modules/storage/main.tf",
        'resource "aws_s3_bucket_public_access_block" "logs" {\n',
        'resource "aws_s3_bucket_public_access_block" "logs" {\n  for_each = {}\n',
    )


def _mutation_a_quoted_block_comment_opener_appears(base):
    """The trap that broke the sibling's first comment-stripper: a string
    holding `/*`, with live configuration after it. Nothing is wrong with
    this tree, so nothing may go red -- a reader that over-strips would blank
    the rest of the file and could only go green by reading less."""
    _sub(
        base / "infra/terraform/environments/dev/platform/variables.tf",
        'variable "restrict_alb_ingress_to_cloudfront" {',
        'variable "decoy_glob" {\n  type        = string\n'
        '  description = "a path such as /auth/* or /*"\n'
        '  default     = "/*"\n}\n\n'
        'variable "restrict_alb_ingress_to_cloudfront" {',
    )


def _mutation_an_ordered_behaviour_caches_the_api(base):
    """AWS #167. A cached `/api/*` behaviour would cache the portal's 302,
    handing one client another client's presigned URL. Only the portal-route
    guard may go red: the policy is a reference, not a literal ID, so the
    managed-policy guard has nothing to say about it."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        "  default_cache_behavior {\n",
        "  ordered_cache_behavior {\n"
        '    path_pattern           = "/api/*"\n'
        '    allowed_methods        = ["GET", "HEAD"]\n'
        '    cached_methods         = ["GET", "HEAD"]\n'
        "    target_origin_id       = local.alb_origin_id\n"
        '    viewer_protocol_policy = "redirect-to-https"\n'
        "    cache_policy_id        = aws_cloudfront_cache_policy.cached.id\n"
        "  }\n\n"
        "  default_cache_behavior {\n",
    )


def _mutation_the_waf_log_filter_keeps_portal_records(base):
    """AWS #167. The logging filter's DROP turned into a KEEP: WAF would then
    log every portal request's URI, token included. Only the portal-token log
    guard may go red; the log group still has its writer."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        '      behavior    = "DROP"\n',
        '      behavior    = "KEEP"\n',
    )


def _mutation_every_portal_branch_is_normalised(base):
    """Review of #186. The unnormalised (regex) branch gains NORMALIZE_PATH,
    so a dot-segment back-reference (`/api/portal/<token>/%2e%2e/%2e%2e/health`
    normalises to `/api/health`) is no longer labelled and its token is
    logged. Only the portal-token log guard may go red."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        "            text_transformation {\n"
        "              priority = 1\n"
        '              type     = "LOWERCASE"\n'
        "            }\n"
        "          }\n"
        "        }\n"
        "        statement {\n",
        "            text_transformation {\n"
        "              priority = 1\n"
        '              type     = "NORMALIZE_PATH"\n'
        "            }\n"
        "            text_transformation {\n"
        "              priority = 2\n"
        '              type     = "LOWERCASE"\n'
        "            }\n"
        "          }\n"
        "        }\n"
        "        statement {\n",
    )


def _mutation_the_portal_regex_needs_a_canonical_prefix(base):
    """Review of #195. The unnormalised branch only matches the literal
    `/api/portal/`, so `/api//portal/<token>/%2e%2e/%2e%2e/health` (a
    noncanonical prefix plus back-references) is labelled by no branch.
    Only the portal-token log guard may go red."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        'regex_string = "(?:^|[/\\\\\\\\])api(?:[/\\\\\\\\].*)?[/\\\\\\\\]portal(?:[/\\\\\\\\]|$)"',
        'regex_string = "/api/portal/"',
    )


def _mutation_expired_edge_logs_linger_as_noncurrent_versions(base):
    """Security review of #195. The edge log bucket is versioned: an expired
    log becomes a noncurrent version, readable by version ID, until
    noncurrent_version_expiration removes it. Thirty days instead of one
    keeps portal tokens a month past edge_access_log_retention_days. Only
    the portal-token log guard may go red."""
    _sub(
        base / "infra/terraform/modules/storage/main.tf",
        "      noncurrent_days = 1\n",
        "      noncurrent_days = 30\n",
    )


def _mutation_legacy_cloudfront_logging_returns(base):
    """AWS #167. Legacy `logging_config` comes back beside standard logging
    v2. Enabling v2 does not disable legacy logging, and legacy logs have no
    field selection, so every portal token would reach the bucket again.
    Only the portal-token log guard may go red."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        "  restrictions {\n    geo_restriction {",
        "  logging_config {\n"
        '    bucket          = "edge-logs.s3.amazonaws.com"\n'
        "    include_cookies = false\n"
        "  }\n\n"
        "  restrictions {\n    geo_restriction {",
    )


def _mutation_the_v2_delivery_is_disabled(base):
    """AWS #167. The v2 delivery's count is inverted against its source's:
    with edge logging enabled CloudFront would deliver no access logs, and
    the field selection the guard checks would never apply.
    Only the portal-token log guard may go red."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        'resource "aws_cloudwatch_log_delivery" "edge_access" {\n'
        "  count    = local.edge_access_logging ? 1 : 0\n",
        'resource "aws_cloudwatch_log_delivery" "edge_access" {\n'
        "  count    = local.edge_access_logging ? 0 : 1\n",
    )


def _mutation_the_v2_delivery_selects_the_query_and_referer(base):
    """AWS #167. The v2 allow-list gains cs-uri-query and cs(Referer); a
    browser sends the portal page's own URL, token included, as the Referer.
    Only the portal-token log guard may go red."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        '    "cs(Host)",\n',
        '    "cs(Host)",\n    "cs-uri-query",\n    "cs(Referer)",\n',
    )


def _mutation_the_v2_field_selection_is_hidden_in_a_local(base):
    """AWS #167. record_fields moves to a local the guard cannot resolve,
    from which cs-uri-stem could return unseen. Only the portal-token log
    guard may go red."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        "  record_fields = [\n",
        "  record_fields = local.edge_record_fields\n  _unused = [\n",
    )


def _mutation_the_portal_label_names_another_account(base):
    """Review of #186. The DROP label is qualified with the default
    provider's caller identity instead of the web ACL's us-east-1 one, so
    in a split-account setup it matches nothing. The new data source lives
    in a file of its own. Only the portal-token log guard may go red."""
    _write(
        base / "infra/terraform/modules/security/zz_identity.tf",
        'data "aws_caller_identity" "current" {}\n',
    )
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        "awswaf:${data.aws_caller_identity.edge.account_id}:webacl:",
        "awswaf:${data.aws_caller_identity.current.account_id}:webacl:",
    )



def _mutation_an_auth_allow_loses_its_dot_segment_exclusion(base):
    """AWS #198. The first Auth.js Allow rule loses its NOT CONTAINS ".."
    exclusion, so `/auth/../api/x` is allowed and skips every managed rule
    group. Only the WAF Allow scope-down guard may go red."""
    _sub(
        base / "infra/terraform/modules/security/main.tf",
        "        statement {\n"
        "          not_statement {\n"
        "            statement {\n"
        "              byte_match_statement {\n"
        '                search_string         = ".."\n',
        "        statement {\n"
        "          or_statement {\n"
        "            statement {\n"
        "              byte_match_statement {\n"
        '                search_string         = "/auth/"\n',
    )


def _mutation_a_csp_names_the_hosted_draw_io(base):
    """AWS #154. A response-headers CSP that frames the hosted editor, in a
    file of its own so no other guard reads a changed resource. Only the
    hosted-editor guard may go red."""
    _write(
        base / "infra/terraform/modules/security/zz_drawio.tf",
        "locals {\n"
        '  drawio_frame_src = "frame-src \'self\' https://embed.diagrams.net"\n'
        "}\n",
    )


def _mutation_containers_are_encoded_as_strings(base):
    """The shape every task definition had before this guard: each container
    pre-encoded so `compact` would accept it, producing a JSON array of
    strings that ECS rejects at plan time. Only the shape guard may go red."""
    _sub(
        base / "infra/terraform/modules/compute/main.tf",
        "  ], local.xray_sidecar != null ? [local.xray_sidecar] : []))\n",
        "  ], local.xray_sidecar != null ? [jsonencode(local.xray_sidecar)] : []))\n",
    )


def _mutation_the_web_target_group_is_hardened_to_a_literal(base):
    """AWS #180. A literal HTTPS target group is correct only while the web
    container runs in `self-signed`; in the default `off` every health check
    fails. Both guards that own the web target group must go red."""
    _sub(
        base / "infra/terraform/modules/compute/main.tf",
        "  protocol         = local.web_target_protocol\n",
        '  protocol         = "HTTPS"\n',
    )


def _mutation_the_api_container_gets_the_web_tls_mode(base):
    """AWS #180. CNA_WEB_TLS_MODE belongs to the web container only."""
    _sub(
        base / "infra/terraform/modules/compute/locals.tf",
        "for k, v in var.api_environment :",
        "for k, v in merge(var.api_environment, { CNA_WEB_TLS_MODE = var.web_tls_mode }) :",
    )


_REFUSE = REFUSE_UNREADABLE_TREE
_DEPLOY_ROLE = {"test_deploy_role_least_privilege.py"}

#: AWS #83. The execution role's encrypted-logs grant, located by its sid so
#: the anchor cannot land on the DecryptWithCmk statement above it.
_LOGS_GRANT_SID = '    sid    = "UseCmkForEncryptedLogGroups"\n'
_VIA_SERVICE_CONDITION = (
    "    condition {\n"
    '      test     = "StringEquals"\n'
    '      variable = "kms:ViaService"\n'
    '      values   = ["logs.${data.aws_region.current.name}.amazonaws.com"]\n'
    "    }\n"
)


def _logs_grant_mutation(base, old, new):
    path = base / "infra/terraform/modules/identity/main.tf"
    text = _read(path)
    start = text.index(_LOGS_GRANT_SID)
    end = text.index("\n  }\n", start)
    section = text[start:end]
    assert old in section, "mutation anchor missing in the #83 statement: %r" % old
    _write(path, text[:start] + section.replace(old, new, 1) + text[end:])


def _mutation_the_logs_grant_loses_its_via_service_condition(base):
    """AWS #83. Without kms:ViaService the execution role could Encrypt and
    GenerateDataKey through any service, not just CloudWatch Logs."""
    _logs_grant_mutation(base, "\n" + _VIA_SERVICE_CONDITION.rstrip("\n"), "")


def _mutation_the_logs_grant_is_widened_to_every_key(base):
    """AWS #83. `*` would reach every key in the account through Logs."""
    _logs_grant_mutation(
        base, "    resources = [aws_kms_key.this.arn]\n", '    resources = ["*"]\n'
    )


_DECRYPT_WITH_CMK = (
    "  statement {\n"
    '    sid       = "DecryptWithCmk"\n'
    '    effect    = "Allow"\n'
    '    actions   = ["kms:Decrypt"]\n'
    "    resources = [aws_kms_key.this.arn]\n"
    "  }\n"
)


def _mutation_decrypt_with_cmk_is_removed(base):
    """AWS #83 (PR #192 review). The logs-scoped statement also lists
    kms:Decrypt, but only through CloudWatch Logs: it must not stand in for
    the unconditioned grant that reads the CMK-encrypted secrets."""
    _sub(base / "infra/terraform/modules/identity/main.tf", _DECRYPT_WITH_CMK + "\n", "")


def _unconditioned_kms_action_added(base, action):
    _sub(
        base / "infra/terraform/modules/identity/main.tf",
        _DECRYPT_WITH_CMK,
        _DECRYPT_WITH_CMK.replace('["kms:Decrypt"]', '["kms:Decrypt", "%s"]' % action),
    )


def _mutation_an_unconditioned_partial_kms_wildcard_appears(base):
    """AWS #83 (PR #192 review). `kms:Gen*` covers GenerateDataKey* without
    naming it; outside the kms:ViaService statement it must go red."""
    _unconditioned_kms_action_added(base, "kms:Gen*")


def _mutation_an_unconditioned_kms_action_changes_case(base):
    """AWS #83 (PR #192 review). IAM action names are case-insensitive, so
    `KMS:generatedatakey` is GenerateDataKey without the condition."""
    _unconditioned_kms_action_added(base, "KMS:generatedatakey")


def _mutation_an_unconditioned_create_grant_appears(base):
    """AWS #83 (PR #220 review). kms:CreateGrant delegates use of the key
    without the Logs restriction; it is not a logs family member, so only an
    allow-list of the one unconditioned action catches it."""
    _unconditioned_kms_action_added(base, "kms:CreateGrant")


def _mutation_the_via_service_condition_is_block_commented(base):
    """AWS #83 (PR #220 review). A /* */ around the condition leaves the text
    in place, but Terraform applies the grant unconditioned."""
    condition = _VIA_SERVICE_CONDITION.rstrip("\n")
    _logs_grant_mutation(base, condition, "/*\n" + condition + "\n*/")


MUTATIONS = (
    (
        "a /* */ hides a permissions boundary",
        _mutation_a_block_comment_hides_a_permissions_boundary,
        _DEPLOY_ROLE,
    ),
    (
        "a one-line /* */ hides a permissions boundary",
        _mutation_a_single_line_block_comment_hides_it,
        _DEPLOY_ROLE,
    ),
    (
        "the permissions boundary is deleted outright",
        _mutation_the_boundary_is_simply_deleted,
        _DEPLOY_ROLE,
    ),
    (
        "a database egress rule is declared in .tf.json",
        _mutation_a_database_egress_rule_lives_in_tf_json,
        _REFUSE,
    ),
    (
        "main_override.tf grants the deploy role Action: *",
        _mutation_an_override_file_grants_a_wildcard_action,
        _REFUSE,
    ),
    (
        "override.tf redefines the database security group",
        _mutation_an_override_file_is_named_override_tf,
        _REFUSE,
    ),
    (
        "a public-access block is declared with count = 0",
        _mutation_a_protective_resource_never_instantiates,
        {"test_terraform_source_integrity.py"},
    ),
    (
        "a public-access block is declared with an empty for_each",
        _mutation_a_protective_resource_has_an_empty_for_each,
        {"test_terraform_source_integrity.py"},
    ),
    (
        "an ordered behaviour caches /api/*, and with it the portal",
        _mutation_an_ordered_behaviour_caches_the_api,
        {"test_cloudfront_portal_route.py"},
    ),
    (
        "the WAF logging filter keeps portal-labelled records",
        _mutation_the_waf_log_filter_keeps_portal_records,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "every portal branch is normalised (dot-segment back-references)",
        _mutation_every_portal_branch_is_normalised,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "the portal regex needs a canonical /api/portal/ prefix",
        _mutation_the_portal_regex_needs_a_canonical_prefix,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "expired edge logs linger 30 days as noncurrent versions",
        _mutation_expired_edge_logs_linger_as_noncurrent_versions,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "the portal DROP label names another account",
        _mutation_the_portal_label_names_another_account,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "legacy CloudFront logging_config returns beside v2",
        _mutation_legacy_cloudfront_logging_returns,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "the v2 delivery selects cs-uri-query and cs(Referer)",
        _mutation_the_v2_delivery_selects_the_query_and_referer,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "the v2 delivery is disabled while its source is enabled",
        _mutation_the_v2_delivery_is_disabled,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "the v2 field selection is hidden in a local",
        _mutation_the_v2_field_selection_is_hidden_in_a_local,
        {"test_portal_token_log_protection.py"},
    ),
    (
        "an Auth.js Allow rule loses its dot-segment exclusion",
        _mutation_an_auth_allow_loses_its_dot_segment_exclusion,
        {"test_waf_allow_scope_down.py"},
    ),
    (
        "a CSP local frames the hosted draw.io editor",
        _mutation_a_csp_names_the_hosted_draw_io,
        {"test_no_third_party_diagram_egress.py"},
    ),
    (
        "a task definition encodes its containers as JSON strings",
        _mutation_containers_are_encoded_as_strings,
        {"test_container_definitions_shape.py"},
    ),
    (
        "the web target group's protocol is hardcoded to HTTPS",
        _mutation_the_web_target_group_is_hardened_to_a_literal,
        {"test_service_connect_tls.py", "test_web_tls_mode.py"},
    ),
    (
        "the api container is given CNA_WEB_TLS_MODE",
        _mutation_the_api_container_gets_the_web_tls_mode,
        {"test_web_tls_mode.py"},
    ),
    (
        "the execution role's encrypted-logs grant loses kms:ViaService",
        _mutation_the_logs_grant_loses_its_via_service_condition,
        {"test_kms_key_policy.py"},
    ),
    (
        "the execution role's encrypted-logs grant is widened to Resource *",
        _mutation_the_logs_grant_is_widened_to_every_key,
        {"test_kms_key_policy.py"},
    ),
    (
        "the execution role's unconditioned DecryptWithCmk is removed",
        _mutation_decrypt_with_cmk_is_removed,
        {"test_kms_key_policy.py"},
    ),
    (
        "the execution role gains an unconditioned kms:Gen*",
        _mutation_an_unconditioned_partial_kms_wildcard_appears,
        {"test_kms_key_policy.py"},
    ),
    (
        "the execution role gains an unconditioned KMS:generatedatakey",
        _mutation_an_unconditioned_kms_action_changes_case,
        {"test_kms_key_policy.py"},
    ),
    (
        "the execution role gains an unconditioned kms:CreateGrant",
        _mutation_an_unconditioned_create_grant_appears,
        {"test_kms_key_policy.py"},
    ),
    (
        "the execution role's kms:ViaService condition is block-commented",
        _mutation_the_via_service_condition_is_block_commented,
        {"test_kms_key_policy.py"},
    ),
    (
        'a variable\'s default is the string "/*"',
        _mutation_a_quoted_block_comment_opener_appears,
        set(),
    ),
)


class _SandboxTestCase(unittest.TestCase):
    def copy(self):
        directory = Path(tempfile.mkdtemp(prefix="cna-guard-mutation-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        return _copy_tree(directory).resolve()


class InventoryTests(unittest.TestCase):
    def test_every_guard_is_in_exactly_one_list(self):
        on_disk = {
            path.name
            for path in CI_DIR.iterdir()
            if path.is_file() and path.name.startswith("test_") and path.suffix == ".py"
        }
        listed = set(TERRAFORM_GUARDS) | set(NON_TERRAFORM_GUARDS)
        self.assertEqual(
            sorted(on_disk - listed),
            [],
            "a new guard under scripts/ci/ is in neither TERRAFORM_GUARDS nor "
            "NON_TERRAFORM_GUARDS, so this suite does not say whether the "
            "evasions reach it",
        )
        self.assertEqual(sorted(listed - on_disk), [], "a listed guard is gone")
        self.assertEqual(sorted(set(TERRAFORM_GUARDS) & set(NON_TERRAFORM_GUARDS)), [])

    def test_the_refusing_set_is_a_subset_of_the_matrix(self):
        self.assertEqual(sorted(REFUSE_UNREADABLE_TREE - set(TERRAFORM_GUARDS)), [])


class MutationTests(_SandboxTestCase):
    def test_an_unmutated_copy_passes_every_terraform_guard(self):
        """Attribution: without this, a mutation's red could be the sandbox."""
        self.assertEqual(sorted(red_guards(self.copy())), [])

    def test_each_mutation_turns_exactly_the_expected_guards_red(self):
        for label, mutate, expected in MUTATIONS:
            with self.subTest(mutation=label):
                base = self.copy()
                mutate(base)
                observed = red_guards(base)
                self.assertEqual(
                    set(observed),
                    set(expected),
                    "%s: expected %s to go red, got %s"
                    % (label, sorted(expected) or "nothing", sorted(observed)),
                )

    def test_the_runner_can_see_a_failure_at_all(self):
        """Vacuity: a runner that reported success unconditionally would make
        every case above pass. Break the tree and watch the matrix go red."""
        base = self.copy()
        shutil.rmtree(base / "infra" / "terraform")
        self.assertGreater(len(red_guards(base)), 5)


class FailureIsThroughTheNamedAssertionTests(_SandboxTestCase):
    """Red is not enough: the guard must fail for the reason claimed."""

    def test_the_tf_json_case_fails_naming_the_file_and_the_format(self):
        base = self.copy()
        _mutation_a_database_egress_rule_lives_in_tf_json(base)
        output = red_guards(base, ["test_terraform_source_integrity.py"])
        self.assertIn("zz_extra.tf.json", output["test_terraform_source_integrity.py"])
        self.assertIn(
            "would never open it", output["test_terraform_source_integrity.py"]
        )

    def test_the_override_case_fails_naming_the_merge(self):
        base = self.copy()
        _mutation_an_override_file_grants_a_wildcard_action(base)
        output = red_guards(base, ["test_terraform_source_integrity.py"])
        self.assertIn("main_override.tf", output["test_terraform_source_integrity.py"])
        self.assertIn(
            "merges an override file", output["test_terraform_source_integrity.py"]
        )

    def test_the_count_case_fails_naming_the_resource(self):
        base = self.copy()
        _mutation_a_protective_resource_never_instantiates(base)
        output = red_guards(base, ["test_terraform_source_integrity.py"])
        text = output["test_terraform_source_integrity.py"]
        self.assertIn("aws_s3_bucket_public_access_block.artifacts", text)
        self.assertIn("never instantiates", text)

    def test_the_block_comment_case_fails_on_the_boundary(self):
        base = self.copy()
        _mutation_a_block_comment_hides_a_permissions_boundary(base)
        output = red_guards(base, ["test_deploy_role_least_privilege.py"])
        self.assertIn(
            "permissions_boundary", output["test_deploy_role_least_privilege.py"]
        )

    def test_a_guard_that_only_refuses_the_tree_says_so(self):
        base = self.copy()
        _mutation_a_database_egress_rule_lives_in_tf_json(base)
        output = red_guards(base, ["test_database_tier_network.py"])
        self.assertIn(
            "ForbiddenTerraformSource", output["test_database_tier_network.py"]
        )


class LineEndingTests(_SandboxTestCase):
    """The trap the sibling hit: green on Windows, red on `ubuntu-latest`.
    Checkouts are pinned to LF by `.gitattributes` since AWS #150, which is a
    checkout rule and not a property of the text a guard is handed, so every
    guard still has to give the same answer under either ending."""

    def test_an_all_lf_tree_passes_every_guard(self):
        base = self.copy()
        _rewrite_all(base, "\n")
        self.assertEqual(sorted(red_guards(base)), [])

    def test_an_all_crlf_tree_passes_every_guard(self):
        base = self.copy()
        _rewrite_all(base, "\r\n")
        self.assertEqual(sorted(red_guards(base)), [])

    def test_every_mutation_behaves_the_same_under_crlf(self):
        for label, mutate, expected in MUTATIONS:
            with self.subTest(mutation=label):
                base = self.copy()
                _rewrite_all(base, "\r\n")
                mutate(base)
                self.assertEqual(set(red_guards(base)), set(expected), label)


class DocumentationTests(unittest.TestCase):
    def test_the_module_docstring_still_records_the_before_state(self):
        """The finding is the before/after pair; a docstring that lost the
        'before' column would leave the after column unfalsifiable."""
        text = __doc__ or ""
        self.assertEqual(4, len(re.findall(r"\|\s*green\s*\|\s*red\s*\|", text)))


if __name__ == "__main__":
    unittest.main(verbosity=2)
