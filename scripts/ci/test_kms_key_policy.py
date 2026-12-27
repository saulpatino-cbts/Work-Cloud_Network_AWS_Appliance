"""Offline guard: the customer-managed key, its key policy, and the principals
that use it (board AWS ARCH-02 and ARCH-05).

Part one (ARCH-02): every `aws_kms_key` declared in this repository's Terraform
modules must carry a key policy granting the two service principals that use a
CMK under their own identity.

CloudWatch Logs and CloudWatch alarms publishing to an encrypted SNS topic use a
KMS key as a SERVICE PRINCIPAL, so they read the KEY policy; an IAM policy on a
role cannot grant them anything. A key with no explicit policy gets the AWS
default — account root with `kms:*` — which names no service principal at all,
and associating it with a log group or an encrypted topic is then unsupported.

WHAT THIS GUARD PROVES, exactly:

  For each `aws_kms_key` block declared in `infra/terraform/modules/*/*.tf`,
  resolve the key policy attached to THAT key (inline `policy`, or an
  `aws_kms_key_policy` resource whose `key_id` names it), follow it to a literal
  `data "aws_iam_policy_document"` in the same module, and assert that the
  document contains an `Allow` statement for a regional
  `logs.<interpolated region>.amazonaws.com` principal and one for
  `cloudwatch.amazonaws.com`, each carrying the required actions, and neither
  contradicted by a `Deny` statement for the same principal.

WHAT IT DOES NOT PROVE:

  * It does not read conditions, resources, or sids, so it says nothing about
    how tightly a grant is scoped.
  * It does not evaluate IAM semantics, policy size, or what AWS would accept.
  * It cannot see a key declared outside `infra/terraform/modules` or supplied
    from outside the repository. Modules that only CONSUME a CMK through a
    variable (observability does) are listed by the inventory tripwire below so
    a new consumer is visible in review, but the guard cannot check the key
    behind the variable.
  * It parses literal HCL only. A policy attached as `jsonencode(...)`, a
    variable or a local, or an `actions`/`identifiers` list that is not a
    literal list of strings, is reported as CANNOT VERIFY and FAILS — loudly and
    by that name. It is never reported as "no key policy attached", and it never
    passes silently.

Part two (ARCH-05): the Secrets Manager secrets must be encrypted with that
customer-managed key, and the principals that use them must be able to.

  All six secrets in modules/runtime were created with no `kms_key_id`, so they
  fell back to the AWS-managed `aws/secretsmanager` key — whose policy this
  repository cannot read or change, and whose use leaves no CloudTrail record
  against a key the deployment owns. The fix points them at var.kms_key_arn.

  Secrets Manager performs GenerateDataKey and Decrypt as the CALLING
  principal, not under a `secretsmanager.amazonaws.com` service principal. So
  there is deliberately NO Secrets Manager statement in the key policy, and
  what authorises a secret read is two things together:

    * the key policy's account-root `kms:*` statement, which is the ONLY thing
      that lets an IAM policy grant anything on a KMS key at all — drop it and
      every secret read fails even though the IAM policies look right; and
    * the IAM grants on the roles that read the secrets.

  So this half asserts, offline:

    1. every Secrets Manager secret anywhere under `infra/terraform` sets
       `kms_key_id` to something that is not absent, null, empty, or an alias
       (deny by absence, and `alias/aws/secretsmanager` is the AWS-managed key
       written out longhand);
    2. every key policy carries an Allow for the account-root principal with
       `kms:*`;
    3. the ECS execution role and the ECS task role hold the KMS actions they
       need ON the key resource, in their own policy documents;
    4. the GitHub deploy role, which runs CreateSecret / UpdateSecret /
       PutSecretValue, holds KMS write access (its policy is `jsonencode`, so
       this one is a text check — see the limits below).

  Changing the key on an existing secret is an in-place UpdateSecret, not a
  replacement: `kms_key_id` carries no ForceNew in the provider's schema, and
  AWS re-encrypts the AWSCURRENT, AWSPENDING and AWSPREVIOUS versions. Nothing
  here proves that against a live account.

Part three (ARCH-14, AWS #83): the task execution role writes container logs
through the awslogs driver to the CMK-encrypted log groups, so it must hold
the CloudWatch Logs caller grant — kms:Encrypt, kms:ReEncrypt*, kms:Decrypt,
kms:GenerateDataKey*, kms:Describe* — on the key ARN (never `*`), conditioned
StringEquals kms:ViaService = logs.<interpolated region>.amazonaws.com, and the
four non-Decrypt actions must appear nowhere else in that document without the
condition. This part DOES read the condition, the resource and the actions. It
cannot prove that a container's line reaches the group; that is a first-deploy
check.

Text checks over the module files, not a Terraform parser: no cloud, no init,
standard library only.
"""

import fnmatch
import re
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
MODULES = TERRAFORM_DIR / "modules"

# Held in a constant instead of being written inline as a key in the table
# below. A quoted resource type ending in that word, followed by a colon and
# another quoted string, is the shape detect-secrets' Secret Keyword plugin
# reports, and every false positive added to .secrets.baseline is one more line
# a reviewer has to hand-audit.
SM_RESOURCE_TYPE = "aws_secretsmanager_secret"

# The encrypted-resource attribute each service uses for its KMS key.
KMS_ATTRIBUTES = {
    "aws_cloudwatch_log_group": "kms_key_id",
    "aws_sns_topic": "kms_master_key_id",
    SM_RESOURCE_TYPE: "kms_key_id",
}

# Resource types that must never fall back to an AWS-managed key: the attribute
# has to be present and carry a real value. aws_secretsmanager_secret is here
# because its absence is silent — the secret is still encrypted, just under a
# key whose policy nobody in this repository controls (board AWS ARCH-05).
CMK_REQUIRED_TYPES = (SM_RESOURCE_TYPE,)

# Right-hand sides that mean "no key" even though the attribute is written out.
EMPTY_VALUES = {"null", '""'}

# An AWS-managed key named on purpose is the same outcome as the default, so
# `alias/aws/secretsmanager` (and any other alias/aws/… ) is a finding too.
AWS_MANAGED_ALIAS = re.compile(r"alias/aws/")

# Consumers that encrypt with a CMK supplied from OUTSIDE their own module.
# The guard cannot verify the key behind the variable, so this inventory is a
# tripwire: adding or renaming one fails the test and forces a human to confirm
# that the supplying key's policy still covers it.
EXTERNAL_CMK_CONSUMERS = {
    ("observability", "aws_cloudwatch_log_group", "api"),
    ("observability", "aws_cloudwatch_log_group", "web"),
    ("observability", "aws_cloudwatch_log_group", "xray"),
    # ("observability", "aws_cloudwatch_log_group", "contributor_insights") was
    # here until board AWS ARCH-08 follow-up (#118) removed the orphan group.
    ("observability", "aws_sns_topic", "alarms"),
    # The ten Secrets Manager secret BLOCKS (board AWS ARCH-05). They take
    # the key through var.kms_key_arn, so the same limit applies: this guard
    # checks that each one asks for a CMK, not which key arrives.
    # `origin_verify` is one block but two secrets — it is for_each over the
    # two rotation slots (board AWS ARCH-13, #82). Blocks are what is counted.
    ("runtime", "aws_secretsmanager_secret", "database_url"),
    ("runtime", "aws_secretsmanager_secret", "nextauth_secret"),
    ("runtime", "aws_secretsmanager_secret", "entra_client_secret"),
    ("runtime", "aws_secretsmanager_secret", "credential_encryption_key"),
    # Retired, decrypt-only credential keys (AWS #181).
    ("runtime", "aws_secretsmanager_secret", "credential_encryption_keys_previous"),
    # The independent BYO key ring, byo-api mode only (AWS #231).
    ("runtime", "aws_secretsmanager_secret", "byo_key_encryption_key"),
    ("runtime", "aws_secretsmanager_secret", "byo_key_encryption_keys_previous"),
    ("runtime", "aws_secretsmanager_secret", "api_token"),
    ("runtime", "aws_secretsmanager_secret", "dockerhub"),
    ("runtime", "aws_secretsmanager_secret", "origin_verify"),
}

# IAM policy documents in modules/identity that must grant KMS actions on the
# key itself, because their roles read or write the CMK-encrypted secrets.
# Secrets Manager calls KMS as these principals, so an absent grant here is an
# AccessDenied at task start, not a warning.
CMK_IAM_GRANTS = {
    # The ECS agent decrypts the container secrets before the task starts.
    "ecs_task_execution_secrets": {"kms:Decrypt"},
    # The application identity reads secrets and wraps data keys.
    "ecs_task_app": {"kms:Decrypt", "kms:GenerateDataKey"},
}

# The deploy role's policy is built with jsonencode, which this guard cannot
# parse. It runs CreateSecret / UpdateSecret / PutSecretValue, each of which
# calls GenerateDataKey and Decrypt on the CMK, so the one thing checked is
# that KMS write access has not been dropped from it altogether.
DEPLOY_POLICY_RESOURCE = "deploy_write"
DEPLOY_POLICY_KMS_ACTION = "kms:*"

# The account-root delegation statement. Without it a KMS key ignores every IAM
# policy, so every grant in CMK_IAM_GRANTS silently stops working.
ROOT_PRINCIPAL = re.compile(r"^arn:[^:]*:iam::[^:]*:root$")
ROOT_ACTIONS = {"kms:*"}

LOGS_ACTIONS = {
    "kms:Encrypt",
    "kms:Decrypt",
    "kms:ReEncrypt*",
    "kms:GenerateDataKey*",
    "kms:Describe*",
}
CLOUDWATCH_ACTIONS = {
    "kms:GenerateDataKey*",
    "kms:Decrypt",
}

# Terraform interpolations collapse to this token before a principal is matched,
# so "logs.${data.aws_region.current.name}.amazonaws.com" is recognised while a
# hardcoded "logs.ap-south-1.amazonaws.com" is not.
INTERPOLATION = re.compile(r"\$\{[^}]*\}")
INTERPOLATED = "INTERPOLATED"

LOGS_PRINCIPAL = re.compile(r"^logs\.([^.]+)\.amazonaws\.com$")
CLOUDWATCH_PRINCIPAL = "cloudwatch.amazonaws.com"

RESOURCE = re.compile(r'^resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)
POLICY_DOCUMENT = re.compile(
    r'^data\s+"aws_iam_policy_document"\s+"([^"]+)"\s*\{', re.MULTILINE
)
STATEMENT = re.compile(r"^\s*statement\s*\{", re.MULTILINE)
PRINCIPALS = re.compile(r"^\s*principals\s*\{", re.MULTILINE)
STRING = re.compile(r'"((?:[^"\\]|\\.)*)"')
POLICY_DOCUMENT_REFERENCE = re.compile(r"^data\.aws_iam_policy_document\.(\w+)\.json$")
KEY_REFERENCE = re.compile(r"\baws_kms_key\.(\w+)\b")

NON_LITERAL = object()


# ─── HCL text helpers ────────────────────────────────────────────────────────


def module_names():
    return sorted(path.name for path in MODULES.iterdir() if path.is_dir())


def module_source(module):
    return "\n".join(
        tf_source.read(path) for path in tf_source.terraform_files(MODULES / module)
    )


def block_body(text, open_brace_index):
    """Return the body of the block whose opening brace is at open_brace_index."""
    depth = 0
    for index in range(open_brace_index, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_index + 1 : index]
    raise AssertionError("unbalanced braces in Terraform source")


def blocks(text, header):
    for match in header.finditer(text):
        yield match.groups(), block_body(text, match.end() - 1)


def _rhs_start(body, attribute):
    match = re.search(rf"^[ \t]*{attribute}[ \t]*=[ \t]*", body, re.MULTILINE)
    return None if match is None else match.end()


def literal_scalar(body, attribute):
    """The quoted value of `attribute`, None if absent, NON_LITERAL otherwise."""
    start = _rhs_start(body, attribute)
    if start is None:
        return None
    line = body[start:].split("\n", 1)[0].strip()
    match = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', line)
    return match.group(1) if match else NON_LITERAL


def literal_string_list(body, attribute):
    """The strings of a literal `attribute = [...]`, None if absent, NON_LITERAL
    for any other form (a variable, a local, a function call, a splat)."""
    start = _rhs_start(body, attribute)
    if start is None:
        return None
    if start >= len(body) or body[start] != "[":
        return NON_LITERAL
    depth = 0
    inner = None
    for index in range(start, len(body)):
        if body[index] == "[":
            depth += 1
        elif body[index] == "]":
            depth -= 1
            if depth == 0:
                inner = body[start + 1 : index]
                break
    if inner is None:
        return NON_LITERAL
    # Everything between the brackets must be string literals and separators;
    # anything else (an identifier, a function call) is not literal.
    remainder = STRING.sub("", inner).replace(",", "")
    if re.search(r"\S", remainder):
        return NON_LITERAL
    return [match.group(1) for match in STRING.finditer(inner)]


def expression(body, attribute):
    """The raw right-hand side of `attribute`, to the end of its line."""
    start = _rhs_start(body, attribute)
    if start is None:
        return None
    return body[start:].split("\n", 1)[0].strip()


def normalize(identifier):
    return INTERPOLATION.sub(INTERPOLATED, identifier)


# ─── Terraform shapes this guard reasons about ───────────────────────────────


def cmk_consumers(text):
    """(resource type, name, kms expression) for each log group / topic encrypted here."""
    found = []
    for (resource_type, name), body in blocks(text, RESOURCE):
        attribute = KMS_ATTRIBUTES.get(resource_type)
        if attribute is None:
            continue
        value = expression(body, attribute)
        if value is not None and value != "null":
            found.append((resource_type, name, value))
    return found


def kms_keys(text):
    """name -> body, for every aws_kms_key declared in this module."""
    return {
        name: body
        for (resource_type, name), body in blocks(text, RESOURCE)
        if resource_type == "aws_kms_key"
    }


def declares_kms_key(text):
    return bool(kms_keys(text))


def policy_attachments(text):
    """key name -> list of (source, policy expression). An aws_kms_key_policy
    whose key_id does not name a key declared here is attributed to None, which
    is reported rather than ignored."""
    attachments = {}
    for name, body in kms_keys(text).items():
        inline = expression(body, "policy")
        if inline is not None:
            attachments.setdefault(name, []).append(("aws_kms_key.policy", inline))
    for (resource_type, resource_name), body in blocks(text, RESOURCE):
        if resource_type != "aws_kms_key_policy":
            continue
        key_id = expression(body, "key_id") or ""
        reference = KEY_REFERENCE.search(key_id)
        target = reference.group(1) if reference else None
        policy = expression(body, "policy")
        attachments.setdefault(target, []).append(
            (f"aws_kms_key_policy.{resource_name}", policy)
        )
    return attachments


def statement_grants(document_body):
    """(allow, deny, raw identifiers, cannot-verify reasons) for one policy document.

    allow/deny map a normalized principal identifier to the set of actions the
    statement grants or denies."""
    allow, deny, raw, unverifiable = {}, {}, set(), []
    for _, statement in blocks(document_body, STATEMENT):
        effect = literal_scalar(statement, "effect")
        if effect is NON_LITERAL:
            unverifiable.append("a statement's `effect` is not a literal string")
            continue
        actions = literal_string_list(statement, "actions")
        if actions is NON_LITERAL:
            unverifiable.append(
                "a statement's `actions` is not a literal list of strings"
            )
            continue
        actions = set(actions or [])
        target = deny if (effect or "Allow").lower() == "deny" else allow
        for _, principal in blocks(statement, PRINCIPALS):
            identifiers = literal_string_list(principal, "identifiers")
            if identifiers is NON_LITERAL:
                unverifiable.append(
                    "a principals block's `identifiers` is not a literal list of strings"
                )
                continue
            for identifier in identifiers or []:
                raw.add(identifier)
                target.setdefault(normalize(identifier), set()).update(actions)
    return allow, deny, raw, unverifiable


def _requirement_problems(prefix, label, matches, allow, deny, required):
    problems = []
    denied = sorted(identifier for identifier in deny if matches(identifier))
    if denied:
        problems.append(
            f"{prefix}: {label} is contradicted by a Deny statement ({', '.join(denied)})"
        )
    allowed = [actions for identifier, actions in allow.items() if matches(identifier)]
    if not allowed:
        problems.append(
            f"{prefix}: no Allow statement for a principal matching {label}"
        )
        return problems
    absent = sorted(required - set().union(*allowed))
    if absent:
        problems.append(f"{prefix}: {label} is missing {', '.join(absent)}")
    return problems


def key_policy_problems(text):
    """Every problem with the key policies of the aws_kms_key blocks in `text`.

    One message per problem, each prefixed with the key it belongs to. A message
    containing CANNOT VERIFY means the guard could not read the configuration,
    not that the configuration is wrong — a human has to check that one."""
    documents = {name: body for (name,), body in blocks(text, POLICY_DOCUMENT)}
    attachments = policy_attachments(text)
    problems = []

    for orphan_source, _ in attachments.get(None, []):
        problems.append(
            f"{orphan_source}: `key_id` does not reference an aws_kms_key declared in this "
            "module, so CANNOT VERIFY which key it applies to"
        )

    for name in sorted(kms_keys(text)):
        prefix = f"aws_kms_key.{name}"
        attached = attachments.get(name, [])
        if not attached:
            problems.append(
                f"{prefix}: no key policy is attached (AWS applies the default: account root only)"
            )
            continue
        if len(attached) > 1:
            sources = ", ".join(source for source, _ in attached)
            problems.append(
                f"{prefix}: a key policy is attached more than once ({sources}); the AWS provider "
                "documents configuring both aws_kms_key.policy and aws_kms_key_policy as causing "
                "inconsistency"
            )
            continue

        source, policy = attached[0]
        reference = POLICY_DOCUMENT_REFERENCE.match(policy or "")
        if reference is None:
            problems.append(
                f"{prefix}: CANNOT VERIFY — {source} is `{policy}`, not a reference to a "
                "data.aws_iam_policy_document in this module; this guard parses literal HCL only, "
                "so a human must confirm the CloudWatch Logs and CloudWatch alarm grants"
            )
            continue
        document = documents.get(reference.group(1))
        if document is None:
            problems.append(
                f"{prefix}: CANNOT VERIFY — {source} references "
                f"data.aws_iam_policy_document.{reference.group(1)}, which is not declared in this "
                "module"
            )
            continue

        allow, deny, raw, unverifiable = statement_grants(document)
        if unverifiable:
            problems.extend(
                f"{prefix}: CANNOT VERIFY — in "
                f"data.aws_iam_policy_document.{reference.group(1)}, {reason}; this guard parses "
                "literal HCL only, so a human must confirm the grants"
                for reason in sorted(set(unverifiable))
            )
            continue

        for identifier in sorted(raw):
            match = LOGS_PRINCIPAL.match(normalize(identifier))
            if match and match.group(1) != INTERPOLATED:
                problems.append(
                    f'{prefix}: the CloudWatch Logs principal "{identifier}" hardcodes a Region; '
                    "it must interpolate data.aws_region so the grant follows the deployment"
                )

        problems.extend(
            _requirement_problems(
                prefix,
                "logs.<region>.amazonaws.com",
                lambda identifier: bool(LOGS_PRINCIPAL.match(identifier)),
                allow,
                deny,
                LOGS_ACTIONS,
            )
        )
        problems.extend(
            _requirement_problems(
                prefix,
                CLOUDWATCH_PRINCIPAL,
                lambda identifier: identifier == CLOUDWATCH_PRINCIPAL,
                allow,
                deny,
                CLOUDWATCH_ACTIONS,
            )
        )
    return problems


# ─── Secrets Manager encryption and the principals that use it (ARCH-05) ─────


def raw_list(body, attribute):
    """The raw text between the brackets of `attribute = [...]`.

    Unlike literal_string_list this keeps references, so a resource list of
    `[aws_kms_key.this.arn]` can be recognised. None if absent or not a list."""
    start = _rhs_start(body, attribute)
    if start is None or start >= len(body) or body[start] != "[":
        return None
    depth = 0
    for index in range(start, len(body)):
        if body[index] == "[":
            depth += 1
        elif body[index] == "]":
            depth -= 1
            if depth == 0:
                return body[start + 1 : index]
    return None


def cmk_required_problems(text):
    """Resources of a CMK_REQUIRED_TYPES type that do not ask for a key.

    Deny by absence: an `aws_secretsmanager_secret` with no `kms_key_id` is not
    unencrypted, it is encrypted under the AWS-managed key — which is exactly
    the defect, and exactly the thing that leaves no trace in the diff."""
    problems = []
    for (resource_type, name), body in blocks(text, RESOURCE):
        if resource_type not in CMK_REQUIRED_TYPES:
            continue
        attribute = KMS_ATTRIBUTES[resource_type]
        value = expression(body, attribute)
        if value is None:
            problems.append(
                f"{resource_type}.{name}: no {attribute}, so AWS encrypts it with the "
                "AWS-managed key for the service. Set it to the stack's "
                "customer-managed key (board AWS ARCH-05)."
            )
        elif value.strip() in EMPTY_VALUES:
            problems.append(
                f"{resource_type}.{name}: {attribute} is `{value.strip()}`, which is the "
                "same fallback to the AWS-managed key written out longhand"
            )
        elif AWS_MANAGED_ALIAS.search(value):
            problems.append(
                f"{resource_type}.{name}: {attribute} is `{value.strip()}`, an "
                "AWS-managed key alias. That is the defect board AWS ARCH-05 fixed, "
                "named explicitly instead of left to the default."
            )
    return problems


def iam_delegation_problems(text):
    """Every key policy in `text` must let IAM policies grant on the key.

    A KMS key evaluates its key policy first: with no statement allowing the
    account root, an IAM policy that says `kms:Decrypt` on the key grants
    nothing. Secrets Manager reaches the key as the calling principal, so this
    statement is load-bearing for every secret read."""
    documents = {name: body for (name,), body in blocks(text, POLICY_DOCUMENT)}
    problems = []
    for name in sorted(kms_keys(text)):
        prefix = f"aws_kms_key.{name}"
        attached = policy_attachments(text).get(name, [])
        if len(attached) != 1:
            # Reported by key_policy_problems; not repeated here.
            continue
        reference = POLICY_DOCUMENT_REFERENCE.match(attached[0][1] or "")
        document = documents.get(reference.group(1)) if reference else None
        if document is None:
            continue
        allow, deny, _, unverifiable = statement_grants(document)
        if unverifiable:
            problems.append(
                f"{prefix}: CANNOT VERIFY the account-root delegation statement — "
                + "; ".join(sorted(set(unverifiable)))
            )
            continue
        problems.extend(
            _requirement_problems(
                prefix,
                "the account root (arn:<partition>:iam::<account>:root)",
                lambda identifier: bool(ROOT_PRINCIPAL.match(identifier)),
                allow,
                deny,
                ROOT_ACTIONS,
            )
        )
    return problems


def cmk_iam_grant_problems(text):
    """Every document in CMK_IAM_GRANTS must hold its actions on the key.

    The grant has to name the key resource, not `*`: a statement on `*` would
    satisfy a naive text search while granting on every key in the account."""
    documents = {name: body for (name,), body in blocks(text, POLICY_DOCUMENT)}
    problems = []
    for name, required in sorted(CMK_IAM_GRANTS.items()):
        body = documents.get(name)
        if body is None:
            problems.append(
                f"data.aws_iam_policy_document.{name} is not declared in this module; "
                "it is the policy that lets its role use the CMK-encrypted secrets"
            )
            continue
        granted = set()
        for _, statement in blocks(body, STATEMENT):
            effect = (literal_scalar(statement, "effect") or "Allow")
            if effect is NON_LITERAL or str(effect).lower() != "allow":
                continue
            # A conditioned grant (for example AWS #83's kms:ViaService =
            # logs.<region> statement) holds only through that condition, so
            # it cannot stand in for the role's unconditioned read of the key.
            if CONDITION.search(statement):
                continue
            resources = raw_list(statement, "resources")
            if resources is None or not KEY_REFERENCE.search(resources):
                continue
            actions = literal_string_list(statement, "actions")
            if actions is NON_LITERAL:
                problems.append(
                    f"data.aws_iam_policy_document.{name}: CANNOT VERIFY — a statement on "
                    "the key has an `actions` that is not a literal list of strings"
                )
                continue
            granted.update(actions or [])
        absent = sorted(required - granted)
        if absent:
            problems.append(
                f"data.aws_iam_policy_document.{name}: no Allow statement on "
                f"aws_kms_key.<key>.arn grants {', '.join(absent)}. Without it the role "
                "cannot read the CMK-encrypted Secrets Manager secrets."
            )
    return problems


# ─── The execution role's caller grant for CMK-encrypted logs (AWS #83) ─────
#
# The awslogs driver writes container output as the TASK EXECUTION ROLE, so
# PutLogEvents on a CMK-encrypted group needs a KMS grant on that role as well
# as the key policy's logs service-principal statement. CloudWatch Logs
# documents the IAM form ("Step 3: Set permissions on the calling IAM
# principal", https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html,
# retrieved 2026-12-21, re-checked 2026-12-26): these five actions, on the key ARN, with
# kms:ViaService = logs.<region>.amazonaws.com. The guard pins that shape
# exactly — the actions, the one key, the one service — and that no KMS
# action other than kms:Decrypt is granted anywhere else in the document
# without the condition. It does not prove a log line lands: that is a
# first-deploy check.

EXECUTION_LOGS_DOCUMENT = "ecs_task_execution_secrets"
EXECUTION_LOGS_ACTIONS = frozenset(
    {
        "kms:Encrypt",
        "kms:ReEncrypt*",
        "kms:Decrypt",
        "kms:GenerateDataKey*",
        "kms:Describe*",
    }
)
CONDITION = re.compile(r"^\s*condition\s*\{", re.MULTILINE)
KEY_ARN_ONLY = re.compile(r"^\s*aws_kms_key\.\w+\.arn\s*,?\s*$")
# The Region must be the module's own Region reference: a literal Region
# would pass in one deployment and silently deny in every other, and any other
# interpolation (an account id, a name prefix) can never name CloudWatch Logs.
LOGS_VIA_SERVICE = re.compile(
    r"^logs\.\$\{data\.aws_region\.\w+\.(?:name|region)\}\.amazonaws\.com$"
)
NEGATED_FIELD = re.compile(r"^\s*not_(?:actions|resources)\s*=", re.MULTILINE)
# A document that merges others carries statements this guard cannot see.
COMPOSED_DOCUMENT = re.compile(
    r"^\s*(source_policy_documents|override_policy_documents|source_json|override_json)\s*=",
    re.MULTILINE,
)
TEMPLATE_MARKER = re.compile(r"[$%]\{")


def _unconditioned_kms_overreach(action):
    """True when an action outside the kms:ViaService statement reaches KMS
    beyond the literal kms:Decrypt. IAM matches action names case-insensitively
    and expands wildcards in both halves, so `KMS:generatedatakey`, `kms:Gen*`
    and `km*:CreateGrant` all count; only kms:Decrypt itself is exempt."""
    service, _, name = action.lower().partition(":")
    if not fnmatch.fnmatchcase("kms", service):
        return False
    return service != "kms" or name != "decrypt"


def _statement_conditions(statement):
    found = []
    for _, condition in blocks(statement, CONDITION):
        found.append(
            (
                literal_scalar(condition, "test"),
                literal_scalar(condition, "variable"),
                literal_string_list(condition, "values"),
            )
        )
    return found


def _unverifiable_statement(statement):
    """Why a statement cannot be read literally, or None."""
    if NEGATED_FIELD.search(statement):
        return (
            "a statement uses `not_actions` or `not_resources`; this document is "
            "pinned by positive lists only, so the guard refuses it"
        )
    effect = literal_scalar(statement, "effect")
    actions = literal_string_list(statement, "actions")
    if effect is NON_LITERAL or actions is NON_LITERAL:
        return "CANNOT VERIFY — a statement has a non-literal `effect` or `actions`"
    templated = [v for v in [effect or "", *(actions or [])] if TEMPLATE_MARKER.search(v)]
    if templated:
        return f"CANNOT VERIFY — a statement interpolates its `effect` or `actions`: {templated}"
    return None


def _logs_grant_shape_problems(prefix, actions, statement, conditions):
    problems = []
    if actions != EXECUTION_LOGS_ACTIONS:
        problems.append(
            f"{prefix}: the kms:ViaService statement grants {sorted(actions)}; the "
            f"documented caller set is exactly {sorted(EXECUTION_LOGS_ACTIONS)}"
        )
    resources = raw_list(statement, "resources")
    if resources is None or not KEY_ARN_ONLY.match(resources):
        problems.append(
            f"{prefix}: the kms:ViaService statement's resources must be the one "
            f"platform key (aws_kms_key.<key>.arn), not `{(resources or '').strip()}`"
        )
    if len(conditions) != 1:
        problems.append(
            f"{prefix}: the kms:ViaService statement must carry exactly one condition, "
            f"found {len(conditions)}"
        )
    test, _, values = next(c for c in conditions if c[1] == "kms:ViaService")
    if test != "StringEquals":
        problems.append(
            f"{prefix}: kms:ViaService must be tested with StringEquals, not {test!r}"
        )
    if values is NON_LITERAL or not values or len(values) != 1 or not LOGS_VIA_SERVICE.match(values[0]):
        problems.append(
            f"{prefix}: kms:ViaService must be exactly one value, "
            '"logs.${data.aws_region.<name>.name}.amazonaws.com" (the module\'s Region, '
            "never hardcoded, no other service), not "
            f"{values if values is not NON_LITERAL else 'a non-literal'}"
        )
    return problems


def execution_role_log_kms_problems(text):
    """The execution role's kms:ViaService-scoped grant for encrypted logs.

    Comments are stripped first: a commented-out condition is no condition."""
    text = tf_source.strip_comments(text)
    documents = {name: body for (name,), body in blocks(text, POLICY_DOCUMENT)}
    prefix = f"data.aws_iam_policy_document.{EXECUTION_LOGS_DOCUMENT}"
    body = documents.get(EXECUTION_LOGS_DOCUMENT)
    if body is None:
        return [
            f"{prefix} is not declared in this module; it carries the execution "
            "role's KMS grant for the CMK-encrypted log groups (AWS #83)"
        ]
    problems, scoped = [], []
    composed = COMPOSED_DOCUMENT.search(body)
    if composed:
        problems.append(
            f"{prefix}: CANNOT VERIFY — `{composed.group(1)}` merges statements this "
            "guard cannot read; the document must be written out inline"
        )
    for _, statement in blocks(body, STATEMENT):
        unverifiable = _unverifiable_statement(statement)
        if unverifiable:
            problems.append(f"{prefix}: {unverifiable}")
            continue
        if (literal_scalar(statement, "effect") or "Allow").lower() != "allow":
            continue
        actions = set(literal_string_list(statement, "actions") or [])
        conditions = _statement_conditions(statement)
        if any(c[1] == "kms:ViaService" for c in conditions):
            scoped.append((actions, statement, conditions))
            continue
        wide = sorted(a for a in actions if _unconditioned_kms_overreach(a))
        if wide:
            problems.append(
                f"{prefix}: {', '.join(wide)} granted without the kms:ViaService "
                "condition; the only unconditioned KMS action allowed is kms:Decrypt"
            )
    if len(scoped) != 1:
        problems.append(
            f"{prefix}: expected exactly one Allow statement conditioned on "
            f"kms:ViaService (the encrypted-log-group grant, AWS #83), found {len(scoped)}"
        )
        return problems
    return problems + _logs_grant_shape_problems(prefix, *scoped[0])


class RuntimeSecretScopeTests(unittest.TestCase):
    def test_both_ecs_roles_allow_only_their_runtime_secret_names(self):
        runtime = (MODULES / "runtime" / "main.tf").read_text(encoding="utf-8")
        runtime_names = {
            name: expression(body, "name")
            for (kind, name), body in blocks(runtime, RESOURCE)
            if kind == SM_RESOURCE_TYPE
        }
        # Operator-only origin proof and agent-only registry credentials must
        # not enter the application's list of names.
        app_secret_ids = ("api_token", "database_url", "entra_client_secret", "nextauth_secret")
        # The BYO keyring exists in every mode (so leaving byo-api never
        # deletes it) but is granted to both tiers only in byo-api (AWS #231).
        byo_keyring_ids = ("byo_key_encryption_key", "byo_key_encryption_keys_previous")
        # The cloud credential keyring is web-only (AWS #231, core #346): it is
        # a separate list so the api's roles can be built without it.
        cloud_keyring_ids = ("credential_encryption_key", "credential_encryption_keys_previous")
        for name in (*app_secret_ids, *byo_keyring_ids, *cloud_keyring_ids, "dockerhub"):
            leaf = "dockerhub-credentials" if name == "dockerhub" else name.replace("_", "-")
            self.assertEqual(runtime_names[name], f'"${{var.name_prefix}}/{leaf}"')

        identity = MODULES / "identity"
        locals_source = (identity / "locals.tf").read_text(encoding="utf-8")
        names = re.search(r"(?s)\bapp_secret_names\s*=\s*\[(.*?)\]", locals_source)
        self.assertIsNotNone(names, "expected an explicit application secret allowlist")
        self.assertCountEqual(
            re.findall(r'"([^"]+)"', names.group(1)),
            [name.replace("_", "-") for name in app_secret_ids],
        )
        byo = re.search(r"(?s)\bbyo_keyring_secret_names\s*=\s*\[(.*?)\]", locals_source)
        self.assertIsNotNone(byo, "expected an explicit BYO keyring secret list")
        self.assertCountEqual(
            re.findall(r'"([^"]+)"', byo.group(1)),
            [name.replace("_", "-") for name in byo_keyring_ids],
        )
        cloud = re.search(r"(?s)\bcloud_keyring_secret_names\s*=\s*\[(.*?)\]", locals_source)
        self.assertIsNotNone(cloud, "expected an explicit cloud keyring secret list")
        self.assertCountEqual(
            re.findall(r'"([^"]+)"', cloud.group(1)),
            [name.replace("_", "-") for name in cloud_keyring_ids],
        )
        self.assertEqual(
            expression(locals_source, "cloud_keyring_secret_arns"),
            '[for name in local.cloud_keyring_secret_names : "${local.runtime_arn_prefix}${name}-??????"]',
        )
        tiers = re.search(r"(?s)\becs_secret_arns\s*=\s*\{(.*?)\}", locals_source)
        self.assertIsNotNone(tiers, "expected per-tier secret scopes")
        self.assertEqual(
            {k: v.strip() for k, v in re.findall(r"(?m)^\s*(\w+)\s*=\s*(.+)$", tiers.group(1))},
            {
                "web": "concat(local.app_secret_arns, local.cloud_keyring_secret_arns, local.byo_keyring_secret_arns)",
                "api": "concat(local.app_secret_arns, var.byo_keyring_enabled ? local.byo_keyring_secret_arns : [])",
            },
        )
        self.assertEqual(
            expression(locals_source, "runtime_arn_prefix"),
            '"arn:${data.aws_partition.current.partition}:secretsmanager:${data.aws_region.current.name}:'
            '${data.aws_caller_identity.current.account_id}:secret:${var.name_prefix}/"',
        )
        self.assertEqual(
            expression(locals_source, "app_secret_arns"),
            '[for name in local.app_secret_names : "${local.runtime_arn_prefix}${name}-??????"]',
        )
        self.assertEqual(
            expression(locals_source, "byo_keyring_secret_arns"),
            '[for name in local.byo_keyring_secret_names : "${local.runtime_arn_prefix}${name}-??????"]',
        )
        self.assertEqual(
            expression(locals_source, "dockerhub_pull_secret_arn"),
            '"${local.runtime_arn_prefix}dockerhub-credentials-??????"',
        )
        main = (identity / "main.tf").read_text(encoding="utf-8")
        policies = {name: body for (name,), body in blocks(main, POLICY_DOCUMENT)}
        expected = (
            ("ecs_task_app", "each.value"),
            ("ecs_task_execution_secrets", "concat(each.value, [local.dockerhub_pull_secret_arn])"),
        )
        for policy, scope in expected:
            with self.subTest(policy=policy):
                secrets_access = [
                    expression(s, "resources")
                    for _, s in blocks(policies[policy], STATEMENT)
                    if any(a.startswith(("secretsmanager:", "*")) for a in literal_string_list(s, "actions"))
                ]
                self.assertEqual(secrets_access, [scope])


def deploy_policy_kms_problems(text):
    """The deploy role must keep KMS write access.

    Its policy is built with `jsonencode`, which this guard does not parse, so
    the action is located by text — but not by a bare substring search, which
    would be satisfied by the action sitting in a Deny statement or behind a
    comment. Comments are stripped, and the action must appear in an `Action`
    list that is not inside a statement with `Effect = "Deny"` or a
    `NotAction`."""
    for (resource_type, name), body in blocks(text, RESOURCE):
        if resource_type != "aws_iam_policy" or name != DEPLOY_POLICY_RESOURCE:
            continue
        code = re.sub(r"(?m)#[^\n]*", "", body)
        needle = f'"{DEPLOY_POLICY_KMS_ACTION}"'
        if needle not in code:
            return [
                f'aws_iam_policy.{name}: no "{DEPLOY_POLICY_KMS_ACTION}" action. '
                "Terraform creates and updates the CMK-encrypted secrets as this role, "
                "and every one of those calls needs GenerateDataKey and Decrypt on the "
                "key."
            ]
        # Each `{ ... }` statement object that mentions the action must be an
        # Allow on Action, not a Deny and not a NotAction.
        for statement in re.findall(r"\{[^{}]*\}", code, re.DOTALL):
            if needle not in statement:
                continue
            if re.search(r'Effect\s*=\s*"Deny"', statement):
                return [
                    f'aws_iam_policy.{name}: "{DEPLOY_POLICY_KMS_ACTION}" appears only '
                    "inside a Deny statement"
                ]
            if "NotAction" in statement and "Action =" not in statement.replace(
                "NotAction", ""
            ):
                return [
                    f'aws_iam_policy.{name}: "{DEPLOY_POLICY_KMS_ACTION}" appears in a '
                    "NotAction, which grants nothing"
                ]
            return []
        return [
            f'aws_iam_policy.{name}: CANNOT VERIFY — "{DEPLOY_POLICY_KMS_ACTION}" is '
            "present but this guard could not find the statement object it belongs to"
        ]
    return [
        f"aws_iam_policy.{DEPLOY_POLICY_RESOURCE} is not declared in this module; the "
        "guard cannot confirm the deploy role's KMS access"
    ]


# ─── Test fixtures ───────────────────────────────────────────────────────────

KEY = 'resource "aws_kms_key" "this" {\n  policy = data.aws_iam_policy_document.kms_key.json\n}\n'


def document(statements):
    return 'data "aws_iam_policy_document" "kms_key" {\n' + statements + "}\n"


def statement(actions, identifiers, principal_type="Service", effect=None):
    body = "  statement {\n"
    if effect is not None:
        body += f'    effect = "{effect}"\n'
    body += f"    actions = {actions}\n"
    body += "    principals {\n"
    body += f'      type        = "{principal_type}"\n'
    body += f"      identifiers = {identifiers}\n"
    body += "    }\n"
    body += "  }\n"
    return body


LOGS_STATEMENT = statement(
    '["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]',
    '["logs.${data.aws_region.current.name}.amazonaws.com"]',
)
CLOUDWATCH_STATEMENT = statement(
    '["kms:GenerateDataKey*", "kms:Decrypt"]',
    '["cloudwatch.amazonaws.com"]',
)
GOOD_POLICY = KEY + document(LOGS_STATEMENT + CLOUDWATCH_STATEMENT)

# Expected messages, spelled out here rather than reusing the production
# strings, so a change to either side is visible.
NO_POLICY = "no key policy is attached (AWS applies the default: account root only)"
NO_ALLOW_LOGS = (
    "no Allow statement for a principal matching logs.<region>.amazonaws.com"
)
NO_ALLOW_CLOUDWATCH = (
    "no Allow statement for a principal matching cloudwatch.amazonaws.com"
)
DENY_LOGS = (
    "logs.<region>.amazonaws.com is contradicted by a Deny statement"
    " (logs.INTERPOLATED.amazonaws.com)"
)
DENY_CLOUDWATCH = (
    "cloudwatch.amazonaws.com is contradicted by a Deny statement"
    " (cloudwatch.amazonaws.com)"
)
LOGS_MISSING_ACTIONS = (
    "logs.<region>.amazonaws.com is missing"
    " kms:Describe*, kms:GenerateDataKey*, kms:ReEncrypt*"
)


class KmsKeyPolicyGuardTests(unittest.TestCase):
    # ─── the repository itself ───────────────────────────────────────────────

    def test_the_external_cmk_consumer_inventory_is_unchanged(self):
        # The guard cannot verify a key supplied through a variable, so every
        # consumer of one is pinned here: a new or renamed consumer fails this
        # test and has to be confirmed against the supplying key's policy.
        found = {
            (module, resource_type, name)
            for module in module_names()
            for resource_type, name, value in cmk_consumers(module_source(module))
            if not KEY_REFERENCE.search(value)
        }
        self.assertEqual(found, EXTERNAL_CMK_CONSUMERS)

    def test_every_module_declaring_a_cmk_grants_the_required_service_principals(self):
        declaring = [
            module
            for module in module_names()
            if declares_kms_key(module_source(module))
        ]
        self.assertTrue(declaring, "no module declares an aws_kms_key")
        for module in declaring:
            with self.subTest(module=module):
                self.assertEqual(key_policy_problems(module_source(module)), [])

    # ─── accepted forms ──────────────────────────────────────────────────────

    def test_guard_accepts_the_inline_policy_form(self):
        self.assertEqual(key_policy_problems(GOOD_POLICY), [])

    def test_guard_accepts_the_separate_key_policy_resource_form(self):
        source = (
            'resource "aws_kms_key" "this" {\n  description = "x"\n}\n'
            'resource "aws_kms_key_policy" "this" {\n'
            "  key_id = aws_kms_key.this.id\n"
            "  policy = data.aws_iam_policy_document.kms_key.json\n"
            "}\n"
        ) + document(LOGS_STATEMENT + CLOUDWATCH_STATEMENT)
        self.assertEqual(key_policy_problems(source), [])

    # ─── missing or wrong grants ─────────────────────────────────────────────

    def test_guard_fails_a_key_with_no_policy(self):
        self.assertEqual(
            key_policy_problems(
                'resource "aws_kms_key" "this" {\n  description = "x"\n}\n'
            ),
            [f"aws_kms_key.this: {NO_POLICY}"],
        )

    def test_guard_fails_a_policy_without_the_service_principals(self):
        source = KEY + document(
            statement(
                '["kms:*"]', '["arn:aws:iam::111122223333:root"]', principal_type="AWS"
            )
        )
        self.assertEqual(
            key_policy_problems(source),
            [
                f"aws_kms_key.this: {NO_ALLOW_LOGS}",
                f"aws_kms_key.this: {NO_ALLOW_CLOUDWATCH}",
            ],
        )

    def test_guard_fails_a_logs_grant_missing_an_action(self):
        source = KEY + document(
            statement(
                '["kms:Encrypt", "kms:Decrypt"]',
                '["logs.${data.aws_region.current.name}.amazonaws.com"]',
            )
            + CLOUDWATCH_STATEMENT
        )
        self.assertEqual(
            key_policy_problems(source),
            [f"aws_kms_key.this: {LOGS_MISSING_ACTIONS}"],
        )

    def test_guard_fails_service_statements_written_as_deny(self):
        source = KEY + document(
            statement(
                '["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",'
                ' "kms:Describe*"]',
                '["logs.${data.aws_region.current.name}.amazonaws.com"]',
                effect="Deny",
            )
            + statement(
                '["kms:GenerateDataKey*", "kms:Decrypt"]',
                '["cloudwatch.amazonaws.com"]',
                effect="Deny",
            )
        )
        self.assertEqual(
            key_policy_problems(source),
            [
                f"aws_kms_key.this: {DENY_LOGS}",
                f"aws_kms_key.this: {NO_ALLOW_LOGS}",
                f"aws_kms_key.this: {DENY_CLOUDWATCH}",
                f"aws_kms_key.this: {NO_ALLOW_CLOUDWATCH}",
            ],
        )

    def test_guard_fails_a_second_key_in_the_module_with_no_policy(self):
        source = (
            GOOD_POLICY + 'resource "aws_kms_key" "other" {\n  description = "x"\n}\n'
        )
        self.assertEqual(
            key_policy_problems(source),
            [f"aws_kms_key.other: {NO_POLICY}"],
        )

    def test_guard_fails_a_key_policy_attached_to_a_different_key(self):
        source = (
            'resource "aws_kms_key" "this" {\n  description = "x"\n}\n'
            'resource "aws_kms_key" "other" {\n  description = "x"\n}\n'
            'resource "aws_kms_key_policy" "misdirected" {\n'
            "  key_id = aws_kms_key.other.id\n"
            "  policy = data.aws_iam_policy_document.kms_key.json\n"
            "}\n"
        ) + document(LOGS_STATEMENT + CLOUDWATCH_STATEMENT)
        self.assertEqual(
            key_policy_problems(source),
            [f"aws_kms_key.this: {NO_POLICY}"],
        )

    def test_guard_fails_a_key_policy_whose_key_id_names_no_key(self):
        source = (
            KEY + 'resource "aws_kms_key_policy" "stray" {\n'
            "  key_id = var.some_other_key_id\n"
            "  policy = data.aws_iam_policy_document.kms_key.json\n"
            "}\n" + document(LOGS_STATEMENT + CLOUDWATCH_STATEMENT)
        )
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("CANNOT VERIFY which key it applies to", problems[0])

    def test_guard_fails_a_hardcoded_region_in_the_logs_principal(self):
        source = KEY + document(
            statement(
                '["kms:Encrypt", "kms:Decrypt", "kms:ReEncrypt*", "kms:GenerateDataKey*",'
                ' "kms:Describe*"]',
                '["logs.ap-south-1.amazonaws.com"]',
            )
            + CLOUDWATCH_STATEMENT
        )
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("hardcodes a Region", problems[0])

    def test_guard_fails_both_an_inline_policy_and_a_key_policy_resource(self):
        source = (
            KEY + 'resource "aws_kms_key_policy" "this" {\n'
            "  key_id = aws_kms_key.this.id\n"
            "  policy = data.aws_iam_policy_document.kms_key.json\n"
            "}\n" + document(LOGS_STATEMENT + CLOUDWATCH_STATEMENT)
        )
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("attached more than once", problems[0])

    # ─── forms the guard cannot read: loud failure, never a silent pass ──────

    def test_guard_cannot_verify_a_jsonencode_policy(self):
        source = (
            'resource "aws_kms_key" "this" {\n'
            '  policy = jsonencode({ Version = "2012-10-17", Statement = [] })\n'
            "}\n"
        )
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("CANNOT VERIFY", problems[0])
        self.assertNotIn("no key policy is attached", problems[0])

    def test_guard_cannot_verify_a_policy_supplied_by_a_variable(self):
        source = 'resource "aws_kms_key" "this" {\n  policy = var.kms_policy_json\n}\n'
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("CANNOT VERIFY", problems[0])
        self.assertNotIn("no key policy is attached", problems[0])

    def test_guard_cannot_verify_a_non_literal_actions_list(self):
        source = KEY + document(
            statement(
                "local.logs_actions",
                '["logs.${data.aws_region.current.name}.amazonaws.com"]',
            )
            + CLOUDWATCH_STATEMENT
        )
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("CANNOT VERIFY", problems[0])
        self.assertIn("`actions` is not a literal list of strings", problems[0])

    def test_guard_cannot_verify_a_non_literal_identifiers_list(self):
        source = KEY + document(
            statement('["kms:Decrypt"]', "local.logs_principals") + CLOUDWATCH_STATEMENT
        )
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("`identifiers` is not a literal list of strings", problems[0])

    def test_guard_cannot_verify_a_missing_policy_document(self):
        source = KEY
        problems = key_policy_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("which is not declared in this module", problems[0])

    # ─── documented limit: a module that declares no key is not checked ──────

    # ─── ARCH-05: the repository itself ──────────────────────────────────────

    def test_every_secret_in_the_tree_asks_for_a_customer_managed_key(self):
        # The whole of infra/terraform, not just modules/: a secret declared
        # straight in an environment root would otherwise never be read, while
        # the comment in modules/runtime tells the next engineer it would be.
        paths = [
            path
            for path in tf_source.terraform_files(TERRAFORM_DIR)
            if ".terraform" not in path.parts
        ]
        self.assertTrue(paths, f"no .tf files found under {TERRAFORM_DIR}")
        seen = 0
        for path in paths:
            source = path.read_text(encoding="utf-8")
            seen += sum(
                1
                for (resource_type, _), _ in blocks(source, RESOURCE)
                if resource_type in CMK_REQUIRED_TYPES
            )
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(cmk_required_problems(source), [])
        # A rename or a move would otherwise let this pass on an empty tree.
        self.assertEqual(seen, 10, "expected ten Secrets Manager secret blocks")

    def test_the_key_policy_lets_iam_grant_on_the_key(self):
        declaring = [
            module for module in module_names() if declares_kms_key(module_source(module))
        ]
        self.assertTrue(declaring, "no module declares an aws_kms_key")
        for module in declaring:
            with self.subTest(module=module):
                self.assertEqual(iam_delegation_problems(module_source(module)), [])

    def test_the_secret_readers_hold_their_kms_actions_on_the_key(self):
        source = module_source("identity")
        self.assertEqual(cmk_iam_grant_problems(source), [])

    def test_the_deploy_role_keeps_kms_write_access(self):
        self.assertEqual(deploy_policy_kms_problems(module_source("identity")), [])

    def test_the_execution_role_can_write_cmk_encrypted_logs(self):
        """AWS #83: the awslogs driver's caller grant, ViaService-scoped."""
        self.assertEqual(execution_role_log_kms_problems(module_source("identity")), [])

    def test_a_module_that_only_consumes_an_external_cmk_is_out_of_scope(self):
        # The most realistic regression shape — a log group encrypted with a CMK
        # the module does not declare. The guard has nothing to read here; the
        # inventory tripwire above is what makes it visible.
        source = (
            'resource "aws_cloudwatch_log_group" "api" {\n'
            "  kms_key_id = var.kms_key_arn\n"
            "}\n"
        )
        self.assertFalse(declares_kms_key(source))
        self.assertEqual(key_policy_problems(source), [])
        self.assertEqual(
            cmk_consumers(source),
            [("aws_cloudwatch_log_group", "api", "var.kms_key_arn")],
        )


ROOT_STATEMENT = statement(
    '["kms:*"]',
    '["arn:${data.aws_partition.current.partition}:iam::'
    '${data.aws_caller_identity.current.account_id}:root"]',
    principal_type="AWS",
)


def secret(body):
    return 'resource "aws_secretsmanager_secret" "database_url" {\n' + body + "}\n"


def grant_document(name, actions, resources='[aws_kms_key.this.arn]', effect=None):
    body = f'data "aws_iam_policy_document" "{name}" {{\n  statement {{\n'
    if effect is not None:
        body += f'    effect = "{effect}"\n'
    body += f"    actions   = {actions}\n"
    body += f"    resources = {resources}\n"
    body += "  }\n}\n"
    return body


GOOD_GRANTS = grant_document(
    "ecs_task_execution_secrets", '["kms:Decrypt"]'
) + grant_document("ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]')


# ── Negative self-tests: secrets must ask for the customer-managed key ───────
class SecretEncryptionGuardTests(unittest.TestCase):
    def test_catches_the_original_defect(self):
        # The tree exactly as it was before ARCH-05: a secret with no key at
        # all, which AWS silently encrypts with aws/secretsmanager.
        problems = cmk_required_problems(
            secret('  name = "p/database-url"\n  recovery_window_in_days = 0\n')
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("no kms_key_id", problems[0])

    def test_catches_an_explicit_null(self):
        problems = cmk_required_problems(secret("  kms_key_id = null\n"))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("fallback to the AWS-managed key", problems[0])

    def test_catches_an_empty_string(self):
        problems = cmk_required_problems(secret('  kms_key_id = ""\n'))
        self.assertEqual(len(problems), 1, problems)

    def test_catches_an_aws_managed_alias_named_on_purpose(self):
        # The variable validation in modules/runtime rejects an alias ARN, but
        # a module could hardcode the alias NAME and never touch that variable.
        for value in (
            '"alias/aws/secretsmanager"',
            '"arn:aws:kms:us-east-1:111122223333:alias/aws/secretsmanager"',
        ):
            with self.subTest(value=value):
                problems = cmk_required_problems(secret(f"  kms_key_id = {value}\n"))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("AWS-managed key alias", problems[0])

    def test_a_customer_managed_alias_is_not_a_finding(self):
        # Only alias/aws/* is AWS-managed; a customer alias is a real CMK.
        self.assertEqual(
            cmk_required_problems(secret('  kms_key_id = "alias/cna-dev-use1-key"\n')),
            [],
        )

    def test_accepts_a_variable(self):
        self.assertEqual(
            cmk_required_problems(secret("  kms_key_id = var.kms_key_arn\n")), []
        )

    def test_accepts_a_direct_key_reference(self):
        self.assertEqual(
            cmk_required_problems(secret("  kms_key_id = aws_kms_key.this.arn\n")), []
        )

    def test_alignment_does_not_hide_the_attribute(self):
        self.assertEqual(
            cmk_required_problems(secret("\tkms_key_id   =    var.kms_key_arn\n")), []
        )

    def test_a_commented_out_key_does_not_satisfy_the_guard(self):
        problems = cmk_required_problems(
            secret('  # kms_key_id = var.kms_key_arn\n  name = "p/x"\n')
        )
        self.assertEqual(len(problems), 1, problems)

    def test_a_log_group_is_not_in_scope_of_this_half(self):
        # Log groups may legitimately use a service key (the us-east-1 WAF group
        # does), so only CMK_REQUIRED_TYPES are denied by absence.
        source = 'resource "aws_cloudwatch_log_group" "waf" {\n  name = "x"\n}\n'
        self.assertEqual(cmk_required_problems(source), [])

    def test_every_secret_in_a_module_is_checked_not_just_the_first(self):
        source = secret("  kms_key_id = var.kms_key_arn\n") + (
            'resource "aws_secretsmanager_secret" "api_token" {\n  name = "p/t"\n}\n'
        )
        problems = cmk_required_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("api_token", problems[0])


# ── Negative self-tests: the account-root delegation statement ───────────────
class IamDelegationGuardTests(unittest.TestCase):
    def test_accepts_the_real_shape(self):
        source = KEY + document(ROOT_STATEMENT + LOGS_STATEMENT + CLOUDWATCH_STATEMENT)
        self.assertEqual(iam_delegation_problems(source), [])

    def test_catches_a_policy_with_no_root_statement(self):
        # This is the state that would break every secret read while leaving
        # the IAM policies on the roles looking perfectly correct.
        source = KEY + document(LOGS_STATEMENT + CLOUDWATCH_STATEMENT)
        problems = iam_delegation_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("no Allow statement for a principal matching", problems[0])

    def test_catches_a_root_statement_narrowed_below_kms_star(self):
        source = KEY + document(
            statement(
                '["kms:Describe*"]',
                '["arn:${data.aws_partition.current.partition}:iam::'
                '${data.aws_caller_identity.current.account_id}:root"]',
                principal_type="AWS",
            )
        )
        problems = iam_delegation_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("missing kms:*", problems[0])

    def test_catches_a_root_statement_written_as_deny(self):
        source = KEY + document(
            statement(
                '["kms:*"]',
                '["arn:${data.aws_partition.current.partition}:iam::'
                '${data.aws_caller_identity.current.account_id}:root"]',
                principal_type="AWS",
                effect="Deny",
            )
        )
        self.assertTrue(iam_delegation_problems(source))

    def test_a_service_principal_does_not_satisfy_the_root_requirement(self):
        source = KEY + document(
            statement('["kms:*"]', '["secretsmanager.amazonaws.com"]')
        )
        self.assertTrue(iam_delegation_problems(source))


# ── Negative self-tests: the IAM grants that use the key ─────────────────────
class CmkIamGrantGuardTests(unittest.TestCase):
    def test_accepts_the_real_shape(self):
        self.assertEqual(cmk_iam_grant_problems(GOOD_GRANTS), [])

    def test_catches_a_dropped_execution_role_decrypt(self):
        source = grant_document(
            "ecs_task_execution_secrets", '["secretsmanager:GetSecretValue"]'
        ) + grant_document("ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]')
        problems = cmk_iam_grant_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("ecs_task_execution_secrets", problems[0])
        self.assertIn("kms:Decrypt", problems[0])

    def test_catches_a_dropped_task_role_generate_data_key(self):
        source = grant_document(
            "ecs_task_execution_secrets", '["kms:Decrypt"]'
        ) + grant_document("ecs_task_app", '["kms:Decrypt"]')
        problems = cmk_iam_grant_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("kms:GenerateDataKey", problems[0])

    def test_a_grant_on_star_does_not_count_as_a_grant_on_the_key(self):
        # A wildcard resource would pass any search for the action string, so
        # the statement has to name the key resource.
        source = grant_document(
            "ecs_task_execution_secrets", '["kms:Decrypt"]', resources='["*"]'
        ) + grant_document("ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]')
        self.assertTrue(cmk_iam_grant_problems(source))

    def test_a_deny_statement_is_not_read_as_a_grant(self):
        source = grant_document(
            "ecs_task_execution_secrets", '["kms:Decrypt"]', effect="Deny"
        ) + grant_document("ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]')
        self.assertTrue(cmk_iam_grant_problems(source))

    def test_a_renamed_or_missing_document_is_a_finding(self):
        problems = cmk_iam_grant_problems(
            grant_document("ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]')
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("is not declared in this module", problems[0])

    def test_a_non_literal_actions_list_is_reported_not_waved_through(self):
        source = grant_document(
            "ecs_task_execution_secrets", "local.kms_actions"
        ) + grant_document("ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]')
        problems = cmk_iam_grant_problems(source)
        self.assertTrue(any("CANNOT VERIFY" in problem for problem in problems))

    def test_actions_may_be_spread_over_more_than_one_statement(self):
        source = grant_document(
            "ecs_task_execution_secrets", '["kms:Decrypt"]'
        ) + (
            'data "aws_iam_policy_document" "ecs_task_app" {\n'
            "  statement {\n"
            '    actions   = ["kms:Decrypt"]\n'
            "    resources = [aws_kms_key.this.arn]\n"
            "  }\n"
            "  statement {\n"
            '    actions   = ["kms:GenerateDataKey"]\n'
            "    resources = [aws_kms_key.this.arn]\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(cmk_iam_grant_problems(source), [])

    def test_a_conditioned_decrypt_does_not_stand_in_for_the_unconditioned_grant(self):
        # PR #192 review: the #83 logs grant lists kms:Decrypt, but only via
        # CloudWatch Logs; it must not satisfy DecryptWithCmk's requirement.
        source = logs_grant_document().replace(
            "  statement {\n"
            '    actions   = ["kms:Decrypt"]\n'
            "    resources = [aws_kms_key.this.arn]\n"
            "  }\n",
            "",
            1,
        ) + grant_document("ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]')
        problems = cmk_iam_grant_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("ecs_task_execution_secrets", problems[0])
        self.assertIn("kms:Decrypt", problems[0])

    def test_the_real_logs_grant_alongside_decrypt_is_accepted(self):
        source = logs_grant_document() + grant_document(
            "ecs_task_app", '["kms:Decrypt", "kms:GenerateDataKey"]'
        )
        self.assertEqual(cmk_iam_grant_problems(source), [])


# ── Negative self-tests: the execution role's encrypted-logs grant (#83) ─────
def logs_grant_document(
    actions='["kms:Encrypt", "kms:ReEncrypt*", "kms:Decrypt", "kms:GenerateDataKey*", "kms:Describe*"]',
    resources="[aws_kms_key.this.arn]",
    condition=(
        "    condition {\n"
        '      test     = "StringEquals"\n'
        '      variable = "kms:ViaService"\n'
        '      values   = ["logs.${data.aws_region.current.name}.amazonaws.com"]\n'
        "    }\n"
    ),
    extra="",
):
    return (
        'data "aws_iam_policy_document" "ecs_task_execution_secrets" {\n'
        "  statement {\n"
        '    actions   = ["kms:Decrypt"]\n'
        "    resources = [aws_kms_key.this.arn]\n"
        "  }\n"
        "  statement {\n"
        f"    actions   = {actions}\n"
        f"    resources = {resources}\n"
        f"{condition}"
        "  }\n"
        f"{extra}"
        "}\n"
    )


class ExecutionRoleLogsGrantGuardTests(unittest.TestCase):
    def test_accepts_the_real_shape(self):
        self.assertEqual(execution_role_log_kms_problems(logs_grant_document()), [])

    def test_catches_the_original_defect_no_logs_grant(self):
        source = grant_document("ecs_task_execution_secrets", '["kms:Decrypt"]')
        problems = execution_role_log_kms_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("found 0", problems[0])

    def test_catches_a_grant_on_star(self):
        problems = execution_role_log_kms_problems(logs_grant_document(resources='["*"]'))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("one platform key", problems[0])

    def test_catches_a_missing_action(self):
        problems = execution_role_log_kms_problems(
            logs_grant_document(actions='["kms:Decrypt", "kms:GenerateDataKey*"]')
        )
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("documented caller set", problems[0])

    def test_catches_an_extra_action(self):
        problems = execution_role_log_kms_problems(
            logs_grant_document(
                actions='["kms:Encrypt", "kms:ReEncrypt*", "kms:Decrypt", '
                '"kms:GenerateDataKey*", "kms:Describe*", "kms:CreateGrant"]'
            )
        )
        self.assertEqual(len(problems), 1, problems)

    def test_catches_the_condition_being_dropped(self):
        # Unconditioned, Encrypt/GenerateDataKey* are usable through any service.
        problems = execution_role_log_kms_problems(logs_grant_document(condition=""))
        self.assertTrue(any("without the kms:ViaService" in p for p in problems), problems)
        self.assertTrue(any("found 0" in p for p in problems), problems)

    def test_catches_a_hardcoded_region(self):
        condition = (
            "    condition {\n"
            '      test     = "StringEquals"\n'
            '      variable = "kms:ViaService"\n'
            '      values   = ["logs.us-east-1.amazonaws.com"]\n'
            "    }\n"
        )
        problems = execution_role_log_kms_problems(logs_grant_document(condition=condition))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("never", problems[0])

    def test_catches_a_second_service(self):
        condition = (
            "    condition {\n"
            '      test     = "StringEquals"\n'
            '      variable = "kms:ViaService"\n'
            '      values   = ["logs.${data.aws_region.current.name}.amazonaws.com", '
            '"s3.${data.aws_region.current.name}.amazonaws.com"]\n'
            "    }\n"
        )
        self.assertTrue(execution_role_log_kms_problems(logs_grant_document(condition=condition)))

    def test_catches_stringlike(self):
        condition = (
            "    condition {\n"
            '      test     = "StringLike"\n'
            '      variable = "kms:ViaService"\n'
            '      values   = ["logs.${data.aws_region.current.name}.amazonaws.com"]\n'
            "    }\n"
        )
        problems = execution_role_log_kms_problems(logs_grant_document(condition=condition))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("StringEquals", problems[0])

    def test_catches_the_actions_leaking_into_an_unconditioned_statement(self):
        extra = (
            "  statement {\n"
            '    actions   = ["kms:GenerateDataKey*"]\n'
            "    resources = [aws_kms_key.this.arn]\n"
            "  }\n"
        )
        problems = execution_role_log_kms_problems(logs_grant_document(extra=extra))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("without the kms:ViaService", problems[0])

    def test_refuses_a_negated_statement(self):
        extra = (
            "  statement {\n"
            '    not_actions = ["kms:ScheduleKeyDeletion"]\n'
            "    resources   = [aws_kms_key.this.arn]\n"
            "  }\n"
        )
        problems = execution_role_log_kms_problems(logs_grant_document(extra=extra))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("not_actions", problems[0])

    def test_unconditioned_actions_are_matched_case_insensitively(self):
        # PR #192 review: IAM action names are case-insensitive.
        for action in ("KMS:GenerateDataKey", "kms:generatedatakeywithoutplaintext", "kms:ENCRYPT"):
            with self.subTest(action=action):
                extra = (
                    "  statement {\n"
                    f'    actions   = ["{action}"]\n'
                    "    resources = [aws_kms_key.this.arn]\n"
                    "  }\n"
                )
                problems = execution_role_log_kms_problems(logs_grant_document(extra=extra))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("without the kms:ViaService", problems[0])

    def test_an_unconditioned_partial_kms_wildcard_is_refused(self):
        # PR #192 review: `kms:Gen*` covers GenerateDataKey* without naming it.
        for action in ("kms:Gen*", "kms:*Encrypt*", "kms:Describe?ey", "km*:Encrypt"):
            with self.subTest(action=action):
                extra = (
                    "  statement {\n"
                    f'    actions   = ["{action}"]\n'
                    "    resources = [aws_kms_key.this.arn]\n"
                    "  }\n"
                )
                problems = execution_role_log_kms_problems(logs_grant_document(extra=extra))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("without the kms:ViaService", problems[0])

    def test_an_unconditioned_non_kms_action_is_not_a_finding(self):
        extra = (
            "  statement {\n"
            '    actions   = ["secretsmanager:GetSecretValue"]\n'
            "    resources = [aws_kms_key.this.arn]\n"
            "  }\n"
        )
        self.assertEqual(execution_role_log_kms_problems(logs_grant_document(extra=extra)), [])

    def test_an_unconditioned_kms_action_outside_the_families_is_refused(self):
        # PR #220 review: CreateGrant delegates key use without the Logs scope.
        for action in ("kms:CreateGrant", "kms:ScheduleKeyDeletion", "km*:Decrypt"):
            with self.subTest(action=action):
                extra = (
                    "  statement {\n"
                    f'    actions   = ["{action}"]\n'
                    "    resources = [aws_kms_key.this.arn]\n"
                    "  }\n"
                )
                problems = execution_role_log_kms_problems(logs_grant_document(extra=extra))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("without the kms:ViaService", problems[0])

    def test_a_commented_out_condition_is_no_condition(self):
        for opening, closing in (("/*\n", "*/\n"), ("", "")):
            with self.subTest(form=opening or "line comments"):
                condition = logs_grant_document.__defaults__[2]
                if opening:
                    commented = opening + condition + closing
                else:
                    commented = "".join("#" + line + "\n" for line in condition.splitlines())
                problems = execution_role_log_kms_problems(
                    logs_grant_document(condition=commented)
                )
                self.assertTrue(any("found 0" in p for p in problems), problems)

    def test_a_commented_out_grant_is_no_grant(self):
        source = logs_grant_document()
        start = source.index('  statement {\n    actions   = ["kms:Encrypt"')
        end = source.index("\n  }\n", start) + len("\n  }\n")
        source = source[:start] + "/*\n" + source[start:end] + "*/\n" + source[end:]
        problems = execution_role_log_kms_problems(source)
        self.assertTrue(any("found 0" in p for p in problems), problems)

    def test_a_composed_document_is_refused(self):
        for field in ("source_policy_documents", "override_policy_documents"):
            with self.subTest(field=field):
                extra = f"  {field} = [data.aws_iam_policy_document.ecs_task_app.json]\n"
                problems = execution_role_log_kms_problems(logs_grant_document(extra=extra))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn(field, problems[0])

    def test_an_interpolated_action_or_effect_is_unverifiable(self):
        for line in (
            '    actions   = ["${local.kms_action}"]\n',
            '    effect    = "${local.effect}"\n    actions   = ["kms:Decrypt"]\n',
        ):
            with self.subTest(line=line):
                extra = (
                    "  statement {\n"
                    f"{line}"
                    "    resources = [aws_kms_key.this.arn]\n"
                    "  }\n"
                )
                problems = execution_role_log_kms_problems(logs_grant_document(extra=extra))
                self.assertEqual(len(problems), 1, problems)
                self.assertIn("CANNOT VERIFY", problems[0])

    def test_catches_a_non_region_interpolation(self):
        condition = (
            "    condition {\n"
            '      test     = "StringEquals"\n'
            '      variable = "kms:ViaService"\n'
            '      values   = ["logs.${data.aws_caller_identity.current.account_id}.amazonaws.com"]\n'
            "    }\n"
        )
        problems = execution_role_log_kms_problems(logs_grant_document(condition=condition))
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("the module's Region", problems[0])

    def test_a_deny_statement_is_not_read_as_the_grant(self):
        source = logs_grant_document().replace(
            '    actions   = ["kms:Encrypt"', '    effect    = "Deny"\n    actions   = ["kms:Encrypt"'
        )
        problems = execution_role_log_kms_problems(source)
        self.assertTrue(any("found 0" in p for p in problems), problems)


# ── Negative self-tests: the deploy role's KMS access ────────────────────────
class DeployPolicyGuardTests(unittest.TestCase):
    POLICY = (
        'resource "aws_iam_policy" "deploy_write" {\n'
        "  policy = jsonencode({\n"
        "    Statement = [\n"
        "      {\n"
        "        Action = [\n"
        "%s"
        "        ]\n"
        "      }\n"
        "    ]\n"
        "  })\n"
        "}\n"
    )

    def test_accepts_a_policy_that_keeps_kms(self):
        source = self.POLICY % '          "secretsmanager:*",\n          "kms:*",\n'
        self.assertEqual(deploy_policy_kms_problems(source), [])

    def test_catches_kms_being_dropped(self):
        source = self.POLICY % '          "secretsmanager:*",\n'
        problems = deploy_policy_kms_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("no \"kms:*\" action", problems[0])

    def test_catches_the_action_sitting_in_a_deny_statement(self):
        source = (
            'resource "aws_iam_policy" "deploy_write" {\n'
            "  policy = jsonencode({\n"
            "    Statement = [\n"
            '      { Effect = "Deny", Action = ["kms:*"] }\n'
            "    ]\n"
            "  })\n"
            "}\n"
        )
        problems = deploy_policy_kms_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("inside a Deny statement", problems[0])

    def test_catches_the_action_only_in_a_comment(self):
        source = self.POLICY % '          # "kms:*",\n          "secretsmanager:*",\n'
        problems = deploy_policy_kms_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("no \"kms:*\" action", problems[0])

    def test_catches_the_action_in_a_notaction(self):
        source = (
            'resource "aws_iam_policy" "deploy_write" {\n'
            "  policy = jsonencode({\n"
            "    Statement = [\n"
            '      { Effect = "Allow", NotAction = ["kms:*"] }\n'
            "    ]\n"
            "  })\n"
            "}\n"
        )
        problems = deploy_policy_kms_problems(source)
        self.assertEqual(len(problems), 1, problems)
        self.assertIn("NotAction", problems[0])

    def test_a_missing_policy_resource_is_a_finding(self):
        self.assertTrue(deploy_policy_kms_problems('resource "aws_kms_key" "this" {}\n'))


if __name__ == "__main__":
    unittest.main()
