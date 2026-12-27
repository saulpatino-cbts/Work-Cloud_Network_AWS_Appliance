"""Offline guard on the deploy role's IAM grant; no AWS, no execution.

The GitHub Actions deploy role used to carry `iam:*` on `Resource: "*"` with no
condition, in two places that must agree: the inline bootstrap policy in
`scripts/Initialize-CnaAwsGitHubSecrets.ps1` and the Terraform-managed policy
`aws_iam_policy.deploy_write` in `infra/terraform/modules/identity/main.tf`.
Unconditioned, that grant let the role create a role, attach
`AdministratorAccess` and assume it: self-elevation to account administrator
from any workflow that can assume the deploy role (board issue AWS ARCH-10).

Narrowing a deploy role is a two-sided risk. Too wide and the escalation path
stays open; too narrow and every future `210` run dies with `AccessDenied`, and
nothing in this repository can test against a real account. So this guard is
written to fail on the *shape* that made the grant dangerous, not on a spelling,
and to fail just as hard when the two copies drift apart:

  1. No statement anywhere in either policy grants a wildcard `iam:` action
     (`iam:*`, `iam:Create*`, a bare `*`).
  2. No `Allow` statement that mentions an `iam:` action uses `Resource: "*"`,
     except the one statement named `IamAccountWideRead`, whose actions must all
     be on a read-only allowlist. `Deny` statements may use `"*"`: a wildcard
     there strengthens the policy.
  3. The role-creating statement carries the permissions-boundary condition:
     `StringEquals` on `iam:PermissionsBoundary`, equal to the boundary ARN
     variable, covering `iam:CreateRole`, `iam:PutRolePolicy` and
     `iam:AttachRolePolicy` at least.
  4. Every action inside that bounded statement is one AWS documents as
     supporting `iam:PermissionsBoundary`. This cuts both ways: putting the
     condition on an action that does not support the key (`iam:TagRole`,
     `iam:UntagRole`) makes the condition unsatisfiable and the call is denied
     outright, which is an outage, not a control.
  5. Every `iam:PassRole` grant carries an `iam:PassedToService` condition, and
     every service it names is one this repository's Terraform actually passes
     a role to.
  6. `iam:CreateServiceLinkedRole` is scoped to the `aws-service-role/` path and
     carries `iam:AWSServiceName`.
  7. The two Deny statements AWS's own delegation example pairs with a boundary
     are present: no editing the boundary policy, no removing a boundary.
  8. Every `aws_iam_role` in the Terraform sets `permissions_boundary`. Without
     this the conditioned `iam:CreateRole` grant denies every apply.
  9. The bootstrap *replaces* rather than skips: `iam create-policy` fails when
     a policy of that name exists, so the script must re-version and re-default
     the boundary, and re-attach it to an already-existing role.
 10. The PowerShell and Terraform copies declare the same policy document: the
     same statement names, and for each one the same Effect, the same actions,
     the same resources and the same condition keys and operators. Every
     statement, not only the ones that mention `iam:`.

Check 10 used to compare the IAM statements alone, and said so. That hole was a
real defect, not a theoretical one: the Terraform copy granted twelve
`servicediscovery:*` actions in `InfraManagement` that the PowerShell copy did
not, `InfraManagement` mentions no `iam:` action, and the comparison skipped it
entirely. On a fresh account the inline bootstrap policy is the deploy role's
only grant until the first `210` apply attaches the managed one, so the apply
died with `AccessDenied` on the Cloud Map namespace while this guard stayed
green (board AWS ARCH-11, issue #129).

Resources are compared after canonicalisation, not textually: the two copies
reach the same ARN by different spellings (`local.artifacts_bucket_arn` against
`arn:${partition}:s3:::${ProjectName}-${Environment}-${RegionShort}-artifacts-*`).
`_canonical_ps` / `_canonical_tf` resolve each reference at its definition,
recursively, and then rewrite the account, partition, region, name-prefix,
state-bucket, lock-table and environment placeholders to one spelling. A
reference the guard cannot resolve is reported, never waved through.

Condition keys, operators and VALUES are all compared. The one pair that used
to be excluded (`DeleteEnvironmentStateBackend`'s `aws:PrincipalTag/Environment`,
an HCL ternary against a PowerShell `if`) went with the statement itself in
AWS #200: the deploy role no longer holds any right to purge the state backend,
which `test_no_allow_statement_can_purge_the_state_backend` keeps true.

Everything is parsed statically from the two files. Where the guard cannot
resolve something (an ARN that comes from a variable), it says so and checks the
variable's own definition rather than passing it silently.

Sources for the condition-key facts, read 2026-12-12:
  AWS Service Authorization Reference, "Actions, resources, and condition keys
  for AWS Identity and Access Management (IAM)"
  https://docs.aws.amazon.com/service-authorization/latest/reference/list_identityandaccessmanagement.html
  IAM User Guide, "IAM and AWS STS condition context keys"
  https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html
  IAM User Guide, "Permissions boundaries for IAM entities"
  https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
"""

import fnmatch
import os
import re
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parents[2]

DEFAULT_SCRIPT = REPO_ROOT / "scripts" / "Initialize-CnaAwsGitHubSecrets.ps1"
DEFAULT_IDENTITY = REPO_ROOT / "infra" / "terraform" / "modules" / "identity" / "main.tf"
DEFAULT_TERRAFORM_DIR = REPO_ROOT / "infra" / "terraform"

SCRIPT = Path(os.environ.get("CNA_DEPLOY_ROLE_SCRIPT") or DEFAULT_SCRIPT)
IDENTITY_TF = Path(os.environ.get("CNA_DEPLOY_ROLE_IDENTITY_TF") or DEFAULT_IDENTITY)
TERRAFORM_DIR = Path(os.environ.get("CNA_DEPLOY_ROLE_TF_DIR") or DEFAULT_TERRAFORM_DIR)

# The statement that is allowed to use Resource "*" while naming iam: actions,
# and the only actions it may hold. AWS gives these three no resource-level ARN:
# they enumerate names, return no policy document and change nothing.
# The deploy grant is split across these two managed policies, both attached to
# the GitHub deploy role. Read as one grant.
TF_POLICY_RESOURCES = ("deploy_write", "deploy_iam")

# AWS's size limits, whitespace excluded. IAM quotas, "IAM and STS character
# limits", read 2026-12-12:
# https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html
#   "The size of each managed policy can't exceed 6,144 characters."
#   "Role policy size can't exceed 10,240 characters."  (inline)
MANAGED_POLICY_CHAR_LIMIT = 6144
INLINE_POLICY_CHAR_LIMIT = 10240

# Every place the boundary's name is spelled out. They must agree, because the
# `iam:PermissionsBoundary` condition is a string comparison: a role created
# with a boundary ARN that differs by one character is denied, not warned.
BOUNDARY_NAME_SUFFIX = "-deploy-boundary"
BOUNDARY_NAME_SITES = (
    "scripts/Initialize-CnaAwsGitHubSecrets.ps1",
    "infra/terraform/modules/identity/locals.tf",
    "infra/terraform/environments/dev/platform/locals.tf",
    "infra/terraform/environments/prod/platform/locals.tf",
)

# How a role is allowed to spell its permissions_boundary. Anything else is
# either a literal ARN (unreviewable, and silently denied at apply if wrong) or
# a different policy altogether.
PERMISSIONS_BOUNDARY_REFERENCES = (
    "local.permissions_boundary_arn",
    "var.permissions_boundary_arn",
)

ACCOUNT_WIDE_READ_SID = "IamAccountWideRead"
ACCOUNT_WIDE_READ_ACTIONS = frozenset(
    {
        "iam:ListRoles",
        "iam:ListPolicies",
        "iam:ListOpenIDConnectProviders",
    }
)

BOUNDED_SID = "IamRoleLifecycleBounded"
BOUNDARY_CONDITION_KEY = "iam:PermissionsBoundary"
PASS_ROLE_CONDITION_KEY = "iam:PassedToService"
SERVICE_LINKED_CONDITION_KEY = "iam:AWSServiceName"

# Actions whose rows in the Service Authorization Reference list
# iam:PermissionsBoundary. Putting the boundary condition on anything outside
# this set makes the request unsatisfiable -> AccessDenied on every apply.
# Verified verbatim 2026-12-12 against the reference URL in the module docstring.
BOUNDARY_CAPABLE_ACTIONS = frozenset(
    {
        "iam:AttachRolePolicy",
        "iam:AttachUserPolicy",
        "iam:CreateRole",
        "iam:CreateUser",
        "iam:DeleteRole",
        "iam:DeleteRolePermissionsBoundary",
        "iam:DeleteRolePolicy",
        "iam:DeleteUserPermissionsBoundary",
        "iam:DeleteUserPolicy",
        "iam:DetachRolePolicy",
        "iam:DetachUserPolicy",
        "iam:GetRole",
        "iam:PutRolePermissionsBoundary",
        "iam:PutRolePolicy",
        "iam:PutUserPermissionsBoundary",
        "iam:PutUserPolicy",
        "iam:UpdateAssumeRolePolicy",
        "iam:UpdateRole",
        "iam:UpdateRoleDescription",
    }
)

# The role-creating and role-mutating actions that MUST sit inside the bounded
# statement. If one of these escapes the condition, a role can be created or
# re-policied without a ceiling and the escalation path reopens.
MUST_BE_BOUNDED = frozenset(
    {
        "iam:CreateRole",
        "iam:PutRolePolicy",
        "iam:AttachRolePolicy",
    }
)

# The services this repository's Terraform hands a role to. Each entry names the
# resource that justifies it; a service not on this list is a deliberate
# widening and has to be added here first.
#: Actions that would let the steady-state deploy role destroy the recoverable
#: history of the Terraform state backend (AWS #200, the AWS twin of Azure
#: #162): purge an object version, delete the bucket or lock table, or rewrite
#: the controls that keep versions (lifecycle expiry, bucket policy). Backend
#: deletion is an owner action with the owner's own credentials (see 330's
#: destroy-backend); the boundary denies the version-destroying ones outright.
STATE_BACKEND_PURGE_ACTIONS = (
    "s3:DeleteObjectVersion",
    "s3:DeleteBucket",
    "s3:PutLifecycleConfiguration",
    "s3:PutBucketPolicy",
    "s3:DeleteBucketPolicy",
    "dynamodb:DeleteTable",
)

#: Canonical ARNs of the state backend; the boundary-Deny test reads the
#: first two.
STATE_BACKEND_SAMPLE_ARNS = (
    "arn:<partition>:s3:::<statebucket>",
    "arn:<partition>:s3:::<statebucket>/<env>/platform.tfstate",
    "arn:<partition>:dynamodb:<region>:<account>:table/<locktable>",
)

#: Concrete ARNs a real backend can have: the bootstrap's generated bucket and
#: table name, both state keys, and a literal partition. A resource is matched
#: against these after every `<placeholder>` in it becomes `*`, so a value
#: that is configurable (partition, region, account, prefix, bucket) is read
#: as "could be anything" rather than as the literal placeholder text.
_STATE_BACKEND_NAME = "cna-dev-tfstate-123456789012-use1-0a1b2c3d"
STATE_BACKEND_CONCRETE_ARNS = (
    f"arn:aws:s3:::{_STATE_BACKEND_NAME}",
    f"arn:aws:s3:::{_STATE_BACKEND_NAME}/dev/platform.tfstate",
    f"arn:aws:s3:::{_STATE_BACKEND_NAME}/dev/workload.tfstate",
    f"arn:aws:dynamodb:us-east-1:123456789012:table/{_STATE_BACKEND_NAME}",
)
_PLACEHOLDER = re.compile(r"<[^<>]+>")

#: The application-bucket families the bootstrap and the identity module
#: refuse as a backend name (`<prefix>-artifacts-`, `-logs-`, `-static-`).
#: Only a bucket pattern that begins with one of these, literally after the
#: name prefix, is proven not to be the backend; any other bucket pattern --
#: a custom backend can carry any name -- is treated as reaching it.
APPLICATION_BUCKET_FAMILIES = ("artifacts", "logs", "static")
_APPLICATION_BUCKET = re.compile(
    r"^arn:<partition>:s3:::<prefix>-(?:%s)-" % "|".join(APPLICATION_BUCKET_FAMILIES)
)


def _granted_purge_actions(actions):
    """The state-purge actions that any (possibly wildcard) action grants."""
    granted = [a.lower() for a in actions]
    return [
        action
        for action in STATE_BACKEND_PURGE_ACTIONS
        if any(fnmatch.fnmatchcase(action.lower(), a) for a in granted)
    ]


def _targets_state_backend(resource):
    """True when a canonical resource names, or could name, the backend.

    The backend bucket and lock table names are configurable, so matching a
    few sample names is not enough: `arn:aws:s3:::customer-*` and a prod
    table pattern would slip past. Any S3 resource is therefore read as
    reaching the backend unless it sits inside an application-bucket family
    that validation refuses as a backend name, and any resource DynamoDB
    could own -- wildcard partition, service or resource included, as in
    `arn:aws-us-gov:dynamodb:*:*:*` -- is read as reaching the lock table.
    """
    if "<statebucket>" in resource or "<locktable>" in resource:
        return True
    pattern = _PLACEHOLDER.sub("*", resource)
    if any(fnmatch.fnmatchcase(arn, pattern) for arn in STATE_BACKEND_CONCRETE_ARNS):
        return True
    fields = pattern.split(":", 5)
    service = fields[2] if len(fields) > 2 else "*"
    if fnmatch.fnmatchcase("dynamodb", service):
        return True
    if fnmatch.fnmatchcase("s3", service):
        return not _APPLICATION_BUCKET.match(resource)
    return False


#: The services allowed to appear in `iam:AWSServiceName`. Each creates its
#: service-linked role on first use, attributed to the calling principal; a
#: service not on this list is a deliberate widening and goes here first. Same
#: treatment as EXPECTED_PASS_ROLE_SERVICES below — without it, a value added
#: to BOTH copies would pass the drift comparison unexamined.
EXPECTED_SERVICE_LINKED_SERVICES = {
    "ecs.amazonaws.com": "the ECS cluster and services",
    "rds.amazonaws.com": "the RDS instance",
    "elasticloadbalancing.amazonaws.com": "the ALB",
    "ecs.application-autoscaling.amazonaws.com": "ECS service auto scaling",
}

EXPECTED_PASS_ROLE_SERVICES = {
    "ecs-tasks.amazonaws.com": "modules/identity aws_iam_role.ecs_task_execution, .ecs_task, .ecs_api_task_execution, .ecs_api_task",
    "monitoring.rds.amazonaws.com": "modules/database aws_iam_role.monitoring",
    "vpc-flow-logs.amazonaws.com": "environments/*/platform aws_iam_role.flow",
    # The ECS SERVICE principal, not the task principal. It is what
    # modules/compute aws_iam_role.service_connect_tls trusts, and ECS assumes
    # it to issue Service Connect TLS certificates from the private CA. The
    # ECS service's `tls.role_arn` passes that role, so the deploy role needs
    # PassRole for it; AWS gives this exact statement shape in "Amazon ECS
    # infrastructure IAM role", read 2026-12-13:
    # https://docs.aws.amazon.com/AmazonECS/latest/developerguide/infrastructure_IAM_role.html
    # This is a deliberate widening, recorded here as this file's own rules
    # require. It stays conditioned on iam:PassedToService and scoped to
    # role/<name_prefix>-*, so it cannot pass an arbitrary account role.
    "ecs.amazonaws.com": "modules/compute aws_iam_role.service_connect_tls",
}

# Deny statements the AWS delegation example pairs with a permissions boundary.
REQUIRED_DENY_SIDS = {
    "DenyBoundaryPolicyEdit": "iam:CreatePolicyVersion",
    "DenyBoundaryRemoval": "iam:DeleteRolePermissionsBoundary",
}

QUOTED = re.compile(r'"([^"\n]*)"')
WILDCARD_ACTION = re.compile(r"^(?:\*|[a-z0-9-]*:?\*|iam:[A-Za-z]*\*)$")


# --------------------------------------------------------------------------
# Static parsing. Both PowerShell hashtable literals and the HCL object inside
# `jsonencode({...})` use `Key = value`, `@( ... )` / `[ ... ]` lists and
# balanced braces, so one structural reader serves both.
# --------------------------------------------------------------------------


def read(path, label):
    if not path.is_file():
        raise AssertionError(f"{label} not found: {path}")
    # Normalised line endings: an anchor written against CRLF is green on
    # Windows and red on `ubuntu-latest` (AWS #140). `.gitattributes` pins
    # every checkout to LF since AWS #150; this normalisation stays, because
    # it also covers text this guard is handed from somewhere other than a
    # checkout.
    return tf_source.normalise_newlines(path.read_text(encoding="utf-8"))


def balanced(text, open_at, opener="{", closer="}"):
    """(start, stop) of the balanced run of `opener` starting at/after open_at."""
    start = text.find(opener, open_at)
    if start < 0:
        raise AssertionError(f"no {opener!r} after offset {open_at}")
    depth = 0
    for i in range(start, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return start, i + 1
    raise AssertionError(f"unbalanced {opener!r} from offset {start}")


def strip_comments(text):
    """Blank out `#` comments so a commented-out action is never counted.

    POWERSHELL ONLY. `#` is the whole of the bootstrap script's line-comment
    syntax, and `//` and `/*` are ordinary characters there. HCL has all
    three, so every Terraform call site uses `tf_source.strip_comments`
    instead: this reader left a `/* ... */` around an `aws_iam_role`'s
    `permissions_boundary` looking like live configuration, and the guard
    below passed on a role that Terraform would create with no boundary
    (AWS #140, confirmed by execution before it was fixed).
    """
    out = []
    for line in text.splitlines():
        hashed = line.find("#")
        if hashed >= 0 and line[:hashed].count('"') % 2 == 0:
            line = line[:hashed]
        out.append(line)
    return "\n".join(out)


#: Which bracket pair opens each value form the two sources use.
_OPENERS = (("@(", "(", ")"), ("(", "(", ")"), ("[", "[", "]"),
            ("@{", "{", "}"), ("{", "{", "}"))


def _value_span(fragment, key):
    """(value_text, trailing_text) for `key = <value>`, or None.

    `trailing_text` is whatever follows the value's closing bracket on the same
    line. It is almost always empty or a comma. When it is not, the value is
    larger than the bracket the reader captured — PowerShell's `@(...) + @(...)`
    array concatenation is the idiom that does this, and the script itself uses
    it two lines away for `$iamScopedStatements` — so the caller must fail
    rather than compare the first half of a list. `field()` returns only the
    value, for the many callers that do not care; `value_problems()` below is
    what turns a trailer into a build failure.
    """
    match = re.search(rf"(?m)^\s*{key}\s*=\s*", fragment)
    if not match:
        return None
    rest = fragment[match.end():]
    stripped = rest.lstrip()
    lead = len(rest) - len(stripped)
    for prefix, opener, closer in _OPENERS:
        if stripped.startswith(prefix):
            start, stop = balanced(rest, lead, opener, closer)
            trailer = rest[stop:].split("\n", 1)[0].strip()
            if trailer.startswith(","):
                trailer = trailer[1:].strip()
            return rest[start:stop], trailer
    return rest.split("\n", 1)[0].strip(), ""


def field(fragment, key):
    """The raw text of `key = <value>`, value being a list, map or scalar."""
    span = _value_span(fragment, key)
    return None if span is None else span[0]


def value_problems(fragment, key):
    """Why this guard cannot claim it read all of `key`'s value. [] = fine."""
    span = _value_span(fragment, key)
    if span is None:
        return []
    value, trailer = span
    problems = []
    if trailer:
        problems.append(
            f"{key}: {trailer!r} follows the value. This guard reads the first "
            "balanced bracket only, so everything after it is invisible to "
            "every check — `@(...) + @(\"iam:*\")` would pass. Write one list."
        )
    if not value.startswith(("@(", "(", "[", "@{", "{", '"')):
        problems.append(
            f"{key}: the value starts {value[:40]!r}, which is neither a list, "
            "a map nor a quoted string. A call such as `concat(...)` or "
            "`join(...)` is an action list this guard cannot read. Write the "
            "value as a literal list, or teach the reader this form."
        )
    return problems


def _is_reference(token):
    """True for a PowerShell variable or an HCL local/var reference."""
    return token.startswith(("$", "local.", "var.", "data."))


def tokens(raw):
    """Quoted strings plus bare variable/local references, in order.

    Bare references are looked for only OUTSIDE the quoted strings. A quoted
    HCL interpolation such as `"${local.state_lock_key_prefix}*"` is one value,
    and counting the `local.` inside it as a second, separate value produced a
    phantom entry that read as drift between the two copies.
    """
    if raw is None:
        return []
    quoted = QUOTED.findall(raw)
    outside = QUOTED.sub(" ", raw)
    bare = re.findall(
        r"(?<![\"\w.])(\$[A-Za-z_][\w]*|local\.[\w]+|var\.[\w]+)", outside
    )
    return quoted + bare


class Statement:
    """One policy statement, read structurally out of either source file."""

    def __init__(self, source, body):
        self.source = source
        self.body = body
        sid = field(body, "Sid")
        self.sid = QUOTED.findall(sid)[0] if sid and QUOTED.findall(sid) else None
        effect = field(body, "Effect")
        self.effect = QUOTED.findall(effect)[0] if effect and QUOTED.findall(effect) else None
        # Actions must be literals. A `local.x` / `$x` reference in an action
        # list would make every check below silently vacuous — the guard would
        # see no actions and pass — so an unresolved reference is recorded and
        # test_every_action_is_written_as_a_literal fails the build on it.
        raw_actions = tokens(field(body, "Action"))
        self.actions = [a for a in raw_actions if not _is_reference(a)]
        self.action_references = [a for a in raw_actions if _is_reference(a)]
        self.resources = tokens(field(body, "Resource"))
        self.condition_raw = field(body, "Condition")
        # Recorded rather than raised, so one malformed statement reports
        # itself instead of aborting the whole suite.
        self.value_problems = []
        for key in ("Action", "Resource", "Condition"):
            self.value_problems += value_problems(body, key)

    @property
    def iam_actions(self):
        return [a for a in self.actions if a.startswith("iam:") or a == "*"]

    def condition_keys(self):
        """Condition keys, never operators.

        A quoted `"ForAllValues:StringLike"` is an operator that happens to
        contain a colon, so the colon test alone reads it as a condition key
        and then looks for "its" values one level too high. Operators are
        subtracted explicitly.
        """
        if not self.condition_raw:
            return set()
        operators = self.condition_operators()
        return {
            k
            for k in QUOTED.findall(self.condition_raw)
            if ":" in k and not k.endswith(".amazonaws.com") and k not in operators
        }

    def condition_operators(self):
        """Operator names, e.g. StringEquals, however the source quotes them."""
        if not self.condition_raw:
            return set()
        body = self.condition_raw
        # Drop the outermost brace so the operator sits one level in.
        inner = body[body.find("{") + 1 : body.rfind("}")]
        found = set()
        for match in re.finditer(r'"?([A-Za-z][\w:]*)"?\s*=\s*@?\{', inner):
            found.add(match.group(1))
        return found

    def condition_values(self, key):
        """Values given for one condition key, as written."""
        if not self.condition_raw:
            return []
        match = re.search(rf'"{re.escape(key)}"\s*=\s*', self.condition_raw)
        if not match:
            return []
        rest = self.condition_raw[match.end() :]
        stripped = rest.lstrip()
        if stripped.startswith("@(") or stripped.startswith("("):
            start, stop = balanced(rest, 0, "(", ")")
            return tokens(rest[start:stop])
        if stripped.startswith("["):
            start, stop = balanced(rest, 0, "[", "]")
            return tokens(rest[start:stop])
        return tokens(rest.split("\n", 1)[0])

    def __repr__(self):
        return f"<{self.source} Sid={self.sid!r} Effect={self.effect!r}>"


def statements(source, region):
    """Every top-level `{...}` block in `region`.

    A Sid is NOT the collection predicate. It used to be, and that made an
    unnamed statement invisible to every check in this file: IAM does not
    require a Sid, both `jsonencode` and `ConvertTo-Json` emit one happily, and
    `{ Effect = "Allow", Action = ["iam:*"], Resource = ["*"] }` with no Sid
    line passed the whole suite. Collect everything and let
    `test_every_statement_is_named` fail on the unnamed ones instead.

    Only blocks whose `{` starts a line are collected, and the scan resumes
    past each block's closing brace, so a nested `Condition = {` is never
    mistaken for a statement.
    """
    found = []
    at = 0
    while True:
        match = re.search(r"(?m)^\s*(?:\[ordered\]@)?\{", region[at:])
        if not match:
            break
        try:
            start, stop = balanced(region, at + match.start(), "{", "}")
        except AssertionError:
            break
        found.append(Statement(source, region[start:stop]))
        at = stop
    return found


def ps_variable(text, name):
    """The literal assigned to `$name` at script scope."""
    match = re.search(rf'(?m)^\${name}\s*=\s*"([^"\n]*)"', text)
    return match.group(1) if match else None


def hcl_local(text, name):
    """The literal assigned to `name = "..."` inside a locals block."""
    match = re.search(rf'(?m)^\s*{name}\s*=\s*"([^"\n]*)"', text)
    return match.group(1) if match else None


# --------------------------------------------------------------------------
# Canonical ARNs. The two copies build the same ARN out of different names:
# PowerShell interpolates `$ProjectName-$Environment-$RegionShort`, Terraform
# interpolates `var.name_prefix`, and either may reach it through one or more
# intermediate variables. Resolve the references at their definitions, then
# rewrite the deployment-specific parts to one spelling so the two can be
# compared. Anything left unresolved is reported by the comparison test.
# --------------------------------------------------------------------------

#: Variables that ARE the deployment's inputs. Resolution stops at these; the
#: canonical rewrite below turns them into placeholders.
PS_LEAF_VARIABLES = frozenset(
    {
        "partition",
        "accountId",
        "Region",
        "RegionShort",
        "ProjectName",
        "Environment",
        "namePrefix",
        "TfstateBucket",
        "TfstateLockTable",
        "Route53ZoneId",
        "CustomDomainName",
        "vendorImageRepositoryArn",
    }
)

#: Applied in order. The compound name-prefix forms MUST come before the
#: `Environment` rule, or `$Environment` inside them is rewritten first and the
#: prefix never matches.
CANONICAL_REWRITES = (
    (r"\$\{?ProjectName\}?-\$\{?Environment\}?-\$\{?RegionShort\}?", "<prefix>"),
    (r"\$\{var\.name_prefix\}", "<prefix>"),
    # The optional certificate-validation grant (AWS #51): the customer's zone
    # and domain, lowered on both sides before they reach the condition.
    (r"\$\{var\.route53_zone_id\}", "<zone>"),
    (r"\$\{?Route53ZoneId\}?", "<zone>"),
    (r"\$\{lower\(var\.custom_domain_name\)\}", "<domain>"),
    # The optional vendor ECR read (AWS #174): both copies parse the same
    # repository URL into an ARN, Terraform in a conditional local, PowerShell
    # from the -VendorEcrRepository match, so neither is a literal to resolve.
    (r"^local\.vendor_image_repository_arn$", "<vendorrepo>"),
    (r"^\$\{?vendorImageRepositoryArn\}?$", "<vendorrepo>"),
    (r"\$\{?CustomDomainName\}?", "<domain>"),
    (r"\$\{?namePrefix\}?", "<prefix>"),
    (r"\$\{data\.aws_partition\.current\.partition\}", "<partition>"),
    (r"\$\{?partition\}?", "<partition>"),
    (r"\$\{data\.aws_caller_identity\.current\.account_id\}", "<account>"),
    (r"\$\{?accountId\}?", "<account>"),
    (r"\$\{data\.aws_region\.current\.name\}", "<region>"),
    (r"\$\{?Region\}?(?![A-Za-z])", "<region>"),
    (r"\$\{var\.tfstate_bucket_name\}", "<statebucket>"),
    (r"\$\{?TfstateBucket\}?", "<statebucket>"),
    (r"\$\{var\.tfstate_lock_table_name\}", "<locktable>"),
    (r"\$\{?TfstateLockTable\}?", "<locktable>"),
    (r"\$\{var\.environment\}", "<env>"),
    (r"\$\{?Environment\}?", "<env>"),
    # Condition values reach these two directly rather than through an ARN.
    (r"var\.project_name", "<project>"),
    (r"\$\{?ProjectName\}?", "<project>"),
)

UNRESOLVED = re.compile(r"\$|local\.|var\.|data\.")

#: How long each canonical placeholder really is once a deployment fills it
#: in. Used only when estimating a rendered policy's size: a canonicalised ARN
#: is much shorter than the real one, so counting its characters would
#: understate every document and turn the size limits into decoration. Each
#: value is a generous realistic case, not the AWS maximum.
PLACEHOLDER_WIDTHS = {
    "<partition>": len("aws-us-gov"),
    "<account>": 12,
    "<region>": len("ap-southeast-4"),
    "<prefix>": len("project-prod-apse4"),
    "<project>": len("project"),
    "<env>": len("prod"),
    # The S3 maximum: the boundary names this bucket twice (AWS #200).
    "<statebucket>": 63,
    "<locktable>": len("project-prod-tfstate-123456789012-apse4-a1b2c3d4"),
    "<zone>": 32,
    "<domain>": len("customer-portal.engagement.example.com"),
    "<vendorrepo>": len("arn:aws-us-gov:ecr:ap-southeast-4:123456789012:repository/") + 64,
}


def _widened(value):
    """`value`'s length with each placeholder counted at its real width."""
    for placeholder, width in PLACEHOLDER_WIDTHS.items():
        value = value.replace(placeholder, "x" * width)
    return len(value)


def _canonical(value):
    for pattern, replacement in CANONICAL_REWRITES:
        value = re.sub(pattern, replacement, value)
    return value


def _resolve_ps(token, script, depth=0):
    """A PowerShell resource token, expanded to a canonical ARN."""
    if depth > 8:
        return token
    if token.startswith("$"):
        name = token[1:]
        if name not in PS_LEAF_VARIABLES:
            literal = ps_variable(script, name)
            if literal is not None:
                return _resolve_ps_string(literal, script, depth + 1)
        return token
    return _resolve_ps_string(token, script, depth)


def _resolve_ps_string(value, script, depth):
    if depth > 8:
        return value

    def expand(match):
        name = match.group(1) or match.group(2)
        if name in PS_LEAF_VARIABLES:
            return match.group(0)
        literal = ps_variable(script, name)
        if literal is None:
            return match.group(0)
        return _resolve_ps_string(literal, script, depth + 1)

    return re.sub(r"\$\{([A-Za-z_]\w*)\}|\$([A-Za-z_]\w*)", expand, value)


def _resolve_tf(token, locals_text, depth=0):
    """A Terraform resource token, expanded to a canonical ARN."""
    if depth > 8:
        return token
    if token.startswith("local."):
        literal = hcl_local(locals_text, token.split(".", 1)[1])
        if literal is None:
            return token
        return _resolve_tf_string(literal, locals_text, depth + 1)
    return _resolve_tf_string(token, locals_text, depth)


def _resolve_tf_string(value, locals_text, depth):
    if depth > 8:
        return value

    def expand(match):
        literal = hcl_local(locals_text, match.group(1))
        if literal is None:
            return match.group(0)
        return _resolve_tf_string(literal, locals_text, depth + 1)

    return re.sub(r"\$\{local\.(\w+)\}", expand, value)


def list_literal(text, name, opener, closer):
    """The quoted elements of a list variable, or None if it is not a list."""
    match = re.search(rf"(?m)^\s*\$?{re.escape(name)}\s*=\s*@?[\[(]", text)
    if not match:
        return None
    try:
        start, stop = balanced(text, match.end() - 1, opener, closer)
    except AssertionError:
        return None
    return QUOTED.findall(text[start:stop])


class DeployRoleLeastPrivilegeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script_raw = read(SCRIPT, "bootstrap script")
        cls.script = strip_comments(cls.script_raw)
        cls.identity_raw = read(IDENTITY_TF, "identity module")
        cls.identity = tf_source.strip_comments(cls.identity_raw)
        cls.locals_raw = read(
            IDENTITY_TF.with_name("locals.tf"), "identity module locals"
        )

        marker = "$iamScopedStatements = "
        at = cls.script.find(marker)
        if at < 0:
            raise AssertionError(
                f"{SCRIPT.name} no longer assigns $iamScopedStatements; the "
                "scoped IAM grant this guard protects is gone or was renamed."
            )
        start, stop = balanced(cls.script, at + len(marker), "(", ")")
        # Slice inside the outer bracket: otherwise the whole literal reads as
        # one statement and every per-statement check silently passes.
        cls.ps_region = cls.script[start + 1 : stop - 1]
        cls.ps_statements = statements("powershell", cls.ps_region)

        # The inline bootstrap document itself, so an `iam:` action smuggled
        # back into one of ITS statements (InfraManagement is where `iam:*`
        # lived) is seen too. Its Statement array ends `) + $iamScopedStatements`,
        # so the scoped set above is referenced, not repeated: no double count.
        marker = "$bootstrapPolicy = "
        at = cls.script.find(marker)
        if at < 0:
            raise AssertionError(
                f"{SCRIPT.name} no longer assigns $bootstrapPolicy; the inline "
                "policy this guard protects is gone or was renamed."
            )
        start, stop = balanced(cls.script, at + len(marker), "{", "}")
        cls.ps_bootstrap_region = cls.script[start + 1 : stop - 1]
        if "$iamScopedStatements" not in cls.ps_bootstrap_region:
            raise AssertionError(
                f"{SCRIPT.name}: $bootstrapPolicy no longer splices in "
                "$iamScopedStatements, so the inline policy the role actually "
                "receives grants no IAM at all and the first apply would fail."
            )
        cls.ps_statements += statements("powershell", cls.ps_bootstrap_region)

        # The optional Route 53 validation grant (AWS #51) is one array spliced
        # into both the bootstrap policy and the boundary, empty unless
        # -Route53ZoneId is passed. Read it statically, as if it were passed:
        # the Terraform copy is a conditional statement too, and the pair is
        # compared in its enabled shape.
        marker = "$certificateValidationStatements = "
        at = cls.script.find(marker)
        if at < 0:
            raise AssertionError(
                f"{SCRIPT.name} no longer assigns $certificateValidationStatements; "
                "the scoped Route 53 grant is gone or was renamed."
            )
        start, stop = balanced(cls.script, at + len(marker), "(", ")")
        cls.ps_certificate_region = cls.script[start + 1 : stop - 1]
        if "$certificateValidationStatements" not in cls.ps_bootstrap_region:
            raise AssertionError(
                f"{SCRIPT.name}: $bootstrapPolicy no longer splices in "
                "$certificateValidationStatements."
            )
        cls.ps_statements += statements("powershell", cls.ps_certificate_region)

        # The optional vendor ECR read (AWS #174) is spliced into the
        # bootstrap policy only (the boundary already allows ecr:*), empty
        # unless -VendorEcrRepository is passed. Read in its enabled shape,
        # like the Route 53 grant above.
        marker = "$vendorImageReadStatements = "
        at = cls.script.find(marker)
        if at < 0:
            raise AssertionError(
                f"{SCRIPT.name} no longer assigns $vendorImageReadStatements; "
                "the deploy role's vendor ECR read is gone or was renamed."
            )
        start, stop = balanced(cls.script, at + len(marker), "(", ")")
        cls.ps_vendor_image_region = cls.script[start + 1 : stop - 1]
        if "$vendorImageReadStatements" not in cls.ps_bootstrap_region:
            raise AssertionError(
                f"{SCRIPT.name}: $bootstrapPolicy no longer splices in "
                "$vendorImageReadStatements."
            )
        cls.ps_statements += statements("powershell", cls.ps_vendor_image_region)

        # The grant is split across two managed policies because one document
        # holding both halves renders past AWS's 6144-character limit (see
        # test_the_managed_policies_stay_under_the_aws_size_limit). Both are
        # attached to the same role, so both must be read as one grant.
        cls.tf_statements = []
        cls.tf_policy_bodies = {}
        for name in TF_POLICY_RESOURCES:
            at = cls.identity.find(f'resource "aws_iam_policy" "{name}"')
            if at < 0:
                raise AssertionError(
                    f"{IDENTITY_TF.name} no longer declares "
                    f'resource "aws_iam_policy" "{name}". The deploy grant is '
                    "split across "
                    f"{', '.join(TF_POLICY_RESOURCES)}; a rename here hides "
                    "half of it from this guard."
                )
            start, stop = balanced(cls.identity, at, "{", "}")
            body = cls.identity[start + 1 : stop - 1]
            cls.tf_policy_bodies[name] = body
            cls.tf_statements += statements("terraform", body)
            attach = (
                f'resource "aws_iam_role_policy_attachment" "{name}"'
            )
            if attach not in cls.identity:
                raise AssertionError(
                    f"{IDENTITY_TF.name}: aws_iam_policy.{name} is declared but "
                    f"never attached ({attach} is missing), so the deploy role "
                    "would not receive it."
                )
        cls.tf_region = "".join(cls.tf_policy_bodies.values())

        cls.all_statements = cls.ps_statements + cls.tf_statements
        if not cls.ps_statements or not cls.tf_statements:
            raise AssertionError(
                "no policy statements were parsed from one of the two sources "
                f"(powershell={len(cls.ps_statements)}, "
                f"terraform={len(cls.tf_statements)}); the guard cannot verify "
                "this change and fails rather than passing blindly."
            )

    # --- 0. the reader saw all of it -------------------------------------

    def test_every_statement_is_named(self):
        """An unnamed statement is invisible to the two-copy comparison.

        It used to be invisible to every check in this file: `statements()`
        collected a block only if it carried a Sid, so an unnamed
        `Action = ["iam:*"] / Resource = ["*"]` added to both copies passed the
        whole suite. The Sid must be on its own line, which is what both
        `terraform fmt` and the script's own style already produce.
        """
        unnamed = [
            f"{st.source}: {st.body.strip().splitlines()[0][:60]!r}..."
            for st in self.all_statements
            if st.sid is None
        ]
        self.assertEqual(
            unnamed,
            [],
            f"these statements carry no `Sid = \"...\"` on a line of its own: "
            f"{unnamed}. The two copies are paired by Sid, and an unnamed "
            "statement is one this guard cannot pair, cannot compare and will "
            "not see. Name every statement.",
        )

    def test_every_action_and_resource_value_is_fully_read(self):
        """Nothing may extend a value past the bracket the reader captured."""
        problems = []
        for st in self.all_statements:
            for problem in st.value_problems:
                problems.append(f"{st.source} Sid={st.sid}: {problem}")
        self.assertEqual(
            problems,
            [],
            f"this guard could not read a value in full: {problems}. It reads "
            "the first balanced bracket after `Key =`, so "
            "`Action = @(...) + @(\"iam:*\")` or `Action = concat(...)` hides "
            "actions from every check above — which would pass, silently, on "
            "the half it did read.",
        )

    def test_nothing_else_is_attached_to_the_deploy_role(self):
        """This guard reads two policies; the role must carry only those two.

        Scoping `deploy_write` and `deploy_iam` achieves nothing if a third
        policy, or an inline one, grants `iam:*` beside them. The guard is
        named after the role, so it has to account for the whole role.
        """
        role = "aws_iam_role.github_deploy"
        allowed = {f"aws_iam_policy.{name}.arn" for name in TF_POLICY_RESOURCES}
        unexpected = []
        for path in tf_source.terraform_files(TERRAFORM_DIR):
            text = tf_source.strip_comments(tf_source.read(path))
            rel = os.path.relpath(path, TERRAFORM_DIR).replace(os.sep, "/")
            pattern = r'resource\s+"(aws_iam_role_policy_attachment|aws_iam_role_policy)"\s+"([\w-]+)"'
            for match in re.finditer(pattern, text):
                kind, name = match.group(1), match.group(2)
                start, stop = balanced(text, match.end(), "{", "}")
                body = text[start:stop]
                target = (field(body, "role") or "").strip()
                if not target.startswith(role):
                    continue
                if kind == "aws_iam_role_policy":
                    unexpected.append(
                        f"{rel}: aws_iam_role_policy.{name} puts an INLINE "
                        "policy on the deploy role, which this guard does not "
                        "read at all"
                    )
                    continue
                arn = (field(body, "policy_arn") or "").strip()
                if arn not in allowed:
                    unexpected.append(
                        f"{rel}: aws_iam_role_policy_attachment.{name} attaches "
                        f"{arn} to the deploy role"
                    )
        self.assertEqual(
            unexpected,
            [],
            f"the deploy role carries grants this guard does not read: "
            f"{unexpected}. Every check in this file reads only "
            f"{list(TF_POLICY_RESOURCES)}, so a third policy on the same role "
            "is unreviewed permission. Add it to TF_POLICY_RESOURCES — and "
            "note that `DenyInlineSelfPolicy` denies iam:PutRolePolicy on this "
            "role's own ARN, so an inline policy here cannot be managed by the "
            "deploy role anyway.",
        )

    def test_the_bootstrap_puts_exactly_one_policy_on_the_deploy_role(self):
        """Same question, asked of the script that runs before Terraform."""
        puts = re.findall(r'"iam",\s*"put-role-policy"', self.script)
        self.assertEqual(
            len(puts),
            1,
            f"the bootstrap script makes {len(puts)} iam put-role-policy calls. "
            "This guard reads one inline document, $bootstrapPolicy; a second "
            "inline policy on the same role is unreviewed permission that is "
            "live until the first apply.",
        )
        attaches = re.findall(r'"iam",\s*"attach-role-policy"', self.script)
        self.assertEqual(
            attaches,
            [],
            "the bootstrap script attaches a managed policy to the deploy role. "
            "Only Terraform attaches managed policies here, and this guard "
            f"reads only {list(TF_POLICY_RESOURCES)}.",
        )

    # --- 1. no wildcard IAM action ---------------------------------------

    def test_no_statement_grants_a_wildcard_iam_action(self):
        offenders = []
        for st in self.all_statements:
            if st.effect != "Allow":
                continue
            for action in st.actions:
                if action == "*" or (action.startswith("iam:") and "*" in action):
                    offenders.append(f"{st.source} Sid={st.sid}: {action}")
        self.assertEqual(
            offenders,
            [],
            "a wildcard IAM action is back in the deploy role's grant "
            f"({offenders}). `iam:*` on this role is self-elevation: it can "
            "create a role, attach AdministratorAccess and assume it. Name the "
            "exact actions instead (board AWS ARCH-10).",
        )

    def test_every_action_is_written_as_a_literal(self):
        """Indirection must not be able to hide an action from this guard."""
        offenders = []
        for st in self.all_statements:
            for ref in st.action_references:
                offenders.append(f"{st.source} Sid={st.sid}: {ref}")
        self.assertEqual(
            offenders,
            [],
            "an Action list reaches an action through a variable "
            f"({offenders}). This guard reads the policy statically, so a "
            "reference is an action it cannot see: every check above would "
            "pass on a statement whose actions are all references. Write the "
            "actions as string literals, or teach the guard to resolve this "
            "particular reference — do not leave it unresolved.",
        )

    # --- 2. no wildcard resource on an Allow that touches IAM ------------

    def test_no_iam_allow_statement_uses_a_wildcard_resource(self):
        offenders = []
        for st in self.all_statements:
            if st.effect != "Allow" or not st.iam_actions:
                continue
            if "*" not in st.resources:
                continue
            if st.sid == ACCOUNT_WIDE_READ_SID:
                extra = set(st.actions) - ACCOUNT_WIDE_READ_ACTIONS
                if extra:
                    offenders.append(
                        f"{st.source} Sid={st.sid}: Resource \"*\" is only "
                        f"allowed for the read-only inventory actions, but it "
                        f"also grants {sorted(extra)}"
                    )
                continue
            offenders.append(f"{st.source} Sid={st.sid}: Resource \"*\"")
        self.assertEqual(
            offenders,
            [],
            "an Allow statement grants IAM actions on every resource in the "
            f"account ({offenders}). Scope it to the role/policy ARN family, or "
            f"move genuinely account-wide reads into the {ACCOUNT_WIDE_READ_SID} "
            "statement.",
        )

    def test_the_account_wide_read_statement_is_read_only_in_both_sources(self):
        seen = 0
        for st in self.all_statements:
            if st.sid != ACCOUNT_WIDE_READ_SID:
                continue
            seen += 1
            self.assertEqual(
                set(st.actions),
                set(ACCOUNT_WIDE_READ_ACTIONS),
                f"{st.source}: {ACCOUNT_WIDE_READ_SID} is the one statement "
                "allowed to use Resource \"*\", so its action list is fixed. "
                f"Found {sorted(st.actions)}.",
            )
        self.assertEqual(
            seen, 2, f"{ACCOUNT_WIDE_READ_SID} must appear in both sources; saw {seen}."
        )

    def test_scoped_resources_resolve_to_a_name_prefixed_arn(self):
        """A variable resource is checked at its definition, not waved through."""
        checks = {
            "powershell": (
                self.script,
                ps_variable,
                {
                    "iamRoleFamilyArn": ":role/",
                    "iamPolicyFamilyArn": ":policy/",
                    "iamServiceLinkedRoles": ":role/aws-service-role/",
                    "boundaryPolicyArn": ":policy/",
                },
            ),
            "terraform": (
                self.locals_raw,
                hcl_local,
                {
                    "iam_role_family_arn": ":role/",
                    "iam_policy_family_arn": ":policy/",
                    "iam_service_linked_roles": ":role/aws-service-role/",
                    "permissions_boundary_arn": ":policy/",
                },
            ),
        }
        for source, (text, lookup, expected) in checks.items():
            for name, infix in expected.items():
                value = lookup(text, name)
                self.assertIsNotNone(
                    value,
                    f"{source}: {name} is no longer defined as a literal ARN, so "
                    "this guard cannot tell what the statement is scoped to. "
                    "Define it as a string, or extend the guard.",
                )
                self.assertIn(
                    infix,
                    value,
                    f"{source}: {name} = {value!r} is not the {infix} ARN it is used as.",
                )
                self.assertNotEqual(
                    value.rstrip(), "*", f"{source}: {name} resolves to a bare wildcard."
                )
                self.assertFalse(
                    value.endswith(":role/*") or value.endswith(":policy/*"),
                    f"{source}: {name} = {value!r} covers every role or policy in "
                    "the account; scope it to the stack's name prefix.",
                )

    # --- 3 & 4. the permissions boundary condition -----------------------

    def _bounded(self, source):
        found = [
            st
            for st in self.all_statements
            if st.source == source and st.sid == BOUNDED_SID
        ]
        self.assertEqual(
            len(found),
            1,
            f"{source}: expected exactly one {BOUNDED_SID} statement, found "
            f"{len(found)}. This is the statement the permissions boundary hangs "
            "off; without it a created role has no ceiling.",
        )
        return found[0]

    def test_the_role_creating_statement_requires_a_permissions_boundary(self):
        for source in ("powershell", "terraform"):
            st = self._bounded(source)
            self.assertIn(
                BOUNDARY_CONDITION_KEY,
                st.condition_keys(),
                f"{source}: {BOUNDED_SID} has no {BOUNDARY_CONDITION_KEY} "
                "condition. Action scoping alone still lets this role create a "
                "role with no ceiling, attach AdministratorAccess and assume it.",
            )
            self.assertIn(
                "StringEquals",
                st.condition_operators(),
                f"{source}: {BOUNDED_SID} must use StringEquals with "
                f"{BOUNDARY_CONDITION_KEY}, as the AWS delegation example does. "
                f"Found operators {sorted(st.condition_operators())}.",
            )
            values = st.condition_values(BOUNDARY_CONDITION_KEY)
            self.assertEqual(
                len(values),
                1,
                f"{source}: {BOUNDARY_CONDITION_KEY} must name exactly one "
                f"boundary ARN; found {values}.",
            )
            self.assertRegex(
                values[0],
                r"(\$boundaryPolicyArn|local\.permissions_boundary_arn)",
                f"{source}: {BOUNDARY_CONDITION_KEY} must equal the declared "
                f"boundary ARN variable, not {values[0]!r}.",
            )

    def test_the_role_creating_actions_are_all_inside_the_bounded_statement(self):
        for source in ("powershell", "terraform"):
            bounded = set(self._bounded(source).actions)
            missing = MUST_BE_BOUNDED - bounded
            self.assertEqual(
                missing,
                set(),
                f"{source}: {sorted(missing)} are not in {BOUNDED_SID}, so they "
                "are granted without the permissions-boundary condition.",
            )
            escaped = []
            for st in self.all_statements:
                if st.source != source or st.sid == BOUNDED_SID or st.effect != "Allow":
                    continue
                escaped += [a for a in st.actions if a in MUST_BE_BOUNDED]
            self.assertEqual(
                escaped,
                [],
                f"{source}: {escaped} are also granted outside {BOUNDED_SID}, "
                "where no boundary condition applies. One unconditioned copy "
                "reopens the escalation path.",
            )

    def test_every_bounded_action_supports_the_boundary_condition_key(self):
        """A condition key an action does not support denies the call outright."""
        for source in ("powershell", "terraform"):
            st = self._bounded(source)
            unsupported = sorted(set(st.actions) - BOUNDARY_CAPABLE_ACTIONS)
            self.assertEqual(
                unsupported,
                [],
                f"{source}: {unsupported} sit inside {BOUNDED_SID}, but AWS does "
                f"not list {BOUNDARY_CONDITION_KEY} as a supported condition key "
                "for them (Service Authorization Reference, see this file's "
                "docstring). An absent key makes StringEquals false, so every "
                "such call would be denied — an outage, not a control. Move them "
                "to their own ARN-scoped statement.",
            )

    # --- 5. PassRole ------------------------------------------------------

    def test_every_pass_role_grant_names_the_services_it_may_pass_to(self):
        seen = 0
        for st in self.all_statements:
            if st.effect != "Allow" or "iam:PassRole" not in st.actions:
                continue
            seen += 1
            self.assertIn(
                PASS_ROLE_CONDITION_KEY,
                st.condition_keys(),
                f"{st.source} Sid={st.sid}: iam:PassRole is granted with no "
                f"{PASS_ROLE_CONDITION_KEY} condition. Unconditioned PassRole "
                "lets the deploy role hand any in-scope role to any service.",
            )
            self.assertNotIn(
                "*",
                st.resources,
                f"{st.source} Sid={st.sid}: iam:PassRole on Resource \"*\" can "
                "pass any role in the account.",
            )
            raw = st.condition_values(PASS_ROLE_CONDITION_KEY)
            values = [v for v in raw if not v.startswith(("$", "local.", "var."))]
            # The list may come through a variable. Resolve it at its
            # definition rather than letting an unresolved name pass.
            for ref in (v for v in raw if v.startswith(("$", "local.", "var."))):
                name = ref.lstrip("$").split(".")[-1]
                where = self.script if ref.startswith("$") else self.locals_raw
                opener, closer = ("(", ")") if ref.startswith("$") else ("[", "]")
                match = re.search(rf"(?m)^\s*\$?{name}\s*=\s*", where)
                self.assertIsNotNone(
                    match,
                    f"{st.source} Sid={st.sid}: {PASS_ROLE_CONDITION_KEY} names "
                    f"{ref}, which this guard cannot find a definition for.",
                )
                start, stop = balanced(where, match.end(), opener, closer)
                values += QUOTED.findall(where[start:stop])
            self.assertTrue(
                values,
                f"{st.source} Sid={st.sid}: the guard could not resolve which "
                f"services {PASS_ROLE_CONDITION_KEY} names. It will not pass an "
                "unresolved condition.",
            )
            unexpected = sorted(set(values) - set(EXPECTED_PASS_ROLE_SERVICES))
            self.assertEqual(
                unexpected,
                [],
                f"{st.source} Sid={st.sid}: {unexpected} are not services this "
                "repository's Terraform passes a role to. Add the resource that "
                "justifies each one to EXPECTED_PASS_ROLE_SERVICES first.",
            )
        self.assertEqual(
            seen,
            2,
            f"expected one iam:PassRole statement in each source; found {seen}. "
            "Terraform cannot register an ECS task definition without PassRole, "
            "so a missing one is as much a defect as an unconditioned one.",
        )

    # --- 6. service-linked roles -----------------------------------------

    def test_service_linked_role_creation_is_scoped_and_conditioned(self):
        seen = 0
        for st in self.all_statements:
            if "iam:CreateServiceLinkedRole" not in st.actions:
                continue
            seen += 1
            self.assertIn(
                SERVICE_LINKED_CONDITION_KEY,
                st.condition_keys(),
                f"{st.source} Sid={st.sid}: iam:CreateServiceLinkedRole with no "
                f"{SERVICE_LINKED_CONDITION_KEY} condition.",
            )
            self.assertNotIn(
                "*",
                st.resources,
                f"{st.source} Sid={st.sid}: scope it to the aws-service-role/ path.",
            )
            values = self._condition_values(st, SERVICE_LINKED_CONDITION_KEY)
            self.assertTrue(
                values,
                f"{st.source} Sid={st.sid}: the guard could not resolve which "
                f"services {SERVICE_LINKED_CONDITION_KEY} names. It will not "
                "pass an unresolved condition.",
            )
            unexpected = sorted(set(values) - set(EXPECTED_SERVICE_LINKED_SERVICES))
            self.assertEqual(
                unexpected,
                [],
                f"{st.source} Sid={st.sid}: {unexpected} are not services this "
                "stack starts. iam:CreateServiceLinkedRole for a service is a "
                "deliberate widening: add it to "
                "EXPECTED_SERVICE_LINKED_SERVICES, with the resource that "
                "justifies it, first.",
            )
        self.assertEqual(
            seen, 2, f"expected the statement in both sources; found {seen}."
        )

    # --- 7. the deny statements ------------------------------------------

    def test_the_boundary_cannot_be_edited_or_removed(self):
        for source in ("powershell", "terraform"):
            sids = {
                st.sid: st
                for st in self.all_statements
                if st.source == source and st.effect == "Deny"
            }
            for sid, action in REQUIRED_DENY_SIDS.items():
                self.assertIn(
                    sid,
                    sids,
                    f"{source}: the {sid} Deny statement is missing. Without it "
                    "the deploy role can take its own ceiling away, and the "
                    "boundary condition becomes decorative.",
                )
                self.assertIn(
                    action,
                    sids[sid].actions,
                    f"{source}: {sid} no longer denies {action}.",
                )

    # --- 8. the boundary is actually attached ----------------------------

    def test_every_terraform_iam_role_sets_a_permissions_boundary(self):
        missing = []
        for path in tf_source.terraform_files(TERRAFORM_DIR):
            text = tf_source.strip_comments(tf_source.read(path))
            for match in re.finditer(r'resource\s+"aws_iam_role"\s+"([\w-]+)"', text):
                start, stop = balanced(text, match.end(), "{", "}")
                if not re.search(r"(?m)^\s*permissions_boundary\s*=", text[start:stop]):
                    rel = os.path.relpath(path, TERRAFORM_DIR).replace(os.sep, "/")
                    missing.append(f"{rel}:{match.group(1)}")
        self.assertEqual(
            missing,
            [],
            f"these aws_iam_role resources set no permissions_boundary: {missing}. "
            "The deploy role's iam:CreateRole grant is conditioned on "
            f"{BOUNDARY_CONDITION_KEY}, so creating one of these would be denied "
            "and the apply would fail.",
        )

    def test_every_terraform_iam_role_names_the_right_boundary(self):
        """`permissions_boundary = <some other ARN>` is denied at apply time."""
        wrong = []
        for path in tf_source.terraform_files(TERRAFORM_DIR):
            text = tf_source.strip_comments(tf_source.read(path))
            for match in re.finditer(r'resource\s+"aws_iam_role"\s+"([\w-]+)"', text):
                start, stop = balanced(text, match.end(), "{", "}")
                value = field(text[start:stop], "permissions_boundary")
                if value is None:
                    continue  # the previous test reports a missing one
                if value.strip() not in PERMISSIONS_BOUNDARY_REFERENCES:
                    rel = os.path.relpath(path, TERRAFORM_DIR).replace(os.sep, "/")
                    wrong.append(f"{rel}:{match.group(1)} = {value.strip()}")
        self.assertEqual(
            wrong,
            [],
            f"these roles set a permissions_boundary this guard does not "
            f"recognise as the stack's own: {wrong}. It must be one of "
            f"{list(PERMISSIONS_BOUNDARY_REFERENCES)}. The deploy role's "
            f"{BOUNDARY_CONDITION_KEY} condition is an exact string match, so "
            "any other value is denied at apply with no warning.",
        )

    def test_the_boundary_name_agrees_everywhere_it_is_spelled(self):
        """Four files build this ARN independently; they must agree."""
        missing = []
        for rel in BOUNDARY_NAME_SITES:
            path = REPO_ROOT / rel
            if not path.is_file():
                missing.append(f"{rel} (file not found)")
                continue
            if BOUNDARY_NAME_SUFFIX not in path.read_text(encoding="utf-8"):
                missing.append(rel)
        self.assertEqual(
            missing,
            [],
            f"the boundary name suffix {BOUNDARY_NAME_SUFFIX!r} is missing "
            f"from {missing}. The bootstrap script creates the policy under "
            "that name and three Terraform files rebuild its ARN from the same "
            "convention; a rename in one of them produces either NoSuchEntity "
            "on iam:CreateRole or a boundary the condition does not match.",
        )

    def test_the_managed_policies_stay_under_the_aws_size_limit(self):
        """A managed policy over 6144 characters fails at CreatePolicy."""
        #
        # The exact figure comes from the rendered JSON, which only Terraform
        # can produce. Re-measured with `terraform console` on 2026-12-12 after
        # issue #129 added `servicediscovery:UpdateService`, against the longer
        # `prod` name prefix (project `cna`, environment `prod`, region short
        # `use1`, a 44-character generated state bucket and lock table):
        #     deploy_write  -> 3183 JSON chars   (was 3150 before #129)
        #     deploy_iam    -> 3690 JSON chars   (unchanged by #129)
        #     both together -> 6873, which is why they are two policies.
        # Re-measure the same way after changing either document; the proxy
        # below is a tripwire, not the number.
        # Before these two were split apart the single document measured 6650
        # JSON characters and the first `terraform apply` would have failed
        # with LimitExceeded. This check uses the comment-stripped HCL length
        # times a deliberately pessimistic 1.25 as a proxy, so it errs toward
        # failing early; the message says how to get the real number.
        proxy_factor = 1.25
        for name, body in self.tf_policy_bodies.items():
            at = body.find("jsonencode(")
            self.assertGreater(
                at, -1, f"aws_iam_policy.{name} no longer uses jsonencode()."
            )
            start, stop = balanced(body, at, "(", ")")
            lean = "".join(
                line.split("#")[0].strip()
                for line in body[start:stop].splitlines()
            )
            estimate = int(len(lean) * proxy_factor)
            self.assertLess(
                estimate,
                MANAGED_POLICY_CHAR_LIMIT,
                f"aws_iam_policy.{name} renders to roughly {estimate} "
                f"characters ({len(lean)} lean HCL x {proxy_factor}), at or "
                f"over AWS's {MANAGED_POLICY_CHAR_LIMIT}-character limit for a "
                "customer-managed policy. terraform validate does not catch "
                "this; the first apply fails with LimitExceeded. Measure the "
                "real size with `terraform console` on the rendered document, "
                "and split the policy or drop statements. Note the inline "
                "bootstrap copy has a 10240-character limit, so it will NOT "
                "fail first.",
            )

    def test_the_spelled_out_statement_count_is_right_in_both_files(self):
        """Both files say in prose how many scoped IAM statements there are.

        They said "nine" and "eleven" while there were twelve: a stale count
        is how a reader is told a statement was removed when it was not, and
        this repository already treats a spelled-out number as a guard (see
        the COSIGN_VERSION "eight workflow files" convention in CLAUDE.md).
        """
        words = {
            1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six",
            7: "seven", 8: "eight", 9: "nine", 10: "ten", 11: "eleven",
            12: "twelve", 13: "thirteen", 14: "fourteen", 15: "fifteen",
        }
        scoped = len(statements("powershell", self.ps_region))
        self.assertIn(scoped, words, f"{scoped} scoped statements, no word for it")
        expected = f"the {words[scoped]} scoped IAM statements"
        for label, text in (
            (SCRIPT.name, self.script_raw),
            (IDENTITY_TF.name, self.identity_raw),
        ):
            found = re.findall(r"the (\w+) scoped IAM statements", text)
            self.assertTrue(
                found,
                f"{label} no longer says how many scoped IAM statements there "
                f"are. It should say {expected!r} where `iam:*` used to be.",
            )
            for word in found:
                self.assertEqual(
                    word,
                    words[scoped],
                    f"{label} says \"the {word} scoped IAM statements\" but "
                    f"there are {scoped}. Correct the prose, or restore the "
                    "statement that went missing.",
                )

    def _rendered_size(self, sts, count_sids=True):
        """Estimated length of the compact JSON these statements render to.

        Built from the parsed content, not from source characters: the
        source-length proxy used for the Terraform policies cannot be reused
        here, because PowerShell's `Sid      = "X"` source is LONGER than the
        JSON it produces while HCL's is shorter, so one factor cannot serve
        both. This counts what actually reaches the document — each action,
        each canonicalised resource, each condition — plus JSON punctuation.
        Calibrated against the two Terraform policies, whose true rendered
        sizes `terraform console` gives: see
        test_the_estimator_does_not_understate_a_known_document.
        """
        total = len('{"Version":"2012-10-17","Statement":[]}')
        for st in sts:
            total += len('{"Sid":"","Effect":"","Action":[],"Resource":[]},')
            if count_sids:
                total += len(st.sid or "")
            else:
                total -= len('"Sid":"",')
            total += len(st.effect or "")
            total += sum(len(a) + 3 for a in st.actions)
            total += sum(_widened(r) + 3 for r in self._resources(st))
            if st.condition_raw:
                # Condition syntax is near-identical in JSON, HCL and
                # PowerShell once whitespace is gone.
                total += len(re.sub(r"\s+", "", st.condition_raw)) + len('"Condition":,')
        return total

    #: `terraform console` on the rendered documents, prod values.
    #: 2026-12-12: deploy_write 3183, deploy_iam 3690.
    #: 2026-12-13, re-measured after the acm-pca grant and the ecs.amazonaws.com
    #: PassRole service were added: 3632 and 3710. The deltas are exactly the
    #: thirteen action strings (+449) and the one service string (+20) as
    #: compact JSON array entries, which is also what confirms the re-measured
    #: run used the same literal lengths as the original one.
    KNOWN_RENDERED = {"deploy_write": 3632, "deploy_iam": 3710}

    def test_the_estimator_does_not_understate_a_known_document(self):
        """The estimator must err high, or the limit checks below are useless."""
        for name, actual in self.KNOWN_RENDERED.items():
            estimate = self._rendered_size(
                statements("terraform", self.tf_policy_bodies[name])
            )
            self.assertGreaterEqual(
                estimate,
                actual,
                f"the estimator puts aws_iam_policy.{name} at {estimate} "
                f"characters but `terraform console` measured {actual}. An "
                "estimator that understates turns the limit checks into "
                "decoration. Re-derive it.",
            )
            self.assertLess(
                estimate,
                actual * 2,
                f"the estimator puts aws_iam_policy.{name} at {estimate} "
                f"against a measured {actual}: so pessimistic it will fail on "
                "a document that fits. Re-derive it.",
            )

    def test_the_inline_and_boundary_documents_stay_under_their_limits(self):
        """Issue #129 item 5: BOTH documents, not only the managed policies.

        The managed policies are checked above. The bootstrap script's two
        documents have their own ceilings and nothing asserted them: the
        inline role policy is capped at 10240 characters and the boundary is a
        customer-managed policy capped at 6144 (IAM quotas, read 2026-12-12,
        https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_iam-quotas.html).
        Both splice in `$iamScopedStatements`, so both grow with it.
        """
        # Worst case: the optional certificate grant is present in both.
        scoped = statements("powershell", self.ps_region) + statements(
            "powershell", self.ps_certificate_region
        )
        cases = (
            (
                "the inline bootstrap policy ($bootstrapPolicy)",
                # The optional vendor ECR read (AWS #174) is spliced into the
                # inline policy only; the boundary already allows ecr:*.
                statements("powershell", self.ps_bootstrap_region)
                + scoped
                + statements("powershell", self.ps_vendor_image_region),
                INLINE_POLICY_CHAR_LIMIT,
            ),
        )
        boundary_own = statements("powershell", self._boundary_region())
        cases = [(label, self._rendered_size(sts), limit) for label, sts, limit in cases]
        # The boundary splices the scoped statements in without their Sids
        # (Remove-StatementSid); its own statements are counted as written.
        cases.append(
            (
                "the permissions boundary ($boundaryPolicyDocument)",
                self._rendered_size(boundary_own)
                + self._rendered_size(scoped, count_sids=False)
                - len('{"Version":"2012-10-17","Statement":[]}'),
                MANAGED_POLICY_CHAR_LIMIT,
            )
        )
        for label, estimate, limit in cases:
            self.assertLess(
                estimate,
                limit,
                f"{label} renders to roughly {estimate} characters, at or over AWS's {limit}-character "
                "limit. Neither `terraform validate` nor the managed-policy "
                "check above catches this; the bootstrap run fails with "
                "LimitExceeded on iam put-role-policy or iam create-policy.",
            )

    def _boundary_region(self):
        marker = "$boundaryPolicyDocument = "
        at = self.script.find(marker)
        self.assertGreater(at, -1, f"{SCRIPT.name} no longer builds the boundary")
        start, stop = balanced(self.script, at + len(marker), "{", "}")
        # Inside the outer brace, or the whole literal reads as one statement.
        return self.script[start + 1:stop - 1]

    def test_only_the_api_task_role_can_use_the_discovery_boundary_grant(self):
        grants = [
            st for st in statements("powershell", self._boundary_region())
            if st.effect == "Allow" and any(
                action.lower() in {"sts:assumerole", "sts:*", "*"} for action in st.actions
            )
        ]
        self.assertEqual(len(grants), 1)
        grant = grants[0]
        self.assertEqual(grant.actions, ["sts:AssumeRole"])
        self.assertEqual(self._resources(grant), ("arn:<partition>:iam::????????????:role/CNA-Assessment-Scanner",))
        self.assertEqual(grant.condition_operators(), {"ArnEquals"})
        self.assertEqual(grant.condition_keys(), {"aws:PrincipalArn"})
        self.assertEqual(
            [self._resolve("powershell", value) for value in grant.condition_values("aws:PrincipalArn")],
            ["arn:<partition>:iam::<account>:role/<prefix>-ecs-api-task"],
        )

    def test_boundary_enforces_host_exclusions_independently_of_the_api_role(self):
        deny = [
            st for st in statements("powershell", self._boundary_region())
            if st.effect == "Deny" and st.actions == ["sts:AssumeRole"]
        ]
        self.assertEqual([self._resources(st) for st in deny], [
            ("arn:<partition>:iam::<account>:role/*",),
            ("*",),
        ])
        self.assertFalse(deny[0].condition_raw)
        self.assertIn('if ($VendorHostedDiscovery) {', self._boundary_region())
        self.assertIn('"aws:ResourceOrgID" = \'${aws:PrincipalOrgID}\'', deny[1].condition_raw)

    # --- 9. the bootstrap replaces rather than skips ---------------------

    def test_the_bootstrap_replaces_an_existing_boundary(self):
        self.assertIn(
            "create-policy-version",
            self.script,
            "the bootstrap only calls iam create-policy for the boundary. That "
            "call FAILS when a policy of that name already exists, so re-running "
            "on an installed client would leave the old, wider boundary in place. "
            "Re-version it and set the new version as default.",
        )
        self.assertIn(
            "--set-as-default",
            self.script,
            "a new boundary version that is not set as default changes nothing.",
        )
        self.assertIn(
            "delete-policy-version",
            self.script,
            "IAM allows at most five versions per managed policy; without pruning "
            "the oldest, a re-run eventually fails with LimitExceeded.",
        )

    def test_the_bootstrap_attaches_the_boundary_to_the_deploy_role(self):
        self.assertIn(
            "--permissions-boundary",
            self.script,
            "the bootstrap creates the deploy role without a permissions "
            "boundary, so the role Terraform later manages would drift.",
        )
        self.assertIn(
            "put-role-permissions-boundary",
            self.script,
            "an already-existing deploy role (a client installed before AWS "
            "ARCH-10) never gains the boundary on a re-run.",
        )

    def test_the_boundary_document_reuses_the_scoped_iam_statements(self):
        marker = "$boundaryPolicyDocument = "
        at = self.script.find(marker)
        self.assertGreater(
            at,
            -1,
            f"{SCRIPT.name} no longer builds $boundaryPolicyDocument; nothing "
            "creates the ceiling the condition points at.",
        )
        start, stop = balanced(self.script, at + len(marker), "{", "}")
        body = self.script[start:stop]
        self.assertIn(
            "$iamScopedStatements",
            body,
            "the boundary document does not include $iamScopedStatements, so the "
            "ceiling omits the Deny statements. A role created under it could "
            "then edit the boundary or create IAM users.",
        )

    # --- 10. the two copies agree, over the WHOLE document ---------------

    def _resolve(self, source, token):
        """One token from either copy, expanded and canonicalised."""
        if source == "powershell":
            return _canonical(_resolve_ps(token, self.script))
        return _canonical(_resolve_tf(token, self.locals_raw))

    def _resources(self, st):
        """One statement's resources, canonicalised, sorted."""
        return tuple(sorted(self._resolve(st.source, t) for t in st.resources))

    def _condition_values(self, st, key):
        """One condition key's values, list variables expanded, canonicalised.

        A list reaches the policy through a variable on both sides
        (`$passRoleServices`, `local.deploy_pass_role_services`), so a textual
        comparison would compare two names rather than two lists.
        """
        out = []
        for token in st.condition_values(key):
            if token.startswith("$"):
                items = list_literal(self.script, token[1:], "(", ")")
            elif token.startswith(("local.", "var.")):
                name = token.split(".", 1)[1]
                items = list_literal(self.locals_raw, name, "[", "]")
            else:
                items = None
            if items is None:
                out.append(self._resolve(st.source, token))
            else:
                out += [self._resolve(st.source, item) for item in items]
        return tuple(sorted(out))

    def _document(self, source):
        """Every statement of one copy, keyed by Sid."""
        out = {}
        for st in self.all_statements:
            if st.source != source:
                continue
            self.assertIsNotNone(
                st.sid,
                f"{source}: a statement has no Sid, so the two copies cannot be "
                "matched up. Every statement in both copies must be named.",
            )
            self.assertNotIn(
                st.sid,
                out,
                f"{source}: Sid {st.sid!r} appears twice. Sids are this guard's "
                "only way to pair the two copies' statements.",
            )
            entry = {
                "Effect": st.effect,
                "Action": tuple(sorted(st.actions)),
                "Resource": self._resources(st),
                "ConditionKeys": tuple(sorted(st.condition_keys())),
                "ConditionOperators": tuple(sorted(st.condition_operators())),
            }
            for key in sorted(st.condition_keys()):
                entry[f"Condition[{key}]"] = self._condition_values(st, key)
            out[st.sid] = entry
        return out

    def test_every_resource_in_both_copies_resolves(self):
        """An unresolved reference would make the comparison below vacuous."""
        unresolved = []
        for source in ("powershell", "terraform"):
            for st in self.all_statements:
                if st.source != source:
                    continue
                for token, value in zip(st.resources, self._resources(st)):
                    if UNRESOLVED.search(value):
                        unresolved.append(f"{source} Sid={st.sid}: {token} -> {value}")
        self.assertEqual(
            unresolved,
            [],
            "these Resource entries still contain an unresolved reference after "
            f"the guard expanded them: {unresolved}. The two copies are compared "
            "on the canonical ARN, so a reference this guard cannot resolve is a "
            "resource it cannot compare — and a drift it would miss. Define the "
            "value as a literal string at script or locals scope, or extend "
            "PS_LEAF_VARIABLES / CANONICAL_REWRITES to cover it.",
        )

    def test_the_powershell_and_terraform_copies_declare_the_same_document(self):
        """The whole policy, not only the statements that mention iam:.

        This compared IAM statements alone until issue #129. `InfraManagement`
        mentions no `iam:` action, so twelve `servicediscovery:*` actions sat in
        the Terraform copy and not in the PowerShell one while the guard passed.
        On a fresh account the inline copy is the role's only grant until the
        first apply, so that drift was a failed apply, not a cosmetic one.
        """
        ps = self._document("powershell")
        tf = self._document("terraform")
        self.assertEqual(
            sorted(key for entry in ps.values() for key in entry),
            sorted(key for entry in tf.values() for key in entry),
            "the two copies compare different sets of fields; one has a "
            "condition key the other does not, or a statement name differs.",
        )
        self.assertEqual(
            sorted(ps),
            sorted(tf),
            "the inline bootstrap policy and the Terraform-managed policies no "
            "longer carry the same statements. They are two copies of one grant: "
            "the bootstrap one is live until the first apply attaches the managed "
            "ones, so drift means the role's real permissions depend on which ran "
            f"last.\n  only in PowerShell: {sorted(set(ps) - set(tf))}"
            f"\n  only in Terraform:  {sorted(set(tf) - set(ps))}",
        )
        for sid in sorted(ps):
            for part in sorted(set(ps[sid]) | set(tf[sid])):
                mine, theirs = ps[sid].get(part), tf[sid].get(part)
                if mine == theirs:
                    continue
                if part == "Effect" or mine is None or theirs is None:
                    only_ps, only_tf = mine, theirs
                else:
                    only_ps = sorted(set(mine) - set(theirs))
                    only_tf = sorted(set(theirs) - set(mine))
                self.fail(
                    f"statement {sid}: {part} differs between the bootstrap "
                    "script and the Terraform module.\n"
                    f"  only in PowerShell: {only_ps}\n"
                    f"  only in Terraform:  {only_tf}\n"
                    "Two copies of one security policy that can drift is the "
                    "defect; reconcile them in the same change set. Resources are "
                    "compared after canonicalisation, so a difference here is a "
                    "real difference, not a spelling."
                )

    def _state_purge_grants(self, sts):
        """(source, Sid, action, resource) for every Allow that could purge state."""
        return [
            (st.source, st.sid, action, resource)
            for st in sts
            if st.effect == "Allow"
            for action in _granted_purge_actions(st.actions)
            for resource in self._resources(st)
            if _targets_state_backend(resource)
        ]

    def test_no_allow_statement_can_purge_the_state_backend(self):
        """AWS #200 (Azure #162): no steady-state purge right on state.

        The deploy role used to hold s3:DeleteObjectVersion on every state
        object and a `DeleteEnvironmentStateBackend` statement (DeleteBucket,
        DeleteObjectVersion, DeleteTable) conditioned on a tag the role always
        carries. A compromised or mistaken deploy could therefore erase every
        recoverable state version. Deleting the current object stays allowed;
        it only writes a delete marker on the versioned bucket.
        """
        self.assertEqual(
            self._state_purge_grants(self.all_statements),
            [],
            "an Allow statement lets the deploy role purge the Terraform state "
            "backend. Backend deletion is a deliberate owner action with the "
            "owner's own credentials (see 330 destroy-backend); remove the action.",
        )

    def test_the_state_purge_guard_catches_a_reintroduced_grant(self):
        """The guard above fires on the shapes it exists to refuse."""
        partition = "${data.aws_partition.current.partition}"
        objects = f"arn:{partition}:s3:::${{var.tfstate_bucket_name}}/${{var.environment}}/*"
        table = (
            f"arn:{partition}:dynamodb:${{data.aws_region.current.name}}:"
            "${data.aws_caller_identity.current.account_id}:table/${var.tfstate_lock_table_name}"
        )

        def statement(action, resource):
            body = (
                'Sid = "X"\nEffect = "Allow"\n'
                f'Action = ["{action}"]\nResource = ["{resource}"]\n'
            )
            return Statement("terraform", body)

        for action, resource in (
            ("s3:DeleteObjectVersion", objects),
            ("s3:*", "*"),
            ("dynamodb:Delete*", table),
            ("s3:DeleteBucket", "arn:aws:s3:::*"),
            ("s3:DeleteBucket", f"arn:{partition}:s3:::*-tfstate-*"),
            ("s3:DeleteObjectVersion", f"arn:{partition}:s3:::*/${{var.environment}}/workload.tfstate"),
            ("dynamodb:DeleteTable", "arn:aws:dynamodb:*:*:table/*"),
            # Names no sample carries: a prod table and a custom backend bucket.
            ("dynamodb:DeleteTable", "arn:aws:dynamodb:*:*:table/cna-prod-tfstate-*"),
            ("dynamodb:DeleteTable", "arn:aws-us-gov:dynamodb:*:*:*"),
            ("dynamodb:DeleteTable", "arn:aws:*:*:*:*"),
            ("dynamodb:DeleteTable", "*"),
            ("s3:DeleteBucket", "arn:aws:s3:::customer-*"),
            ("s3:PutBucketPolicy", "arn:aws:s3:::customer-state"),
            # A leading wildcard is not confined to an application family.
            ("s3:DeleteObjectVersion", f"arn:{partition}:s3:::*-artifacts-*/*"),
        ):
            with self.subTest(action=action, resource=resource):
                self.assertTrue(self._state_purge_grants([statement(action, resource)]))
        self.assertEqual(self._state_purge_grants([statement("s3:DeleteObject", objects)]), [])
        for family in APPLICATION_BUCKET_FAMILIES:
            confined = f"arn:{partition}:s3:::${{var.name_prefix}}-{family}-*/*"
            with self.subTest(confined=confined):
                self.assertEqual(self._state_purge_grants([statement("s3:*", confined)]), [])

    def test_the_backend_cannot_be_named_into_an_application_bucket_pattern(self):
        """AWS #200: DeploymentBuckets grants s3:* on <prefix>-artifacts-* and
        -logs-*, and 330 sweeps every version from those and -static-*; this
        guard does not attribute those families to the backend. Both inputs
        must therefore refuse a backend name inside them, or one that is a
        prefix of them."""
        ps1 = read(SCRIPT, "bootstrap script")
        tf = read(IDENTITY_TF.parent / "variables.tf", "identity variables")
        families = ", ".join(f'"{f}"' for f in APPLICATION_BUCKET_FAMILIES)
        self.assertIn(f"for family in [{families}] :", tf)
        self.assertIn('!startswith(var.tfstate_bucket_name, "${var.name_prefix}-${family}-")', tf)
        self.assertIn('!startswith("${var.name_prefix}-${family}-", var.tfstate_bucket_name)', tf)
        for suffix in APPLICATION_BUCKET_FAMILIES:
            with self.subTest(suffix=suffix):
                self.assertIn(f'"$ProjectName-$Environment-$RegionShort-{suffix}-"', ps1)
        self.assertIn("$applicationBucketPrefix.StartsWith($TfstateBucket", ps1)

    def test_the_boundary_denies_purging_state_versions(self):
        """AWS #200: the Allow guard above is not enough on its own.

        IamManagedPolicyLifecycle lets the deploy role publish a new version
        of its own managed policies, and the boundary's ceiling allows `s3:*`,
        so a removed grant could be put back. The owner-controlled boundary
        therefore carries an explicit Deny of the version-destroying actions
        on the state bucket and every object in it, and of the bucket-policy
        writes that could hand those actions to a principal outside the
        boundary. The Deny names the exact bucket: a trailing wildcard would
        also catch any bucket whose name starts with the state bucket's.
        """
        required = {
            a.lower() for a in STATE_BACKEND_PURGE_ACTIONS if a.startswith("s3:")
        }
        bucket, state_object = STATE_BACKEND_SAMPLE_ARNS[0], STATE_BACKEND_SAMPLE_ARNS[1]
        bucket = bucket.replace("<statebucket>", "cna-dev-tfstate")
        state_object = state_object.replace("<statebucket>", "cna-dev-tfstate")
        covered = set()
        for st in statements("powershell", self._boundary_region()):
            if st.effect != "Deny" or st.condition_raw:
                continue
            patterns = [r.replace("<statebucket>", "cna-dev-tfstate") for r in self._resources(st)]
            for neighbour in ("cna-dev-tfstate-artifacts-x", "cna-dev-tfstatex"):
                self.assertFalse(
                    any(fnmatch.fnmatchcase(f"arn:<partition>:s3:::{neighbour}", p) for p in patterns),
                    f"a boundary Deny on the state bucket also matches the bucket "
                    f"{neighbour!r}; name the bucket and `<bucket>/*` exactly.",
                )
            if all(any(fnmatch.fnmatchcase(arn, p) for p in patterns) for arn in (bucket, state_object)):
                covered |= {a.lower() for a in st.actions}
        self.assertEqual(
            required - covered,
            set(),
            "the permissions boundary no longer denies these state-purge "
            "actions on the state bucket and its objects; the deploy role "
            "could re-grant them to itself through its own managed policies.",
        )

    def test_state_lock_operations_require_one_of_the_four_exact_keys(self):
        expected = {
            f"<statebucket>/<env>/{stack}.tfstate{suffix}"
            for stack in ("platform", "workload")
            for suffix in ("", "-md5")
        }
        locks = [st for st in self.all_statements if st.sid == "EnvironmentStateLockItems"]
        self.assertEqual({st.source for st in locks}, {"powershell", "terraform"})
        for lock in locks:
            with self.subTest(source=lock.source):
                self.assertEqual(set(lock.actions), {
                    "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"
                })
                self.assertEqual(lock.condition_operators(), {"ForAllValues:StringEquals", "Null"})
                self.assertEqual(set(self._condition_values(lock, "dynamodb:LeadingKeys")), expected)
                self.assertRegex(
                    lock.condition_raw,
                    r'Null\s*=\s*@?\{\s*"dynamodb:LeadingKeys"\s*=\s*"false"\s*\}',
                )

    def test_both_copies_carry_every_statement_the_other_does(self):
        """A count check, so a parser that sees nothing cannot pass silently."""
        ps = self._document("powershell")
        tf = self._document("terraform")
        self.assertGreaterEqual(
            len(ps),
            20,
            f"only {len(ps)} statements were parsed out of the bootstrap script; "
            "the parser is not seeing the policy and every comparison above "
            "would pass vacuously.",
        )
        self.assertEqual(len(ps), len(tf))

    # --- CloudFront standard logging v2 (AWS #167) -------------------------

    #: What the security module's v2 delivery needs from the deploy role,
    #: from the CloudFront and CloudWatch Logs pages (read 2026-12-26):
    #: https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging.html
    #: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-V2-S3.html
    #: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudfront.html
    EDGE_LOG_DELIVERY_ACTIONS = (
        "logs:PutDeliverySource",
        "logs:GetDeliverySource",
        "logs:DeleteDeliverySource",
        "logs:DescribeDeliverySources",
        "logs:PutDeliveryDestination",
        "logs:GetDeliveryDestination",
        "logs:DeleteDeliveryDestination",
        "logs:DescribeDeliveryDestinations",
        "logs:PutDeliveryDestinationPolicy",
        "logs:GetDeliveryDestinationPolicy",
        "logs:DeleteDeliveryDestinationPolicy",
        "logs:CreateDelivery",
        "logs:GetDelivery",
        "logs:DeleteDelivery",
        "logs:UpdateDeliveryConfiguration",
        "logs:DescribeDeliveries",
        "logs:TagResource",
        "logs:UntagResource",
        "logs:ListTagsForResource",
        "cloudfront:AllowVendedLogDeliveryForResource",
    )
    #: Bucket actions on the edge log bucket: its policy (the v2 grant to
    #: delivery.logs.amazonaws.com) and its ownership controls (ACLs off).
    EDGE_LOG_BUCKET_ACTIONS = (
        "s3:PutBucketPolicy",
        "s3:GetBucketPolicy",
        "s3:DeleteBucketPolicy",
        "s3:PutBucketOwnershipControls",
        "s3:GetBucketOwnershipControls",
    )
    EDGE_LOG_BUCKET = "arn:<partition>:s3:::<prefix>-logs-*"

    @staticmethod
    def _covers(patterns, action):
        return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in patterns)

    def _edge_log_documents(self):
        return {
            "powershell bootstrap": [s for s in self.all_statements if s.source == "powershell"],
            "terraform policies": [s for s in self.all_statements if s.source == "terraform"],
            "powershell boundary": statements("powershell", self._boundary_region()),
        }

    def test_the_deploy_role_can_manage_cloudfront_standard_logging_v2(self):
        """AWS #167 moved CloudFront access logs to vended log delivery. A
        grant that loses any of these fails the first apply, not the plan."""
        for label, sts in self._edge_log_documents().items():
            # Only an unconditioned Allow counts: a condition (for example
            # aws:RequestedRegion outside us-east-1) can deny the real call,
            # and this test does not evaluate condition values.
            allows = [s for s in sts if s.effect == "Allow" and not s.condition_raw]
            denies = [s for s in sts if s.effect == "Deny"]
            for action in self.EDGE_LOG_DELIVERY_ACTIONS:
                with self.subTest(document=label, action=action):
                    self.assertTrue(
                        any(
                            self._covers(s.actions, action) and "*" in self._resources(s)
                            for s in allows
                        ),
                        f"{label}: no unconditioned Allow on Resource \"*\" covers {action}.",
                    )
                    self.assertFalse(
                        any(self._covers(s.actions, action) for s in denies),
                        f"{label}: a Deny covers {action}.",
                    )
            for action in self.EDGE_LOG_BUCKET_ACTIONS:
                with self.subTest(document=label, action=action):
                    self.assertTrue(
                        any(
                            self._covers(s.actions, action)
                            and any(
                                fnmatch.fnmatchcase(self.EDGE_LOG_BUCKET, r)
                                for r in self._resources(s)
                            )
                            for s in allows
                        ),
                        f"{label}: no unconditioned Allow covers {action} on the edge log bucket.",
                    )
                    # The AWS #200 boundary Deny on bucket-policy writes is
                    # scoped to the state bucket; only a Deny that reaches the
                    # edge log bucket blocks this grant.
                    self.assertFalse(
                        any(
                            self._covers(s.actions, action)
                            and any(
                                fnmatch.fnmatchcase(self.EDGE_LOG_BUCKET, r)
                                for r in self._resources(s)
                            )
                            for s in denies
                        ),
                        f"{label}: a Deny covers {action} on the edge log bucket.",
                    )

    def test_the_identity_module_names_the_v2_actions_it_relies_on(self):
        """The grant is a wildcard (logs:*, cloudfront:*); the comment says
        which v2 actions depend on it, so narrowing it is a visible decision."""
        self.assertIn("cloudfront:AllowVendedLogDeliveryForResource", self.identity_raw)
        self.assertIn("logs:PutDeliverySource", self.identity_raw)

    def test_the_vendor_ecr_read_is_optional_read_only_and_scoped(self):
        """AWS #174: CI verifies the vendor ECR copies under the deploy role.

        Both copies grant it only when a vendor repository is configured, the
        repository statement reads only that repository, and nothing in
        either copy grants an ECR write (push, delete, repository policy).
        """
        self.assertRegex(
            self.identity,
            r"local\.vendor_image_repository_arn\s*==\s*null\s*\?\s*\[\]\s*:\s*\[\s*\{\s*Sid\s*=\s*\"VendorImageRegistryAuth\"",
            "the Terraform ECR read must be absent when vendor_image_repository is unset",
        )
        self.assertRegex(
            self.ps_vendor_image_region,
            r"^\s*if\s*\(\$VendorEcrRepository\)\s*\{",
            "the bootstrap ECR read must be absent unless -VendorEcrRepository is passed",
        )
        expected = {
            "ecr:BatchCheckLayerAvailability",
            "ecr:BatchGetImage",
            "ecr:DescribeImages",
            "ecr:GetDownloadUrlForLayer",
            "ecr:ListImages",
        }
        for source in ("powershell", "terraform"):
            by_sid = {
                s.sid: s for s in self.all_statements if s.source == source
            }
            auth = by_sid["VendorImageRegistryAuth"]
            self.assertEqual(set(auth.actions), {"ecr:GetAuthorizationToken"}, source)
            read = by_sid["VendorImageRepositoryRead"]
            self.assertEqual(set(read.actions), expected, source)
            self.assertEqual(
                [_canonical(r) for r in read.resources], ["<vendorrepo>"], source
            )
            ecr = {
                a
                for s in self.all_statements
                if s.source == source and s.effect == "Allow"
                for a in s.actions
                if a.lower().startswith("ecr:")
            }
            self.assertEqual(ecr, expected | {"ecr:GetAuthorizationToken"}, source)


if __name__ == "__main__":
    unittest.main()
