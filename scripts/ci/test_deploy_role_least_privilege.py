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
 10. The PowerShell and Terraform copies grant the same IAM actions under the
     same statement names.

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

import os
import re
import unittest
from pathlib import Path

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

# AWS's size limit for a customer-managed policy, whitespace excluded.
MANAGED_POLICY_CHAR_LIMIT = 6144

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
EXPECTED_PASS_ROLE_SERVICES = {
    "ecs-tasks.amazonaws.com": "modules/identity aws_iam_role.ecs_task_execution, .ecs_task",
    "monitoring.rds.amazonaws.com": "modules/database aws_iam_role.monitoring",
    "vpc-flow-logs.amazonaws.com": "environments/*/platform aws_iam_role.flow",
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
    return path.read_text(encoding="utf-8")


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
    """Blank out `#` comments so a commented-out action is never counted."""
    out = []
    for line in text.splitlines():
        hashed = line.find("#")
        if hashed >= 0 and line[:hashed].count('"') % 2 == 0:
            line = line[:hashed]
        out.append(line)
    return "\n".join(out)


def field(fragment, key):
    """The raw text of `key = <value>`, value being a list, map or scalar."""
    match = re.search(rf"(?m)^\s*{key}\s*=\s*", fragment)
    if not match:
        return None
    rest = fragment[match.end() :]
    stripped = rest.lstrip()
    lead = len(rest) - len(stripped)
    if stripped.startswith("@("):
        start, stop = balanced(rest, lead, "(", ")")
        return rest[start:stop]
    if stripped.startswith("("):
        start, stop = balanced(rest, lead, "(", ")")
        return rest[start:stop]
    if stripped.startswith("["):
        start, stop = balanced(rest, lead, "[", "]")
        return rest[start:stop]
    if stripped.startswith("@{") or stripped.startswith("{"):
        start, stop = balanced(rest, lead, "{", "}")
        return rest[start:stop]
    return rest.split("\n", 1)[0].strip()


def _is_reference(token):
    """True for a PowerShell variable or an HCL local/var reference."""
    return token.startswith(("$", "local.", "var.", "data."))


def tokens(raw):
    """Quoted strings plus bare variable/local references, in order."""
    if raw is None:
        return []
    quoted = QUOTED.findall(raw)
    bare = re.findall(r"(?<![\"\w.])(\$[A-Za-z_][\w]*|local\.[\w]+|var\.[\w]+)", raw)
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

    @property
    def iam_actions(self):
        return [a for a in self.actions if a.startswith("iam:") or a == "*"]

    def condition_keys(self):
        if not self.condition_raw:
            return set()
        return {
            k
            for k in QUOTED.findall(self.condition_raw)
            if ":" in k and not k.endswith(".amazonaws.com")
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
    """Every `{...}` block in `region` that assigns a Sid."""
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
        body = region[start:stop]
        if re.search(r"(?m)^\s*Sid\s*=", body):
            found.append(Statement(source, body))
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


class DeployRoleLeastPrivilegeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.script_raw = read(SCRIPT, "bootstrap script")
        cls.script = strip_comments(cls.script_raw)
        cls.identity_raw = read(IDENTITY_TF, "identity module")
        cls.identity = strip_comments(cls.identity_raw)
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
        for path in sorted(TERRAFORM_DIR.rglob("*.tf")):
            text = strip_comments(path.read_text(encoding="utf-8"))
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
        for path in sorted(TERRAFORM_DIR.rglob("*.tf")):
            text = strip_comments(path.read_text(encoding="utf-8"))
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
        # can produce. Measured with `terraform console` on 2026-12-12 against
        # the longer `prod` name prefix:
        #     deploy_write  2825 lean HCL chars -> 3150 JSON chars  (x1.115)
        #     deploy_iam    3222 lean HCL chars -> 3538 JSON chars  (x1.098)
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

    # --- 10. the two copies agree ----------------------------------------

    def test_the_powershell_and_terraform_copies_grant_the_same_iam_actions(self):
        def inventory(source):
            out = {}
            for st in self.all_statements:
                if st.source != source or st.sid is None:
                    continue
                if not st.iam_actions and st.effect == "Allow":
                    continue
                if st.effect == "Deny" and not st.iam_actions:
                    continue
                out[st.sid] = (st.effect, tuple(sorted(st.actions)))
            return out

        ps = inventory("powershell")
        tf = inventory("terraform")
        self.assertEqual(
            sorted(ps),
            sorted(tf),
            "the inline bootstrap policy and the Terraform-managed policy no "
            "longer carry the same IAM statements. They are two copies of one "
            "grant: the bootstrap one is live until the first apply attaches the "
            "managed one, so drift means the role's real permissions depend on "
            f"which ran last.\n  only in PowerShell: {sorted(set(ps) - set(tf))}"
            f"\n  only in Terraform:  {sorted(set(tf) - set(ps))}",
        )
        for sid in sorted(ps):
            self.assertEqual(
                ps[sid],
                tf[sid],
                f"statement {sid} differs between the bootstrap script and the "
                f"Terraform module.\n  PowerShell: {ps[sid]}\n  Terraform:  {tf[sid]}",
            )


if __name__ == "__main__":
    unittest.main()
