"""Offline guard: workflow 100 only ever asserts what the bootstrap grants.

Issue #130, the AWS mirror of Azure ARCH-04 (Azure issue #47, Azure PR #92).
On Azure, `100-validate-prereqs` warned about a role (`User Access
Administrator`) that `Initialize-CnaGitHubSecrets.ps1` grants to nobody, so
every correctly bootstrapped client got a permanent false warning; and the one
real requirement printed an `::error::` with no `exit 1`, so the step reported a
failure and passed. The cause of both was the same: nobody had ever compared the
preflight's assertions against the bootstrap's grants. This guard makes that
comparison for the AWS appliance.

The AWS shape of the three Azure defects, and what is asserted about each:

 1. **Fatal, not advisory.** The AWS deploy-write branch had the identical
    no-`exit 1` defect, and so did both branches of the CloudFront prefix-list
    check. `test_every_fatal_finding_reaches_the_exit` reads the step's shell
    line by line and requires every `::error::` to be followed by
    `ACCESS_FAILED=1` or by an `exit 1`, and requires the step to end on the
    flag. Per annotation, not once per file: "ACCESS_FAILED=1 appears
    somewhere" is exactly the assertion that would have missed the original.

 2. **A lookup that cannot tell "absent" from "cannot ask" must never fail a
    build.** Azure's was a Microsoft Graph query the deploy identity could not
    make. The AWS analogue is not a different identity but a swallowed error:
    `aws ... 2>/dev/null || echo ""` makes AccessDenied read exactly like "the
    policy is not attached". `test_no_lookup_swallows_its_own_failure` forbids
    that shape on every `aws iam` call in the step, and
    `test_a_refused_lookup_is_unverified_rather_than_a_failure` requires the
    unverified path to exist and to warn.

    The positive half matters just as much: making a check fatal on a call the
    deploy role cannot make would be the same defect inverted.
    `test_every_cli_call_is_backed_by_a_bootstrap_grant` maps every `aws`
    command in the step to its IAM action and requires the bootstrap to grant
    it. That is what licenses the fatal checks.

 3. **Nothing is asserted that the bootstrap does not provide.**
    `test_every_asserted_policy_is_one_the_bootstrap_puts_on_the_role` compares
    the policy-name fragments the step looks for against the policy names the
    bootstrap and the identity module actually create, and
    `test_the_checked_role_is_inside_the_granted_arn_family` checks that the
    role being queried falls inside the ARN family the IAM read grant is scoped
    to — the AWS equivalent of Azure's subscription/resource-group scope check.
    `test_the_advisory_policies_are_ones_the_bootstrap_attaches_to_nothing` is
    the inverse: the three broad AWS-managed policies the step warns about must
    stay ones the bootstrap attaches to nothing, so the warning can never become
    a permanent false report.

Sources, read 2026-12-12:
  AWS CLI User Guide, "Understand return codes" -
  https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-returncodes.html
    exit 0 only when "The service responded with an HTTP response status code of
    200"; 254 when "the service returned an error"; 255 when "The command
    failed." So a non-zero exit distinguishes a refused call from an absent
    policy, which is what the unverified path rests on.
  AWS Service Authorization Reference, IAM -
  https://docs.aws.amazon.com/service-authorization/latest/reference/list_identityandaccessmanagement.html
    `ListAttachedRolePolicies`, `ListRolePolicies` and `GetRole` exist and take
    the `role` resource type, so they can be scoped to a role ARN family.
  Amazon S3 API Reference, HeadBucket -
  https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadBucket.html
    "To use this operation, you must have permissions to perform the
    `s3:ListBucket` action." There is no `s3:HeadBucket` action; hence the
    override in CLI_ACTION_OVERRIDES below.
  AWS STS API Reference, GetCallerIdentity -
  https://docs.aws.amazon.com/STS/latest/APIReference/API_GetCallerIdentity.html
    "No permissions are required to perform this operation." Hence
    NO_PERMISSION_REQUIRED.

Standard library plus PyYAML, which 300-validate already installs. The
PowerShell side is read with the parser in test_deploy_role_least_privilege.py,
so the bootstrap's own prose about a policy is never mistaken for a grant.
"""

import re
import sys
import unittest
from fnmatch import fnmatch
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_deploy_role_least_privilege import (  # noqa: E402
    IDENTITY_TF,
    SCRIPT,
    balanced,
    read,
    statements,
    strip_comments,
)

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
PREREQS = WORKFLOWS / "100-validate-prereqs.yml"

#: The step the whole guard is about. Named, not guessed: if it is renamed this
#: guard fails loudly rather than finding nothing and passing.
ACCESS_STEP = "Verify AWS access"
JOB = "validate"

#: The one shell function every policy assertion goes through, so the fragment
#: and whether the finding is fatal are its arguments rather than scattered text.
CHECKER = "check_role_policy"
_CHECKER_CALL = re.compile(r"(?:^|\s)%s\s+(?P<args>.+)$" % re.escape(CHECKER))
_TOKEN = re.compile(r'"([^"]*)"|(\S+)')

#: The exact shape that hid Azure's defect and this one: an `aws` call whose
#: failure is turned into a value, so AccessDenied is indistinguishable from
#: "nothing is there". Checked on EVERY `aws` call in the step, not only the
#: IAM ones: the first version of this guard looked at `aws iam` alone, and
#: the two CloudFront prefix-list probes — fatal, and swallowing — sailed
#: through it.
#: Two shapes, both of which discard the reason a call failed: `|| echo`,
#: which substitutes a value, and using the exit status directly as an `if`
#: condition with stderr thrown away, which collapses "denied" into "absent".
_SWALLOWED = re.compile(
    r"(?:2>\s*/dev/null|2>&1)\s*(?:\|\|\s*(?:echo|true|:)|;\s*then\b)"
    r"|^\s*if\s+aws\b.*2>\s*(?:/dev/null|&1)"
)

#: The escape hatch, and it is deliberately a comment a human has to write on
#: the line above the call rather than a list of operation names: a list can
#: be extended in one keystroke and reads as housekeeping, while this sits in
#: the workflow next to the code it excuses. Every swallowing `aws` call must
#: either capture its exit code or carry this marker, and a marked call's next
#: ADVISORY_WINDOW lines must contain no fatal finding.
ADVISORY_MARKER = "# ADVISORY-LOOKUP:"
ADVISORY_WINDOW = 20

#: Advisory on purpose: these are AWS-managed policies the bootstrap attaches to
#: nothing, so the warning is silent on a correct install and fires only when a
#: human attached one by hand.
ADVISORY_MANAGED_POLICIES = ("ReadOnlyAccess", "SecurityAudit", "AWSBillingReadOnlyAccess")

#: `aws <service> <operation>` whose IAM action is not the PascalCase of the
#: operation. Each needs a documented reason; see the module docstring.
CLI_ACTION_OVERRIDES = {
    ("s3api", "head-bucket"): "s3:ListBucket",
}

#: Calls that need no IAM permission at all.
NO_PERMISSION_REQUIRED = frozenset({"sts:GetCallerIdentity"})

#: Client-side `aws` subcommands that make no API call.
LOCAL_ONLY_COMMANDS = frozenset({("configure", "get")})

#: Minimum number of `aws` calls the extractor must find in the step. A parser
#: that silently stops matching would otherwise make
#: test_every_cli_call_is_backed_by_a_bootstrap_grant vacuous. Set just below
#: the actual count, not comfortably below it: a slack floor lets half the
#: extractor rot undetected.
MINIMUM_CLI_CALLS = 11


def step_script(path, job, step_name):
    """The `run:` body of one named step, with `${{ }}` expressions left as-is."""
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    steps = workflow["jobs"][job]["steps"]
    for step in steps:
        if step.get("name") == step_name:
            assert "run" in step, "step %r has no run: body" % step_name
            return step["run"]
    raise AssertionError(
        "no step named %r in job %r of %s. If the step was renamed, rename it "
        "here too rather than letting this guard find nothing and pass."
        % (step_name, job, path)
    )


def logical_lines(script):
    """`script` with backslash continuations joined, comments kept."""
    joined = []
    buffer = ""
    for line in script.splitlines():
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buffer += stripped[:-1].rstrip() + " "
            continue
        joined.append((buffer + stripped.strip()) if buffer else line)
        buffer = ""
    if buffer:
        joined.append(buffer)
    return joined


def tokens(text):
    """`text` split into shell words, quotes removed.

    finditer, not findall: findall yields '' for the group that did not
    participate, so a genuinely empty "" argument would be indistinguishable
    from a bare word and the positional indexing below would shift silently.
    """
    words = []
    for match in _TOKEN.finditer(text):
        quoted, bare = match.group(1), match.group(2)
        words.append(quoted if quoted is not None else bare)
    return words


def policy_checks(script):
    """Every `check_role_policy` call, as (label, fragment, fatal, remediation)."""
    found = []
    for line in logical_lines(script):
        stripped = line.strip()
        if stripped.startswith("#") or "()" in stripped:
            # The definition line and the comment above it carry the name too.
            continue
        match = _CHECKER_CALL.search(line)
        if match is None:
            continue
        argv = tokens(match.group("args"))
        found.append(tuple(argv[:4]) if len(argv) >= 4 else (None, None, None, None))
    return found


def pascal_case(operation):
    """`list-attached-role-policies` -> `ListAttachedRolePolicies`."""
    return "".join(part[:1].upper() + part[1:] for part in operation.split("-"))


def cli_calls(script):
    """Every `aws <service> <operation>` in `script`, as (service, operation).

    Comment lines are skipped: the step's prose names IAM actions and CLI
    commands deliberately, and counting those would make the comparison below
    report drift that does not exist.
    """
    found = []
    for line in logical_lines(script):
        if line.strip().startswith("#"):
            continue
        for match in re.finditer(
            r"(?:^|[\s=(`$]|\$\()aws\s+([a-z0-9-]+)\s+([a-z0-9-]+)", line
        ):
            found.append((match.group(1), match.group(2)))
    return found


def required_action(service, operation):
    """The IAM action a CLI call needs, or None when it needs none."""
    override = CLI_ACTION_OVERRIDES.get((service, operation))
    if override is not None:
        return override
    action = "%s:%s" % (service, pascal_case(operation))
    if action in NO_PERMISSION_REQUIRED:
        return None
    return action


def granted_actions(ps_statements):
    """Every action an `Allow` statement grants, lower-cased."""
    granted = set()
    for statement in ps_statements:
        if statement.effect != "Allow":
            continue
        for action in statement.actions:
            granted.add(action.lower())
    return granted


def grants(granted, action):
    """True when `granted` covers `action`, honouring `service:*` and `*`."""
    wanted = action.lower()
    if "*" in granted or wanted in granted:
        return True
    service = wanted.split(":", 1)[0]
    if "%s:*" % service in granted:
        return True
    # A prefixed wildcard such as `ecs:Describe*`.
    return any(
        "*" in candidate and fnmatch(wanted, candidate)
        for candidate in granted
    )


class PrereqRoleCheckTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        assert PREREQS.is_file(), PREREQS
        cls.script = step_script(PREREQS, JOB, ACCESS_STEP)
        cls.lines = cls.script.splitlines()
        cls.checks = policy_checks(cls.script)
        cls.calls = cli_calls(cls.script)

        cls.bootstrap_raw = read(SCRIPT, "bootstrap script")
        cls.bootstrap = strip_comments(cls.bootstrap_raw)
        cls.identity_raw = read(IDENTITY_TF, "identity module")

        ps_statements = []
        for marker, opener, closer in (
            ("$iamScopedStatements = ", "(", ")"),
            ("$bootstrapPolicy = ", "{", "}"),
        ):
            at = cls.bootstrap.find(marker)
            assert at >= 0, (
                "%s no longer assigns %s; this guard cannot read the grant it "
                "is supposed to compare against." % (SCRIPT.name, marker.strip(" =$"))
            )
            start, stop = balanced(cls.bootstrap, at + len(marker), opener, closer)
            ps_statements += statements("powershell", cls.bootstrap[start + 1 : stop - 1])
        cls.ps_statements = ps_statements
        cls.granted = granted_actions(ps_statements)

    # --- the parse is not vacuous ------------------------------------------

    def test_the_step_still_checks_policies_through_the_one_function(self):
        self.assertTrue(
            self.checks,
            "no `%s` call found in the %r step of %s. If the policy checks "
            "moved, move this guard with them rather than letting every "
            "assertion below pass on an empty set." % (CHECKER, ACCESS_STEP, PREREQS),
        )
        malformed = [check for check in self.checks if check[0] is None]
        self.assertEqual(
            malformed,
            [],
            "every %s call must pass <label> <policy fragment> <fatal 0|1> "
            "<remediation>, so this guard can compare it against the bootstrap."
            % CHECKER,
        )

    def test_the_cli_call_extractor_still_finds_the_step_s_calls(self):
        self.assertGreaterEqual(
            len(self.calls),
            MINIMUM_CLI_CALLS,
            "only %d `aws` calls were found in the %r step (expected at least "
            "%d). Either the step shrank or this guard's reader stopped "
            "matching, and in the second case every grant comparison below is "
            "vacuous: %r" % (len(self.calls), ACCESS_STEP, MINIMUM_CLI_CALLS, self.calls),
        )

    def test_the_bootstrap_grant_was_actually_read(self):
        self.assertTrue(
            self.ps_statements,
            "no policy statements were parsed out of %s; the comparison would "
            "report everything as ungranted, or nothing at all." % SCRIPT,
        )
        self.assertIn(
            "iam:listattachedrolepolicies",
            self.granted,
            "%s no longer grants iam:ListAttachedRolePolicies. Either the grant "
            "was narrowed — in which case the preflight's policy check must stop "
            "being fatal — or this guard is no longer reading the right region "
            "of the file." % SCRIPT.name,
        )

    # --- what the step asserts is what the bootstrap provides ---------------

    def test_every_asserted_policy_is_one_the_bootstrap_puts_on_the_role(self):
        # The bootstrap writes the inline copy; the identity module declares the
        # managed one. Both names must be read from the files, not assumed.
        names = set()
        for match in re.finditer(
            r'(?m)^\$(?:bootstrapPolicyName|policyName)\s*=\s*"([^"\n]*)"', self.bootstrap
        ):
            names.add(match.group(1))
        for match in re.finditer(r'\$namePrefix-([a-z-]+)"', self.bootstrap):
            names.add("$namePrefix-" + match.group(1))
        for match in re.finditer(r'name\s*=\s*"\$\{[^"]*\}-([a-z-]+)"', self.identity_raw):
            names.add(match.group(1))
        self.assertTrue(
            names,
            "no policy names could be read out of %s or %s; this guard cannot "
            "tell whether the preflight asserts something real."
            % (SCRIPT.name, IDENTITY_TF.name),
        )
        unbacked = sorted(
            {
                fragment
                for _label, fragment, _fatal, _remediation in self.checks
                if not any(fragment in name for name in names)
            }
        )
        self.assertEqual(
            unbacked,
            [],
            "the %r step looks for policy name fragments that match no policy "
            "%s or %s creates: %s. Every correctly bootstrapped client would "
            "see that check fail forever — the AWS shape of Azure ARCH-04 "
            "(issue #130). Either stop checking it, or create it in the "
            "bootstrap. Names found: %s"
            % (ACCESS_STEP, SCRIPT.name, IDENTITY_TF.name, unbacked, sorted(names)),
        )

    def test_the_checked_role_is_inside_the_granted_arn_family(self):
        # The AWS equivalent of Azure's scope check. The step queries
        # "${DEPLOY_ROLE_ARN##*/}", which is the bootstrap's $deployRoleName;
        # the IAM read grant is scoped to $iamRoleFamilyArn. If the role falls
        # outside that family every lookup is denied and the fatal check becomes
        # a permanent false failure.
        self.assertIn(
            '${DEPLOY_ROLE_ARN##*/}',
            self.script,
            "the %r step no longer derives the role name from the deploy role "
            "ARN; this guard cannot tell which role it queries." % ACCESS_STEP,
        )
        role = re.search(
            r'(?m)^\$deployRoleName\s*=\s*"([^"\n]*)"', self.bootstrap
        )
        family = re.search(
            r'(?m)^\$iamRoleFamilyArn\s*=\s*"([^"\n]*)"', self.bootstrap
        )
        self.assertIsNotNone(
            role, "%s no longer assigns $deployRoleName." % SCRIPT.name
        )
        self.assertIsNotNone(
            family, "%s no longer assigns $iamRoleFamilyArn." % SCRIPT.name
        )
        # The two sides spell the same PowerShell variable differently —
        # `$namePrefix-github-deploy` against `${namePrefix}-*` — so the braces
        # are normalised away before the containment test. Without this the
        # comparison fails on spelling and says the role is outside its own
        # family, which would be a false alarm, not a finding.
        def unbrace(value):
            return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", r"$\1", value)

        role_name = unbrace(role.group(1))
        family_suffix = unbrace(family.group(1)).rsplit(":role/", 1)[-1]
        # Both sides carry the same $namePrefix / $ProjectName-$Environment-...
        # placeholders; compare after reducing each to its literal tail.
        self.assertTrue(
            family_suffix.endswith("*"),
            "the IAM read grant is scoped to %r, which is not a name family; "
            "this guard's containment test does not apply and must be rewritten."
            % family.group(1),
        )
        self.assertTrue(
            fnmatch(role_name, family_suffix)
            or role_name.startswith(family_suffix[:-1]),
            "the bootstrap grants the IAM read actions over %r but the deploy "
            "role is %r, which falls outside it. Every lookup in the %r step "
            "would be denied and its fatal check would fail every correctly "
            "bootstrapped client." % (family_suffix, role_name, ACCESS_STEP),
        )

    def test_every_cli_call_is_backed_by_a_bootstrap_grant(self):
        # The positive half of the Azure problem-3 lesson: a fatal check is only
        # safe on a call the identity can actually make.
        unknown = []
        ungranted = []
        for service, operation in self.calls:
            if (service, operation) in LOCAL_ONLY_COMMANDS:
                continue
            action = required_action(service, operation)
            if action is None:
                continue
            if not re.fullmatch(r"[a-z0-9-]+:[A-Za-z0-9]+", action):
                unknown.append("%s %s" % (service, operation))
                continue
            if not grants(self.granted, action):
                ungranted.append("%s %s -> %s" % (service, operation, action))
        self.assertEqual(
            unknown,
            [],
            "this guard could not derive an IAM action for these calls in the "
            "%r step: %s. Add them to CLI_ACTION_OVERRIDES or "
            "NO_PERMISSION_REQUIRED with the documentation that justifies it, "
            "rather than leaving them unchecked." % (ACCESS_STEP, unknown),
        )
        self.assertEqual(
            ungranted,
            [],
            "the %r step makes these calls and %s grants none of them to the "
            "deploy role it runs as: %s. A check built on a call the identity "
            "cannot make cannot tell 'absent' from 'cannot ask', which is the "
            "defect Azure ARCH-04 was (issue #130, problem 3) — do not make it "
            "fatal; grant the action in the bootstrap or drop the call."
            % (ACCESS_STEP, SCRIPT.name, ungranted),
        )

    def test_the_advisory_policies_are_ones_the_bootstrap_attaches_to_nothing(self):
        # The inverse assertion, and the direct analogue of Azure's
        # "User Access Administrator is never checked again". These three are
        # warned about only when a human attached one by hand. The day the
        # bootstrap starts attaching one, the warning becomes the permanent
        # false report Azure ARCH-04 was, and this fails.
        warned = [
            name for name in ADVISORY_MANAGED_POLICIES if name in self.script
        ]
        self.assertEqual(
            sorted(warned),
            sorted(ADVISORY_MANAGED_POLICIES),
            "the %r step no longer warns about all of %s; if that list changed "
            "deliberately, change it here too rather than leaving this "
            "assertion checking a stale set."
            % (ACCESS_STEP, list(ADVISORY_MANAGED_POLICIES)),
        )
        attached = [
            name
            for name in ADVISORY_MANAGED_POLICIES
            if re.search(
                r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % re.escape(name), self.bootstrap
            )
        ]
        self.assertEqual(
            attached,
            [],
            "%s now mentions %s, which the %r step warns about as a leftover. "
            "If the bootstrap attaches one of them, the warning fires on every "
            "correctly bootstrapped client — exactly the Azure ARCH-04 defect "
            "(issue #130). Stop warning about it, or stop attaching it."
            % (SCRIPT.name, attached, ACCESS_STEP),
        )

    def test_the_permissions_boundary_assertion_is_backed_by_the_bootstrap(self):
        self.assertIn(
            "Role.PermissionsBoundary.PermissionsBoundaryArn",
            self.script,
            "the %r step no longer checks the deploy role's permissions "
            "boundary. The boundary is the whole of the AWS ARCH-10 control; "
            "nothing else verifies it is attached." % ACCESS_STEP,
        )
        self.assertRegex(
            self.bootstrap,
            r"put-role-permissions-boundary|--permissions-boundary",
            "%s no longer attaches a permissions boundary to the deploy role, "
            "so the %r step's boundary check would fail every correctly "
            "bootstrapped client." % (SCRIPT.name, ACCESS_STEP),
        )

    # --- a missing prerequisite fails; an unanswerable lookup does not -------

    def _swallowing_lines(self):
        """(first physical index, joined text) per swallowing `aws` call.

        Backslash continuations are joined before matching and the group's
        FIRST physical line is reported, because the shape and the command
        name routinely sit on different lines — the Bedrock probe puts
        `aws bedrock list-foundation-models` on one line and its
        `2>/dev/null || echo` on the next, and a per-physical-line reader sees
        neither half as a swallowing call.
        """
        groups = []
        start = None
        buffer = ""
        for index, line in enumerate(self.lines):
            if start is None:
                start = index
            stripped = line.rstrip()
            if stripped.endswith("\\"):
                buffer += stripped[:-1].rstrip() + " "
                continue
            groups.append((start, buffer + stripped.strip()))
            start = None
            buffer = ""
        found = []
        for index, text in groups:
            if text.strip().startswith("#") or not _SWALLOWED.search(text):
                continue
            calls = [
                call
                for call in re.findall(
                    r"(?:^|[\s=(`$]|\$\()aws\s+([a-z0-9-]+)\s+([a-z0-9-]+)", text
                )
                if call not in LOCAL_ONLY_COMMANDS
            ]
            if calls:
                found.append((index, text))
        return found

    def test_no_lookup_swallows_its_own_failure_without_an_advisory_marker(self):
        # Every `aws` call in the step, not only the IAM ones. The first
        # version of this guard read `aws iam` lines alone, and the two
        # CloudFront prefix-list probes — fatal, and swallowing — sailed
        # through it. A fatal check built on a swallowed call reports "your
        # IAM is wrong" for a throttle, a transient 5xx or an SCP, and
        # hard-fails a correct install.
        unmarked = []
        for index, line in self._swallowing_lines():
            above = self.lines[index - 1].strip() if index else ""
            if above.startswith(ADVISORY_MARKER):
                continue
            unmarked.append("line %d: %s" % (index + 1, line.strip()[:90]))
        self.assertEqual(
            unmarked,
            [],
            "these lookups in the %r step discard the reason they failed, so "
            "AccessDenied — or a throttle, or a transient 5xx — is "
            "indistinguishable from 'it is not there'. A lookup that cannot "
            "tell the two apart must never feed a fatal finding (issue #130, "
            "problem 2). Capture the exit code, or write `%s <reason>` on the "
            "line above if every branch it feeds is a warning: %s"
            % (ACCESS_STEP, ADVISORY_MARKER, unmarked),
        )

    def test_every_advisory_marker_really_marks_an_advisory_lookup(self):
        # The exemption needs its own guard, or writing the marker becomes the
        # way to make a fatal check pass review. Two assertions: a marker must
        # sit above a call this reader agrees is swallowing (so a stale or
        # decorative marker is caught, and so a marker cannot be used to
        # silence a shape the reader no longer recognises), and the lines that
        # act on its result must contain no fatal finding.
        marked = [
            index
            for index, line in enumerate(self.lines)
            if line.strip().startswith(ADVISORY_MARKER)
        ]
        self.assertTrue(
            marked,
            "no %s marker in the %r step. Three lookups there are advisory by "
            "design; if they were all rewritten to capture their exit codes, "
            "delete this assertion deliberately rather than letting the "
            "marker checks pass on an empty set." % (ADVISORY_MARKER, ACCESS_STEP),
        )
        swallowing = {index for index, _ in self._swallowing_lines()}
        stale = [
            "line %d" % (index + 1) for index in marked if index + 1 not in swallowing
        ]
        self.assertEqual(
            stale,
            [],
            "these %s markers are not above a lookup this guard reads as "
            "swallowing: %s. Either the call was fixed — remove the marker — "
            "or its shape changed and the guard no longer sees it, in which "
            "case the check above is passing over it."
            % (ADVISORY_MARKER, stale),
        )
        fatal = []
        for index in marked:
            window = self.lines[index : index + ADVISORY_WINDOW]
            for offset, candidate in enumerate(window):
                if "::error::" in candidate or candidate.strip() == "ACCESS_FAILED=1":
                    fatal.append("line %d -> line %d" % (index + 1, index + offset + 1))
                    break
        self.assertEqual(
            fatal,
            [],
            "these lookups are marked advisory but a fatal finding acts on "
            "their result within %d lines: %s. Either drop the marker and "
            "capture the exit code, or make the finding a warning."
            % (ADVISORY_WINDOW, fatal),
        )

    def test_a_refused_lookup_is_unverified_rather_than_a_failure(self):
        self.assertRegex(
            self.script,
            r"POLICY_LISTING_OK",
            "the %r step must record whether the policy listing succeeded, so a "
            "refused listing can be reported as unverified instead of as a "
            "missing policy." % ACCESS_STEP,
        )
        unverified = [
            line
            for line in logical_lines(self.script)
            if "::warning::" in line and "not checked" in line
        ]
        self.assertTrue(
            unverified,
            "the %r step must WARN, not fail, when a lookup could not be "
            "performed. A client whose lookup was refused may have a perfect "
            "install; reporting that as a finding is the Azure ARCH-04 defect "
            "with the sign flipped." % ACCESS_STEP,
        )
        # And the fatal path must be unreachable when the listing failed.
        self.assertRegex(
            self.script,
            r'if \[\[ "\$POLICY_LISTING_OK" != "1" \]\]; then',
            "%s's %s function must return early when the listing failed, before "
            "it can reach its ACCESS_FAILED branch." % (PREREQS.name, CHECKER),
        )

    def test_every_fatal_finding_reaches_the_exit(self):
        # Per annotation, not once per file. The original defect was one branch
        # that annotated and fell through while a neighbouring branch exited, so
        # "ACCESS_FAILED=1 appears somewhere" is exactly the assertion that
        # would have missed it.
        unenforced = []
        for index, line in enumerate(self.lines):
            if "::error::" not in line:
                continue
            if line.strip().startswith("#"):
                continue
            following = [
                candidate.strip()
                for candidate in self.lines[index + 1 : index + 4]
                if candidate.strip()
            ]
            if not any(
                candidate.startswith("ACCESS_FAILED=1") or candidate.startswith("exit 1")
                for candidate in following
            ):
                unenforced.append("line %d: %s" % (index + 1, line.strip()[:90]))
        self.assertEqual(
            unenforced,
            [],
            "the %r step prints these ::error:: annotations and neither sets "
            "ACCESS_FAILED=1 nor exits straight after, so the step reports a "
            "failure and passes — the exact shape of the original deploy-write "
            "branch (issue #130, problem 1): %s" % (ACCESS_STEP, unenforced),
        )
        self.assertRegex(
            self.script,
            r'if \[\[ "\$ACCESS_FAILED" -eq 1 \]\]; then\s*\n\s*exit 1',
            "the %r step must exit non-zero when ACCESS_FAILED is set, once at "
            "the end, so an operator sees every problem in one run." % ACCESS_STEP,
        )
        # ...and it must come AFTER every assignment, or a finding below it
        # sets a flag nothing ever reads — the original #130 defect with one
        # more step of indirection. Found by an independent review of this
        # guard, which moved the exit above the prefix-list section and watched
        # all twelve tests pass.
        assignments = [
            index
            for index, line in enumerate(self.lines)
            if line.strip().startswith("ACCESS_FAILED=1")
        ]
        exits = [
            index
            for index, line in enumerate(self.lines)
            if line.strip() == 'if [[ "$ACCESS_FAILED" -eq 1 ]]; then'
        ]
        self.assertTrue(assignments, "no ACCESS_FAILED=1 assignment found.")
        self.assertTrue(exits, "no ACCESS_FAILED exit block found.")
        self.assertGreater(
            exits[-1],
            assignments[-1],
            "the %r step sets ACCESS_FAILED=1 at line %d, after the exit block "
            "at line %d, so that finding is recorded and never acted on."
            % (ACCESS_STEP, assignments[-1] + 1, exits[-1] + 1),
        )

    def test_the_permissions_boundary_finding_stays_fatal(self):
        # The boundary check is the only fatal finding not routed through
        # check_role_policy, so test_a_fatal_check_is_only_fatal_on_a_backed_
        # policy does not cover it: downgrading it to a warning would
        # otherwise pass the whole suite.
        at = self.script.find("Role.PermissionsBoundary.PermissionsBoundaryArn")
        self.assertGreater(at, -1, "the boundary check is gone.")
        following = self.script[at : at + 1800]
        missing = [
            needle
            for needle in ("ACCESS_FAILED=1", "::error::No permissions boundary")
            if needle not in following
        ]
        self.assertEqual(
            missing,
            [],
            "the %r step checks the permissions boundary and does not fail on "
            "its absence (missing %s). Without the boundary the deploy role "
            "can create a role, attach AdministratorAccess and assume it — the "
            "AWS ARCH-10 escalation path — so an advisory finding is not "
            "enough." % (ACCESS_STEP, missing),
        )

    def test_a_fatal_check_is_only_fatal_on_a_backed_policy(self):
        fatal = [
            fragment
            for _label, fragment, flag, _remediation in self.checks
            if flag == "1"
        ]
        self.assertTrue(
            fatal,
            "no %s call in the %r step is fatal. The deploy-write policy is "
            "required — without it every Terraform apply is denied — so a "
            "preflight that only warns about it is the defect issue #130 "
            "describes." % (CHECKER, ACCESS_STEP),
        )


if __name__ == "__main__":
    unittest.main()
