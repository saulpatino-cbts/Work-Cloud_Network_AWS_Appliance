"""Offline guard: every AWS-managed WAF rule-group name is a published value.

AWS ARCH-27. This is the sibling of scripts/ci/test_cloudfront_managed_policies.py
(AWS ARCH-26), and it exists for the same reason: AWS publishes these strings,
the repository does not choose them, nothing in the tree resolved them, and the
service only rejects a wrong one when it creates the resource — mid-apply.

ARCH-26 was a confirmed defect: both CloudFront managed-policy IDs had been
hand-typed wrong. ARCH-27 is NOT. All three rule-group names in the tree were
read off the AWS pages on 2026-12-12 and all three were already correct. What
was missing was the citation and the check, so the next one added could have
been wrong with nothing to see it. That is what this file supplies.

A rule-group name is not UUID-shaped, so the ARCH-26 sweep cannot see it: it is
an ordinary-looking CamelCase string that reads as plausible however it is
misspelled. `AWSManagedRulesSQLiRuleSet` and `AWSManagedRulesSqliRuleSet` are
indistinguishable to a reader and the second does not exist. So the sweep here
keys on the one thing every AWS-published group has in common — the
`AWSManagedRules` prefix — and then on a deliberately loose near-miss pattern
that also catches a mangled prefix.

What it asserts:

1. EVERY `AWSManagedRules*` token anywhere under infra/terraform is one this
   repository has verified against a named AWS page. Deny by value, exactly as
   in ARCH-26: a name does not have to be assigned to an attribute the guard
   knows, or assigned at all, to be reported. It only has to be there. A fourth
   rule group added tomorrow under any local name, variable default, module
   argument, map entry, .tfvars file or template is seen.

2. A NEAR-MISS sweep on top of that, because the prefix itself can be typed
   wrong and a prefix-anchored rule would then see nothing. Anything matching
   `AWS[_-]?Managed...`, in any case, that is not exactly a known name is a
   finding: `AWSManagedRuleCommonRuleSet`, `awsmanagedrulescommonruleset` and
   `AWS_ManagedRulesCommonRuleSet` all fail.

3. Every `name` literal paired with `vendor_name = "AWS"` in a
   managed_rule_group_statement or a managed-rule-group data source is a known
   name. This is the narrower attribute-level check layered on the sweep, the
   way ARCH-26 layered its kind check — not a substitute for it.

4. local.waf_managed_rules holds exactly the verified names, and locals.tf
   carries the AWS page URL each one was quoted from. An uncited name in that
   block is a finding even when the name is right: ARCH-27 is about the
   citation as much as the value.

5. The plan-time gap stays documented for exactly as long as it is real.
   ARCH-26 could move its values behind data sources; ARCH-27 cannot. The
   `aws_wafv2_managed_rule_group` data source is the right instrument and it
   first shipped in hashicorp/aws v6.29.0, while every root here pins `~> 5.0`
   — `terraform validate` rejects it, which is how this was established rather
   than assumed. So the names remain apply-time values and this guard is the
   only check on them. The test reads the provider constraint: while it is
   5.x it demands the explanation in the module; the moment a root allows 6.x
   it demands the data source instead. A gap that becomes fixable and stays
   open is the failure mode.

Adding a rule group means adding it to KNOWN_RULE_GROUPS with the AWS page it
came from. That is the whole point: a new name enters the repository only
alongside its citation.

What it does NOT cover, stated so nobody mistakes the silence for safety:

  * RULE names inside a group — the `name` of a `rule_action_override`, such
    as "SizeRestrictions_BODY". These are AWS-published literals with the same
    failure mode (WAF rejects an unknown one at CreateWebACL), but they are a
    different class with a different source page per group, and the tree holds
    none today. The checks here deliberately step over nested blocks so that
    adding an ordinary override does not fire an unsatisfiable finding; if
    overrides arrive, they need their own table, not an entry in this one.
  * The `version` pin on a managed rule group, and `managed_rule_group_configs`
    values. Neither appears in the tree today.
  * A name that never appears as a literal: built by `join`/`format` from
    fragments, or supplied at apply time to a variable that has no default.
    The second is the realistic one in this repository, because
    `210-deploy.yml` passes around thirty `-var=` arguments, so the sweep also
    reads `.github/workflows/*.yml`. A value originating outside the
    repository altogether is beyond any offline check.

No Terraform, no cloud, Python standard library only: it reads the tree as text.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
SECURITY_DIR = TERRAFORM_DIR / "modules" / "security"
SECURITY_LOCALS = SECURITY_DIR / "locals.tf"
SECURITY_MAIN = SECURITY_DIR / "main.tf"

BASELINE_DOC = (
    "https://docs.aws.amazon.com/waf/latest/developerguide/"
    "aws-managed-rule-groups-baseline.html"
)
USE_CASE_DOC = (
    "https://docs.aws.amazon.com/waf/latest/developerguide/"
    "aws-managed-rule-groups-use-case.html"
)

# Each page's short label, as the per-entry comment beside a name must spell
# it. The label is how the comment check below tells "this came from the
# baseline page" from "this came from the use-case page" without the whole URL
# sitting on every line.
PAGE_LABELS = {BASELINE_DOC: "baseline page", USE_CASE_DOC: "use-case page"}

# name -> (AWS page it was quoted from, the group's human-readable title on
# that page). Read from the AWS pages on 2026-12-12, character for character.
# Every entry is a value AWS publishes under VendorName "AWS"; none is inferred
# from the title, and the capitalisation is part of the value.
KNOWN_RULE_GROUPS = {
    "AWSManagedRulesCommonRuleSet": (
        BASELINE_DOC,
        "Core rule set (CRS) managed rule group",
    ),
    "AWSManagedRulesKnownBadInputsRuleSet": (
        BASELINE_DOC,
        "Known bad inputs managed rule group",
    ),
    "AWSManagedRulesSQLiRuleSet": (
        USE_CASE_DOC,
        "SQL database managed rule group",
    ),
}

# The rule groups local.waf_managed_rules must hold, in priority order. If the
# appliance drops one or adds one, this list moves with it deliberately — a WAF
# rule group silently disappearing is a security change, not a refactor.
EXPECTED_IN_LOCALS = [
    "AWSManagedRulesCommonRuleSet",
    "AWSManagedRulesKnownBadInputsRuleSet",
    "AWSManagedRulesSQLiRuleSet",
]

# Any AWSManagedRules-shaped string the repository deliberately holds that is
# NOT a rule group it deploys — a name quoted in prose, a disabled example —
# goes here with its reason. Empty today. An entry here is a decision, not a
# convenience, and it still has to be a name AWS actually publishes.
ALLOWED_NON_DEPLOYED_NAMES = {}

# The exact published prefix. Anchored, so it finds a name wherever it sits:
# in a quoted literal, inside an interpolation, in a comment, in JSON.
RULE_GROUP = re.compile(r"AWSManagedRules[A-Za-z0-9]*")

# Looser than RULE_GROUP, because the prefix is itself hand-typed and a rule
# anchored only on the correct prefix is blind to exactly the class of typo
# this guard is for. Case-insensitive, and tolerant of one separator after
# "AWS", so `AWSManagedRule...` (singular), `awsmanagedrules...` and
# `AWS_ManagedRules...` are all seen.
#
# It is not looser than that, deliberately. It requires a single unbroken
# identifier that goes AWS -> Managed -> ... -> Rule, which is what a rule
# group name is and what prose is not: "AWS-managed rule groups", the
# documentation slug "aws-managed-rule-groups-baseline", the Terraform block
# name `managed_rule_group_statement` and this module's own local names
# ("aws-managed-sqli") all break the run and are correctly ignored. A sweep
# that fires on every sentence containing "AWS managed" gets switched off.
NEAR_MISS = re.compile(r"(?i)AWS[_-]?Managed[A-Za-z0-9]*Rule[A-Za-z0-9]*")

# `name = "..."` as it appears in a managed_rule_group_statement or in the
# aws_wafv2_managed_rule_group data source. Narrow by design.
NAME_ASSIGNMENT = re.compile(r'\bname\s*=\s*"(?P<value>[^"]*)"')

MANAGED_BLOCK_HEAD = re.compile(
    r"(?:\bmanaged_rule_group_statement\b|"
    r'\bdata\s+"aws_wafv2_managed_rule_group")[^\n{]*\{'
)


def _block_body(text, open_brace):
    """The text between `open_brace` and its matching `}`.

    A brace counter, not a non-greedy regex. The regex version stopped at the
    first `}` on its own line, so a nested `scope_down_statement { ... }`
    placed before `name` truncated the body and the name was never examined.
    """
    depth = 0
    for index in range(open_brace, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace + 1 : index]
    return text[open_brace + 1 :]


def _without_nested_blocks(body):
    """`body` with every nested `{ ... }` removed, braces and all.

    Only the managed rule group's OWN attributes are left. This is what keeps
    the check off `rule_action_override { name = "SizeRestrictions_BODY" }`:
    that `name` is an AWS-published RULE name, a different class of literal
    from a rule-GROUP name, and flagging it would tell the author to add it to
    KNOWN_RULE_GROUPS — where a second test would then reject it for not
    matching the AWSManagedRules shape. A guard that cannot be satisfied gets
    deleted, so it must not fire here.
    """
    out = []
    depth = 0
    for character in body:
        if character == "{":
            depth += 1
        elif character == "}":
            depth = max(0, depth - 1)
        elif depth == 0:
            out.append(character)
    return "".join(out)


TERRAFORM_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".tfvars.json", ".tftpl")


SOURCE_IS_AWS = re.compile(r'source\s*=\s*"hashicorp/aws"')

# `version = "..."`, but NOT `required_version = "..."`. The lookbehind is the
# whole point: every root opens with `required_version = ">= 1.9.0, < 2.0.0"`,
# and a pattern without it reads the TERRAFORM version as the provider
# constraint. It then classifies `>= 1.9.0, < 2.0.0` as "cannot resolve 6.29"
# — a true answer to the wrong question, in the fail-open direction, for four
# of this repository's twelve declarations. Found by mutation testing this
# guard, not by reading it.
VERSION_SPEC = re.compile(r'(?<!\w)version\s*=\s*"([^"]+)"')

# How far from `source = "hashicorp/aws"` the matching `version = "..."` may
# sit. Both orders occur, and `terraform fmt` lets a comment or a blank line
# come between them, so this is a window rather than the adjacent line. The
# NEAREST match in the window wins, so a neighbouring provider's version
# cannot be picked up instead. If the window ever misses one entirely, the
# count assertion below turns that into a failure, not a silent omission.
PROVIDER_WINDOW = 4


def aws_provider_constraints():
    """Every hashicorp/aws version constraint in the tree.

    Returns a list of (file, spec). A list, not a dict keyed by file, because a
    root can declare the provider more than once and the second one must not
    overwrite the first.
    """
    found = []
    for path in terraform_files():
        lines = path.read_text(encoding="utf-8").splitlines()
        where = path.relative_to(ROOT).as_posix()
        for index, line in enumerate(lines):
            if not SOURCE_IS_AWS.search(line):
                continue
            nearby = []
            for offset in range(-PROVIDER_WINDOW, PROVIDER_WINDOW + 1):
                position = index + offset
                if offset == 0 or not 0 <= position < len(lines):
                    continue
                match = VERSION_SPEC.search(lines[position])
                if match:
                    nearby.append((abs(offset), match.group(1)))
            nearby.sort()
            found.append((where, nearby[0][1] if nearby else None))
    return found


def count_aws_provider_declarations():
    """How many `source = "hashicorp/aws"` lines the tree holds.

    The reader above must account for every one of them. Comparing these two
    numbers is what stops a reformatted provider block from dropping out of
    the constraint set unnoticed, which would make the version check below
    fail OPEN on the file that was reformatted.
    """
    return sum(
        len(SOURCE_IS_AWS.findall(path.read_text(encoding="utf-8")))
        for path in terraform_files()
    )


# The release that first shipped data "aws_wafv2_managed_rule_group".
# hashicorp/aws CHANGELOG, "## 6.29.0 (January 28, 2026)", FEATURES:
# "* **New Data Source:** `aws_wafv2_managed_rule_group`".
FIRST_VERSION_WITH_DATA_SOURCE = (6, 29, 0)

CONSTRAINT_PART = re.compile(
    r"\A(?P<op>~>|>=|<=|!=|>|<|=)?\s*(?P<version>\d+(?:\.\d+){0,2})\Z"
)


def _satisfies(version, part):
    """Does `version` (a 3-tuple) satisfy one comma-separated constraint part?

    Implements Terraform's operators rather than approximating them. The `~>`
    case is the one that matters and the one a hand-rolled check gets wrong:
    the number of components WRITTEN decides what it pins, so `~> 6.0` means
    >= 6.0.0, < 7.0.0 and allows 6.29, while `~> 6.0.0` means >= 6.0.0,
    < 6.1.0 and does not.
    """
    match = CONSTRAINT_PART.match(part.strip())
    if not match:
        # An unparseable part is treated as no restriction. Biasing toward
        # "allowed" is deliberate: the consequence is the guard asking a human
        # to look, whereas biasing the other way lets the gap outlive its
        # reason, which is the whole failure mode being prevented.
        return True
    written = [int(piece) for piece in match.group("version").split(".")]
    pinned = tuple(written + [0] * (3 - len(written)))
    operator = match.group("op") or "="
    if operator == "=":
        return version == pinned
    if operator == "!=":
        return version != pinned
    if operator == ">":
        return version > pinned
    if operator == ">=":
        return version >= pinned
    if operator == "<":
        return version < pinned
    if operator == "<=":
        return version <= pinned
    # "~>": the right-most component written may increment, the rest are held.
    if version < pinned:
        return False
    if len(written) <= 1:
        return True
    ceiling = list(pinned)
    ceiling[len(written) - 2] += 1
    for index in range(len(written) - 1, 3):
        ceiling[index] = 0
    return version < tuple(ceiling)


def _candidate_versions():
    """Versions at or above the one that first shipped the data source.

    Enumerated rather than sampled, so a constraint like `~> 6.42` is answered
    correctly instead of being missed by a hand-picked probe.
    """
    for major in range(6, 10):
        for minor in range(0, 100):
            for patch in (0, 99):
                version = (major, minor, patch)
                if version >= FIRST_VERSION_WITH_DATA_SOURCE:
                    yield version


def allows_v6_29(spec):
    """Could this constraint resolve a hashicorp/aws that has the data source?

    Not "is 6.29.0 itself allowed" — `~> 6.29.0` permits 6.29.5, and `>= 6.30`
    permits plenty. The question is whether ANY version carrying the data
    source satisfies the whole constraint.
    """
    parts = [part for part in spec.split(",") if part.strip()]
    return any(
        all(_satisfies(version, part) for part in parts)
        for version in _candidate_versions()
    )


def terraform_files():
    return sorted(
        path
        for path in TERRAFORM_DIR.rglob("*")
        if path.is_file()
        and ".terraform" not in path.parts
        and path.name.endswith(TERRAFORM_SUFFIXES)
    )


def _is_known(name):
    return name in KNOWN_RULE_GROUPS or name in ALLOWED_NON_DEPLOYED_NAMES


def audit_rule_group_literals(text):
    """Every AWSManagedRules* token the repository has not verified.

    Deny by value. The token does not have to be assigned to anything.
    """
    findings = []
    for match in RULE_GROUP.finditer(text):
        name = match.group(0)
        if _is_known(name):
            continue
        findings.append(
            f"the managed rule-group name {name!r} is not one this repository "
            "has verified. Read it off the AWS managed-rule-group pages "
            f"({BASELINE_DOC} / {USE_CASE_DOC}) and add it to "
            "KNOWN_RULE_GROUPS with the page it came from; if it is not a rule "
            "group this appliance deploys, add it to "
            "ALLOWED_NON_DEPLOYED_NAMES with its reason"
        )
    return findings


def audit_near_misses(text):
    """Anything reaching for a managed rule group that is not exactly one.

    This is the half of the sweep that survives the prefix itself being typed
    wrong, which a prefix-anchored rule cannot see.
    """
    findings = []
    for match in NEAR_MISS.finditer(text):
        token = match.group(0)
        if _is_known(token):
            continue
        findings.append(
            f"{token!r} looks like an AWS-managed rule-group name but is not "
            "one this repository has verified. AWS publishes these as "
            "'AWSManagedRules<Something>RuleSet', exactly; check the spelling "
            f"against {BASELINE_DOC} or {USE_CASE_DOC} and add the verbatim "
            "name to KNOWN_RULE_GROUPS with its page"
        )
    return findings


def audit_managed_name_assignments(text):
    """`name = "..."` directly on a managed-rule-group block or data source.

    Nested blocks are excluded: a `rule_action_override` name is an
    AWS-published rule name, not a rule-group name, and is out of this
    guard's scope (see the module docstring).
    """
    findings = []
    for head in MANAGED_BLOCK_HEAD.finditer(text):
        body = _without_nested_blocks(_block_body(text, head.end() - 1))
        for assignment in NAME_ASSIGNMENT.finditer(body):
            value = assignment.group("value")
            if _is_known(value):
                continue
            findings.append(
                f"a managed rule group is named by the literal {value!r}, "
                "which is not a name this repository has verified. Add it to "
                "KNOWN_RULE_GROUPS with the AWS page it came from, or resolve "
                "it through local.waf_managed_rules"
            )
    return findings


def rule_groups_declared_in_locals(text):
    """The `rule_group = "..."` values in the order they are declared."""
    return re.findall(r'(?m)^\s*rule_group\s*=\s*"([^"]*)"', text)


def audit_locals_citations(text):
    """The locals block names the verified groups and cites their pages.

    The citation has to be PER ENTRY, not merely present in the file. A
    file-wide "is this URL somewhere in the text" check is satisfied for free
    the moment two groups share a page: a fourth group from the baseline page
    would need no new citation at all, which is exactly the thing ARCH-27 is
    supposed to make impossible. So each `rule_group =` must carry, on the
    comment line above it, the label of the page KNOWN_RULE_GROUPS records for
    it — and not the label of the other page. This is the analogue of ARCH-26's
    rule that the comment must name its policy and no other known policy.
    """
    findings = []
    declared = rule_groups_declared_in_locals(text)
    if declared != EXPECTED_IN_LOCALS:
        findings.append(
            f"local.waf_managed_rules declares {declared}, expected "
            f"{EXPECTED_IN_LOCALS}. Changing the deployed rule groups is a "
            "security change: update EXPECTED_IN_LOCALS deliberately, with "
            "each new name cited in KNOWN_RULE_GROUPS"
        )

    lines = text.splitlines()
    for index, line in enumerate(lines):
        match = re.match(r'\s*rule_group\s*=\s*"([^"]*)"', line)
        if not match:
            continue
        name = match.group(1)
        entry = KNOWN_RULE_GROUPS.get(name)
        if entry is None:
            # The sweep reports the unverified name itself; nothing to cite.
            continue
        source, _title = entry
        expected_label = PAGE_LABELS[source]
        comment = lines[index - 1].strip() if index else ""
        if not comment.startswith("#"):
            findings.append(
                f"{name!r} has no comment line above it. Each name must carry "
                f"the page it was quoted from — {expected_label}, {source}"
            )
            continue
        named = sorted(
            {label for label in PAGE_LABELS.values() if label in comment}
        )
        if named != [expected_label]:
            findings.append(
                f"{name!r} carries the comment {comment!r}, which names "
                f"{named or 'no AWS page'} — it must name the "
                f"{expected_label} ({source}) and no other"
            )
        if source not in text:
            findings.append(
                f"{name!r} is cited as the {expected_label} but that page's "
                f"URL ({source}) does not appear in the file, so a reader "
                "cannot follow the citation"
            )
    return findings


# ── Tests over the real tree ──────────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_every_rule_group_name_in_the_tree_is_one_this_repository_verified(self):
        files = terraform_files()
        self.assertTrue(files, f"no Terraform source found under {TERRAFORM_DIR}")
        for path in files:
            findings = audit_rule_group_literals(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_nothing_in_the_tree_near_misses_a_rule_group_name(self):
        for path in terraform_files():
            findings = audit_near_misses(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_every_managed_rule_group_block_names_a_verified_group(self):
        for path in terraform_files():
            findings = audit_managed_name_assignments(
                path.read_text(encoding="utf-8")
            )
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_locals_block_is_the_verified_set_and_cites_its_sources(self):
        findings = audit_locals_citations(
            SECURITY_LOCALS.read_text(encoding="utf-8")
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_guard_reads_the_module_that_holds_the_rule_groups(self):
        # If the locals move, this guard must move with them rather than pass
        # over a file that no longer declares anything.
        declared = rule_groups_declared_in_locals(
            SECURITY_LOCALS.read_text(encoding="utf-8")
        )
        self.assertTrue(
            declared,
            f"{SECURITY_LOCALS} declares no rule_group — the guard is reading "
            "the wrong file",
        )

    def test_the_sweep_reads_every_terraform_source_form(self):
        read = {path.suffix for path in terraform_files()}
        self.assertIn(".tf", read)
        on_disk = {
            path.name
            for path in TERRAFORM_DIR.rglob("*")
            if path.is_file()
            and ".terraform" not in path.parts
            and path.name.endswith(TERRAFORM_SUFFIXES)
        }
        self.assertEqual(on_disk, {path.name for path in terraform_files()})

    def test_the_absent_plan_time_lookup_is_documented_until_it_is_possible(self):
        """ARCH-26's move is unavailable here, and that must not rot quietly.

        ARCH-26 put the CloudFront managed policies behind data sources so a
        wrong ID fails at plan. The equivalent for managed rule groups is the
        `aws_wafv2_managed_rule_group` data source, which first shipped in
        hashicorp/aws v6.29.0 (CHANGELOG: "New Data Source:
        `aws_wafv2_managed_rule_group`", 6.29.0, 28 January 2026). Every root
        in this repository pins `~> 5.0`, so `terraform validate` rejects the
        data source outright and the names stay apply-time values.

        So this test is in two halves, and which half runs depends on the
        provider constraint rather than on anybody remembering:

          * while the constraint is 5.x, the module must CARRY the explanation,
            so the next reader does not re-attempt the thing that was already
            tried and reverted;
          * the moment any root allows 6.x, the explanation stops being true
            and the test demands the data source instead.

        A documented gap that silently stays a gap after it becomes fixable is
        the failure mode this half guards.
        """
        text = SECURITY_MAIN.read_text(encoding="utf-8")
        constraints = aws_provider_constraints()
        self.assertTrue(
            constraints, "no hashicorp/aws version constraint found in the tree"
        )
        # Fail CLOSED. If a provider block is reformatted so the reader stops
        # finding its version, that file silently leaves the set and the
        # decision below is made without it. Counting declarations turns that
        # into a failure.
        self.assertEqual(
            len(constraints),
            count_aws_provider_declarations(),
            "the constraint reader did not account for every "
            '`source = "hashicorp/aws"` in the tree, so a root could be on a '
            "provider version this check never saw",
        )
        unreadable = [where for where, spec in constraints if spec is None]
        self.assertEqual(
            unreadable,
            [],
            f"no version constraint found next to hashicorp/aws in {unreadable}",
        )
        six_allowed = sorted(
            {where for where, spec in constraints if allows_v6_29(spec)}
        )

        if not six_allowed:
            for required in (
                "aws_wafv2_managed_rule_group",
                "6.29",
                "ARCH-27",
            ):
                with self.subTest(mentions=required):
                    self.assertIn(
                        required,
                        text,
                        "the security module must explain why the rule-group "
                        "names are not resolved at plan, naming the data "
                        "source and the provider version that would allow it. "
                        "Without that, the next change re-attempts it and hits "
                        "the same validate error",
                    )
            return

        self.assertRegex(
            text,
            r'data\s+"aws_wafv2_managed_rule_group"',
            "the provider constraint now permits hashicorp/aws >= 6.29.0 at "
            f"{six_allowed}, so the plan-time lookup ARCH-27 could not use is "
            "available. Add data \"aws_wafv2_managed_rule_group\" (for_each "
            "over local.waf_managed_rules, vendor_name = \"AWS\", scope = "
            '"CLOUDFRONT", provider = aws.us_east_1), take '
            "managed_rule_group_statement's name FROM it, and delete the "
            "ARCH-27 note that says it is impossible",
        )
        self.assertRegex(
            text,
            r"name\s*=\s*data\.aws_wafv2_managed_rule_group\.",
            "the data source must feed managed_rule_group_statement, or it is "
            "decoration and the apply is still unguarded",
        )

    def test_the_table_is_internally_consistent(self):
        for name, (source, title) in KNOWN_RULE_GROUPS.items():
            with self.subTest(rule_group=name):
                self.assertRegex(name, r"\AAWSManagedRules[A-Za-z0-9]+\Z")
                self.assertIn(
                    source,
                    (BASELINE_DOC, USE_CASE_DOC),
                    "cite one of the AWS managed-rule-group pages",
                )
                self.assertTrue(source.startswith("https://docs.aws.amazon.com/"))
                self.assertTrue(title)
        for name in EXPECTED_IN_LOCALS:
            with self.subTest(expected=name):
                self.assertIn(
                    name,
                    KNOWN_RULE_GROUPS,
                    "a group the module deploys must carry a citation",
                )
        for source, label in PAGE_LABELS.items():
            with self.subTest(page=label):
                self.assertTrue(source.startswith("https://docs.aws.amazon.com/"))
        # An escape-hatch entry silences both sweeps, so it carries the same
        # burden as a deployed one: a published name and a cited page.
        for name, reason in ALLOWED_NON_DEPLOYED_NAMES.items():
            with self.subTest(allowed=name):
                self.assertRegex(name, r"\AAWSManagedRules[A-Za-z0-9]+\Z")
                self.assertIn(
                    "https://docs.aws.amazon.com/",
                    reason,
                    "an allowed name must still cite the AWS page it is on",
                )


# ── Negative self-tests: each one is a defect this guard must catch ───────────
GOOD = "AWSManagedRulesCommonRuleSet"
GOOD_SQLI = "AWSManagedRulesSQLiRuleSet"


class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_the_real_tree_is_clean(self):
        for path in terraform_files():
            text = path.read_text(encoding="utf-8")
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(audit_rule_group_literals(text), [])
                self.assertEqual(audit_near_misses(text), [])

    def test_catches_the_sqli_capitalisation_trap(self):
        # The single most likely way this value goes wrong: "Sqli" reads as
        # correct to a human and does not exist at AWS.
        text = '  rule_group = "AWSManagedRulesSqliRuleSet"\n'
        findings = audit_rule_group_literals(text)
        self.assertTrue(findings)
        self.assertIn("AWSManagedRulesSqliRuleSet", findings[0])

    def test_catches_a_singular_rule_prefix(self):
        # "AWSManagedRuleCommonRuleSet" does not match the correct prefix at
        # all, so only the near-miss sweep sees it. That is why it exists.
        text = '  rule_group = "AWSManagedRuleCommonRuleSet"\n'
        self.assertEqual(audit_rule_group_literals(text), [])
        findings = audit_near_misses(text)
        self.assertTrue(findings)
        self.assertIn("AWSManagedRuleCommonRuleSet", findings[0])

    def test_catches_a_lower_cased_name(self):
        self.assertTrue(audit_near_misses('  x = "awsmanagedrulescommonruleset"\n'))

    def test_catches_a_separator_in_the_prefix(self):
        self.assertTrue(audit_near_misses('  x = "AWS_ManagedRulesCommonRuleSet"\n'))

    def test_catches_a_plausible_group_that_does_not_exist(self):
        # Reads perfectly. Is not published.
        text = '  rule_group = "AWSManagedRulesXSSRuleSet"\n'
        findings = audit_rule_group_literals(text)
        self.assertTrue(findings)
        self.assertIn("not one this repository has verified", findings[0])

    def test_catches_a_real_group_that_was_never_cited(self):
        # AWSManagedRulesLinuxRuleSet IS a real AWS group. It is still a
        # finding here, because nothing in this repository has checked it. The
        # rule is "cited", not "plausible".
        self.assertTrue(
            audit_rule_group_literals('  rule_group = "AWSManagedRulesLinuxRuleSet"\n')
        )

    def test_catches_a_name_under_an_unrelated_local(self):
        # Probe A from the ARCH-26 review, translated: the next group added
        # under a local name this guard never heard of.
        text = (
            "locals {\n"
            '  extra_waf_group = "AWSManagedRulesAnticipatedRuleSet"\n'
            "}\n"
        )
        self.assertTrue(audit_rule_group_literals(text))

    def test_catches_a_variable_default(self):
        text = (
            'variable "waf_rule_group" {\n'
            "  type    = string\n"
            '  default = "AWSManagedRulesBotControlRuleSet"\n'
            "}\n"
        )
        self.assertTrue(audit_rule_group_literals(text))

    def test_catches_a_map_entry_and_a_module_argument(self):
        self.assertTrue(
            audit_rule_group_literals(
                '  groups = { sqli = "AWSManagedRulesSqliRuleSet" }\n'
            )
        )
        self.assertTrue(
            audit_rule_group_literals(
                'module "security" {\n  waf_group = "AWSManagedRulesPhpRuleSet"\n}\n'
            )
        )

    def test_catches_a_name_behind_a_function_or_interpolation(self):
        for form in (
            'format("%s", "AWSManagedRulesSqliRuleSet")',
            '"${""}AWSManagedRulesSqliRuleSet"',
        ):
            with self.subTest(form=form):
                self.assertTrue(audit_rule_group_literals(f"  name = {form}\n"))

    def test_catches_a_name_in_a_tfvars_or_json_file(self):
        self.assertTrue(
            audit_rule_group_literals('waf_group = "AWSManagedRulesSqliRuleSet"\n')
        )
        self.assertTrue(
            audit_rule_group_literals(
                '{"waf_group": "AWSManagedRulesSqliRuleSet"}\n'
            )
        )

    def test_a_verified_name_anywhere_is_not_a_finding(self):
        for name in KNOWN_RULE_GROUPS:
            with self.subTest(rule_group=name):
                self.assertEqual(audit_rule_group_literals(f'  x = "{name}"\n'), [])
                self.assertEqual(audit_near_misses(f'  x = "{name}"\n'), [])

    def test_the_attribute_check_catches_a_bad_name_in_a_statement(self):
        text = (
            "        managed_rule_group_statement {\n"
            '          name        = "AWSManagedRulesSqliRuleSet"\n'
            '          vendor_name = "AWS"\n'
            "        }\n"
        )
        findings = audit_managed_name_assignments(text)
        self.assertTrue(findings)
        self.assertIn("AWSManagedRulesSqliRuleSet", findings[0])

    def test_the_attribute_check_accepts_a_verified_name_and_an_expression(self):
        good = (
            "        managed_rule_group_statement {\n"
            f'          name        = "{GOOD_SQLI}"\n'
            '          vendor_name = "AWS"\n'
            "        }\n"
        )
        self.assertEqual(audit_managed_name_assignments(good), [])
        expression = (
            "        managed_rule_group_statement {\n"
            "          name        = data.aws_wafv2_managed_rule_group.m[k].name\n"
            '          vendor_name = "AWS"\n'
            "        }\n"
        )
        self.assertEqual(audit_managed_name_assignments(expression), [])

    def test_the_locals_audit_catches_a_dropped_group(self):
        text = (
            "locals {\n"
            f'  rule_group = "{GOOD}"\n'
            f"  # {BASELINE_DOC}\n"
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertTrue(findings)
        self.assertIn("expected", findings[0])

    def test_the_locals_audit_catches_a_right_name_with_no_citation(self):
        text = "locals {\n" + "".join(
            f'  rule_group = "{name}"\n' for name in EXPECTED_IN_LOCALS
        ) + "}\n"
        findings = audit_locals_citations(text)
        self.assertEqual(len(findings), len(EXPECTED_IN_LOCALS), findings)
        self.assertTrue(
            all("no comment line above it" in f for f in findings), findings
        )

    def test_the_locals_audit_catches_a_cited_label_whose_url_is_missing(self):
        # The label is right but the page it names is nowhere in the file, so
        # the reader cannot follow the citation.
        text = (
            "locals {\n"
            "  # baseline page\n"
            f'  rule_group = "{EXPECTED_IN_LOCALS[0]}"\n'
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertTrue(any("does not appear in the file" in f for f in findings))

    def test_the_constraint_reader_finds_every_declaration(self):
        constraints = aws_provider_constraints()
        self.assertTrue(constraints)
        self.assertEqual(len(constraints), count_aws_provider_declarations())
        self.assertIn(
            "infra/terraform/environments/dev/workload/providers.tf",
            {where for where, _ in constraints},
        )
        for where, spec in constraints:
            with self.subTest(file=where):
                self.assertIsNotNone(spec)
                self.assertFalse(
                    allows_v6_29(spec),
                    f"{where} pins {spec!r}, which now permits a hashicorp/aws "
                    "that has aws_wafv2_managed_rule_group. The ARCH-27 note "
                    "in the security module says the plan-time lookup is "
                    "impossible; that is no longer true, so add the data source",
                )

    def test_the_constraint_reader_classifies_specs_correctly(self):
        # `~> 6.0` is the case a hand-rolled parser gets wrong and the single
        # most likely way this repository will be written when it finally
        # leaves 5.x. Two components means the MINOR may increment, so it
        # resolves 6.29 and the guard must demand the data source.
        blocks = (
            "~> 5.0",
            "~> 5.100",
            "~> 6.0.0",
            "~> 6.28.0",
            "< 6.29",
            "= 5.100.0",
            "5.100.0",
            ">= 5.0, < 6.0",
            "~> 5.0, != 5.90.0",
        )
        allows = (
            "~> 6.0",
            "~> 6.28",
            "~> 6.29",
            "~> 6.29.0",
            "~> 6.30",
            "~> 7.0",
            ">= 5.0",
            ">= 6.0, < 7.0",
            ">= 6.29.0",
            ">= 6.29.0, < 7.0",
            "6.29.0",
            "!= 6.29.0",
            "> 6.0",
        )
        for spec in blocks:
            with self.subTest(spec=spec, expect="cannot resolve the data source"):
                self.assertFalse(allows_v6_29(spec))
        for spec in allows:
            with self.subTest(spec=spec, expect="can resolve the data source"):
                self.assertTrue(allows_v6_29(spec))

    def test_a_reformatted_provider_block_is_still_read(self):
        # A comment between source and version is fmt-clean. The old adjacent
        # line rule dropped such a file from the set entirely, and the version
        # check then passed without ever seeing it.
        text = (
            "terraform {\n"
            "  required_providers {\n"
            "    aws = {\n"
            '      source = "hashicorp/aws"\n'
            "      # bumped for the ARCH-27 follow-up\n"
            '      version = "~> 6.30"\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(len(SOURCE_IS_AWS.findall(text)), 1)
        lines = text.splitlines()
        index = next(i for i, line in enumerate(lines) if SOURCE_IS_AWS.search(line))
        window = lines[max(0, index - PROVIDER_WINDOW) : index + PROVIDER_WINDOW + 1]
        specs = [m.group(1) for m in (VERSION_SPEC.search(t) for t in window) if m]
        self.assertEqual(specs[0], "~> 6.30")
        self.assertTrue(allows_v6_29(specs[0]))

    def test_a_rule_action_override_is_not_a_finding(self):
        # The most ordinary WAF tuning there is. Flagging it would send the
        # author to KNOWN_RULE_GROUPS, where another test rejects the entry
        # for not being AWSManagedRules-shaped — an unsatisfiable instruction,
        # and the way a guard gets deleted instead of followed.
        text = (
            "        managed_rule_group_statement {\n"
            f'          name        = "{GOOD}"\n'
            '          vendor_name = "AWS"\n'
            "\n"
            "          rule_action_override {\n"
            '            name = "SizeRestrictions_BODY"\n'
            "            action_to_use { count {} }\n"
            "          }\n"
            "        }\n"
        )
        self.assertEqual(audit_managed_name_assignments(text), [])

    def test_a_nested_block_before_the_name_no_longer_hides_it(self):
        # The old non-greedy body regex stopped at the first closing brace, so
        # a scope_down_statement placed first truncated the body and the name
        # was never examined at all.
        text = (
            "        managed_rule_group_statement {\n"
            "          scope_down_statement {\n"
            "            byte_match_statement {\n"
            '              search_string = "x"\n'
            "            }\n"
            "          }\n"
            '          name        = "AWSManagedRulesSqliRuleSet"\n'
            '          vendor_name = "AWS"\n'
            "        }\n"
        )
        findings = audit_managed_name_assignments(text)
        self.assertTrue(findings)
        self.assertIn("AWSManagedRulesSqliRuleSet", findings[0])

    def test_a_fourth_group_from_an_already_cited_page_still_needs_its_own(self):
        # The hole a file-wide "is the URL present" check leaves: both pages
        # are already cited, so a fourth group from either one would need no
        # new citation text whatsoever.
        text = (
            "locals {\n"
            f"  # {BASELINE_DOC}\n"
            f"  # {USE_CASE_DOC}\n"
            + "".join(
                f'  rule_group = "{name}"\n' for name in EXPECTED_IN_LOCALS
            )
            + '  rule_group = "AWSManagedRulesAmazonIpReputationList"\n'
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertTrue(findings)
        self.assertTrue(any("expected" in f for f in findings))

    def test_a_comment_naming_the_wrong_page_is_a_finding(self):
        text = (
            "locals {\n"
            f"  # {BASELINE_DOC}\n"
            f"  # {USE_CASE_DOC}\n"
            "  # baseline page\n"
            f'  rule_group = "{EXPECTED_IN_LOCALS[0]}"\n'
            "  # baseline page\n"
            f'  rule_group = "{EXPECTED_IN_LOCALS[1]}"\n'
            "  # baseline page\n"
            f'  rule_group = "{EXPECTED_IN_LOCALS[2]}"\n'
            "}\n"
        )
        findings = audit_locals_citations(text)
        self.assertTrue(findings)
        self.assertTrue(any("use-case page" in f for f in findings))

    def test_no_rule_group_name_hides_in_a_workflow(self):
        # The one realistic evasion the Terraform-only sweep cannot see: a
        # variable with NO default, fed by `-var=` from a workflow.
        # 210-deploy.yml already passes ~30 of those, so this is the
        # repository's established way of getting a value into Terraform.
        workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
        self.assertTrue(workflows, "no workflows found")
        for path in workflows:
            findings = audit_rule_group_literals(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_locals_audit_passes_on_the_real_file(self):
        self.assertEqual(
            audit_locals_citations(SECURITY_LOCALS.read_text(encoding="utf-8")), []
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
