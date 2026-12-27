"""Offline guard: a CloudWatch log group that nothing writes to and nothing
reads must never come back.

Board AWS ARCH-08 follow-up (#118). `modules/observability` declared

    resource "aws_cloudwatch_log_group" "contributor_insights" {
      count = var.enable_contributor_insights ? 1 : 0
      name  = "/ecs/${var.name_prefix}/contributor-insights"
      ...
    }

with the variable defaulting to `true`, under a comment promising Contributor
Insights rules for "top requesters, top error paths, top slow endpoints". No
`aws_cloudwatch_contributor_insight_rule` was ever written, no task definition
pointed `awslogs-group` at the group, no metric or subscription filter read it,
and no module output exported it. Every deploy created it and it stayed empty.
An empty log group costs nothing and risks nothing; what it does is read, to an
auditor and to the next engineer, as observability that exists.

WHAT THIS GUARD ASSERTS, exactly:

1. CONSUMERS. Every `aws_cloudwatch_log_group` declared anywhere under
   `infra/terraform` is referenced by something that writes to it or reads it.
   Accepted as evidence, and nothing else is:
     a. a reference to `aws_cloudwatch_log_group.<name>` inside another
        `resource`, `data` or `locals` block in the SAME directory — a metric
        filter, a subscription filter, a WAF logging configuration, a flow log
        destination, an IAM policy document naming its ARN;
     b. an `output` in that directory whose value references the group, where
        that output is itself consumed: some root declares a `module` block
        whose `source` resolves to the directory, and `module.<name>.<output>`
        appears inside a `resource`, `data` or `locals` block, or as an
        argument of another `module` block, anywhere in the tree.
   A `removed` block is NOT a consumer. A root `output` that only re-exports
   the value to a human is NOT a consumer: re-export is not a writer.
2. CONTRIBUTOR INSIGHTS. No log group whose name mentions `contributor-insights`
   may exist unless the tree also declares at least one
   `aws_cloudwatch_contributor_insight_rule`, and `enable_contributor_insights`
   is declared nowhere.
3. THE FORGET BLOCKS. Every `removed` block in a workload root whose `from`
   is an `aws_cloudwatch_log_group` sets `lifecycle { destroy = false }`, as
   code inside the `lifecycle` block. The roots carried one for
   `module.observability.aws_cloudwatch_log_group.contributor_insights` until
   #49 (T-106) retired it: no environment had ever been applied, so it was a
   no-op everywhere, and today the roots carry none. A clone whose state still
   holds the group gets a plan that `scripts/ci/refuse_destructive_plan.py`
   refuses (`aws_cloudwatch_log_group` is in 210-deploy's
   `PROTECTED_RESOURCE_TYPES`), never a deletion; the fix there is to re-add
   the block from git history for one apply. This check is what keeps that
   re-added block from being written as a delete.

WHAT IT DOES NOT PROVE:

  * Nothing about a live account. No plan, no apply, no AWS call. It cannot
    show that a log line was ever delivered, that the log group exists, or that
    a clone's state is free of the retired address.
  * It matches the Terraform ADDRESS `aws_cloudwatch_log_group.<name>`. A
    consumer that reaches a group by rebuilding its name as a string, rather
    than through the resource or an output of it, is invisible here and is
    reported as orphaned. That is deliberate: such a consumer has no dependency
    edge either, so Terraform can create the writer before the group.
  * A reference is enough; the guard does not ask whether the REFERRING block
    is itself alive. `locals { _unused = aws_cloudwatch_log_group.orphan.arn }`,
    or a `data "aws_iam_policy_document"` no role attaches, satisfies it. One
    line of that shape would let this finding back in with the build green,
    and a reviewer has to catch it. Narrowing the accepted set to types that
    provably write or read was considered and rejected: it would turn every new
    CloudWatch consumer type into a guard edit, and the guard would start
    failing honest configurations, which is how guards get deleted.
  * It does not evaluate `count` or `for_each`. A group gated off in every root
    still counts as declared; `test_alarm_delivery.py` is what reasons about
    reachability under a root's defaults.
  * `consumed_in_directory` does not count a `module` argument in the same
    directory, though `module_output_consumed` does. A root-level log group
    passed straight into a module would be reported as an orphan. That is a
    false positive, which fails closed, and no such group exists today.
  * It says nothing about retention, encryption or whether the logs are useful.

Python standard library only; no Terraform, no cloud, no init.
"""

import re
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
WORKLOAD_ROOTS = (
    TERRAFORM_DIR / "environments" / "dev" / "workload",
    TERRAFORM_DIR / "environments" / "prod" / "workload",
)

LOG_GROUP_TYPE = "aws_cloudwatch_log_group"
INSIGHT_RULE_TYPE = "aws_cloudwatch_contributor_insight_rule"
RETIRED_VARIABLE = "enable_contributor_insights"
# The log group address the roots forgot until #49; the self-tests use it.
FORGOTTEN_ADDRESS = (
    "module.observability.aws_cloudwatch_log_group.contributor_insights"
)

# Block kinds whose body counts as a real consumer of a referenced resource.
CONSUMING_KINDS = ("resource", "data", "locals")


# ─── Lexing: HCL as text, with comments, strings and heredocs masked out ─────


def code_mask(text):
    """True for every character that is HCL code, False inside a comment, a
    quoted string or a heredoc, so a brace or a reference in any of those is
    never read as code."""
    mask = [True] * len(text)
    n = len(text)
    i = 0
    while i < n:
        c = text[i]
        if c == "#" or (c == "/" and text.startswith("//", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
        elif c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                if text[j] == "\n":
                    break
                j += 1
        elif text.startswith("<<", i):
            opener = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n", text[i:])
            if not opener:
                i += 1
                continue
            closer = re.search(
                r"\n[ \t]*" + re.escape(opener.group(1)) + r"[ \t]*(\n|$)", text[i:]
            )
            j = i + (closer.end() if closer else n - i)
        else:
            i += 1
            continue
        for k in range(i, min(j, n)):
            mask[k] = False
        i = max(j, i + 1)
    return mask


def _matching_brace(text, mask, open_index, opener="{", closer="}"):
    depth = 0
    for i in range(open_index, len(text)):
        if not mask[i]:
            continue
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return i
    return None


# A block header: a bare keyword, then zero or more quoted labels. Leading
# horizontal whitespace is allowed, because an indented top-level block is
# valid HCL and an earlier version of this guard, anchored at column zero, was
# blind to one. Nested blocks (`lifecycle {`, `tags = {`) are yielded too; every
# caller filters on `kind`, and `tags = {` does not match at all because of the
# `=`. `terraform fmt -check` is a separate 300-validate gate that would
# reindent such a block anyway: the two checks are belt and braces, and this one
# no longer depends on the other.
TOP_LEVEL_HEADER = re.compile(
    r'(?m)^[ \t]*(?P<kind>[A-Za-z_][A-Za-z0-9_]*)(?P<labels>(?:[ \t]+"[^"]*")*)[ \t]*\{'
)
LABEL = re.compile(r'"([^"]*)"')


def top_level_blocks(text):
    """Yield (kind, [labels], body) for every block that starts at column zero
    outside a comment, a string or a heredoc."""
    mask = code_mask(text)
    for match in TOP_LEVEL_HEADER.finditer(text):
        if not mask[match.start()]:
            continue
        open_index = text.index("{", match.end() - 1)
        close_index = _matching_brace(text, mask, open_index)
        if close_index is None:
            continue
        yield (
            match.group("kind"),
            LABEL.findall(match.group("labels")),
            text[open_index + 1 : close_index],
        )


def references(body, token):
    """True when `token` appears in `body` as code, followed by a non-word
    character or end of text, so `.xray` never matches `.xray_daemon`."""
    mask = code_mask(body)
    pattern = re.compile(re.escape(token) + r"(?![A-Za-z0-9_])")
    return any(mask[m.start()] for m in pattern.finditer(body))


def collapse(expression):
    """Collapse all whitespace to single spaces, so alignment and line breaks
    never change a result."""
    return re.sub(r"\s+", " ", expression).strip()


def documents(directory):
    """Every .tf file in one directory, concatenated."""
    return "\n".join(
        tf_source.read(path) for path in tf_source.terraform_files(directory)
    )


def terraform_directories():
    """Every directory under infra/terraform that holds at least one .tf."""
    found = {path.parent for path in tf_source.terraform_files(TERRAFORM_DIR)}
    return sorted(found)


def whole_tree():
    """directory -> its concatenated .tf text."""
    return {directory: documents(directory) for directory in terraform_directories()}


# ─── Who consumes a log group ────────────────────────────────────────────────


def log_groups(text):
    """[(name, body)] for every aws_cloudwatch_log_group in one document."""
    return [
        (labels[1], body)
        for kind, labels, body in top_level_blocks(text)
        if kind == "resource" and len(labels) == 2 and labels[0] == LOG_GROUP_TYPE
    ]


def module_blocks(text):
    """[(name, source)] for every module block, source collapsed and unquoted."""
    found = []
    for kind, labels, body in top_level_blocks(text):
        if kind != "module" or len(labels) != 1:
            continue
        match = re.search(r'(?m)^[ \t]*source[ \t]*=[ \t]*"([^"]*)"', body)
        found.append((labels[0], match.group(1) if match else None))
    return found


def module_names_for(tree, directory):
    """Every `module "<name>"` block anywhere in the tree whose source resolves
    to `directory`, as (root directory, module name)."""
    found = []
    for root, text in tree.items():
        for name, source in module_blocks(text):
            if not source or not source.startswith("."):
                continue
            if (root / source).resolve() == directory.resolve():
                found.append((root, name))
    return found


def output_blocks(text):
    """[(name, body)] for every output block."""
    return [
        (labels[0], body)
        for kind, labels, body in top_level_blocks(text)
        if kind == "output" and len(labels) == 1
    ]


def consumed_in_directory(text, address, own_body):
    """A `resource`, `data` or `locals` block in this directory, other than the
    log group's own block, that references the address."""
    for kind, _labels, body in top_level_blocks(text):
        if kind not in CONSUMING_KINDS:
            continue
        if body == own_body:
            continue
        if references(body, address):
            return True
    return False


def exporting_outputs(text, address):
    """Names of the outputs in this directory whose value references the group."""
    return [name for name, body in output_blocks(text) if references(body, address)]


def module_output_consumed(tree, module_name, output_name):
    """`module.<module_name>.<output_name>` used by a resource, a data source, a
    locals block or another module's argument, anywhere in the tree. A root
    `output` block re-exporting it does not count."""
    token = f"module.{module_name}.{output_name}"
    for text in tree.values():
        for kind, _labels, body in top_level_blocks(text):
            if kind in CONSUMING_KINDS or kind == "module":
                if references(body, token):
                    return True
    return False


def orphan_findings(tree):
    """One finding per log group with no writer and no reader."""
    findings = []
    for directory, text in sorted(tree.items()):
        for name, body in log_groups(text):
            address = f"{LOG_GROUP_TYPE}.{name}"
            where = directory.relative_to(ROOT).as_posix()
            if consumed_in_directory(text, address, body):
                continue
            exported = exporting_outputs(text, address)
            reached = [
                f"{module_name}.{output_name}"
                for _root, module_name in module_names_for(tree, directory)
                for output_name in exported
                if module_output_consumed(tree, module_name, output_name)
            ]
            if reached:
                continue
            detail = (
                f"exported by output {', '.join(sorted(exported))} but no module "
                "argument, resource, data source or local reads that output"
                if exported
                else "no output exports it either"
            )
            findings.append(
                f"{where}: {address} has no writer and no reader — {detail}. "
                "An empty log group reads as observability and delivers none; "
                "wire it to something or take it out with a `removed` block."
            )
    return findings


# ─── Contributor Insights specifically ───────────────────────────────────────

CONTRIBUTOR_NAME = re.compile(r"contributor[-_]insights")


def contributor_findings(tree):
    findings = []
    has_rule = any(
        kind == "resource" and labels and labels[0] == INSIGHT_RULE_TYPE
        for text in tree.values()
        for kind, labels, _body in top_level_blocks(text)
    )
    for directory, text in sorted(tree.items()):
        where = directory.relative_to(ROOT).as_posix()
        for name, body in log_groups(text):
            name_line = re.search(r'(?m)^[ \t]*name[ \t]*=[ \t]*(.+)$', body)
            subject = f"{name} {name_line.group(1) if name_line else ''}"
            if CONTRIBUTOR_NAME.search(subject) and not has_rule:
                findings.append(
                    f"{where}: {LOG_GROUP_TYPE}.{name} is a Contributor Insights "
                    f"log group and the tree declares no {INSIGHT_RULE_TYPE}. "
                    "A rule reads an existing log group and never needs one of "
                    "its own, so this group would stay empty."
                )
        for kind, labels, _body in top_level_blocks(text):
            if kind == "variable" and labels and labels[0] == RETIRED_VARIABLE:
                findings.append(
                    f"{where}: var.{RETIRED_VARIABLE} is declared again. It gated "
                    "the orphan log group removed for #118; bringing it back "
                    "needs the rules too."
                )
    return findings


# ─── The forget blocks in the workload roots ─────────────────────────────────


def removed_blocks(text):
    """[(from address, body)] for every `removed` block."""
    found = []
    for kind, _labels, body in top_level_blocks(text):
        if kind != "removed":
            continue
        match = re.search(r"(?m)^[ \t]*from[ \t]*=[ \t]*(.+)$", body)
        found.append((collapse(match.group(1)) if match else "", body))
    return found


def destroy_is_false(removed_body):
    """True only when a `lifecycle` block INSIDE this `removed` block sets
    `destroy = false` as code.

    Not a raw text search: `# destroy = false` in a comment, the same text in a
    heredoc, and a `destroy = false` written outside the `lifecycle` block all
    have to miss, because none of them stops the apply deleting the resource."""
    for kind, _labels, lifecycle in top_level_blocks(removed_body):
        if kind != "lifecycle":
            continue
        mask = code_mask(lifecycle)
        for match in re.finditer(r"destroy[ \t]*=[ \t]*false(?![A-Za-z0-9_])", lifecycle):
            if mask[match.start()]:
                return True
    return False


def forget_findings(root_text):
    """One finding per `removed` block for a log group that would delete it.

    Having no such block is not a finding: the roots carry none since #49."""
    findings = []
    for target, body in removed_blocks(root_text):
        if f"{LOG_GROUP_TYPE}." not in target:
            continue
        if not destroy_is_false(body):
            findings.append(
                f"the `removed` block for {target} does not set "
                "`lifecycle { destroy = false }`, so the apply would DELETE the "
                "log group instead of forgetting it."
            )
    return findings


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.tree = whole_tree()
        self.assertTrue(self.tree, f"no .tf files found under {TERRAFORM_DIR}")

    def test_every_log_group_has_a_writer_or_a_reader(self):
        declared = [
            (directory, name)
            for directory, text in self.tree.items()
            for name, _body in log_groups(text)
        ]
        self.assertTrue(declared, "no aws_cloudwatch_log_group found to check")
        findings = orphan_findings(self.tree)
        self.assertEqual(findings, [], "\n".join(findings))

    def test_no_contributor_insights_group_without_a_rule(self):
        findings = contributor_findings(self.tree)
        self.assertEqual(findings, [], "\n".join(findings))

    def test_no_workload_root_removes_a_log_group_by_deleting_it(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.parent.name):
                findings = forget_findings(documents(root))
                self.assertEqual(findings, [], "\n".join(findings))


# ─── Negative self-tests: the real defect, and every way past an earlier
#     version of this guard ───────────────────────────────────────────────────

ORPHAN = (
    'resource "aws_cloudwatch_log_group" "contributor_insights" {\n'
    "  count             = var.enable_contributor_insights ? 1 : 0\n"
    '  name              = "/ecs/${var.name_prefix}/contributor-insights"\n'
    "}\n"
)
WRITTEN = (
    'resource "aws_cloudwatch_log_group" "api" {\n'
    "  name = local.api_log_group_name\n}\n"
    'resource "aws_cloudwatch_log_metric_filter" "api_errors" {\n'
    "  log_group_name = aws_cloudwatch_log_group.api.name\n}\n"
)


class GuardCatchesTheDefectTests(unittest.TestCase):
    def _tree(self, **directories):
        return {TERRAFORM_DIR / key: text for key, text in directories.items()}

    # ─── orphan detection ────────────────────────────────────────────────────

    def test_catches_the_real_orphan(self):
        findings = orphan_findings(self._tree(observability=ORPHAN))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("contributor_insights", findings[0])
        self.assertIn("no writer and no reader", findings[0])

    def test_a_group_a_metric_filter_reads_is_not_a_finding(self):
        self.assertEqual(orphan_findings(self._tree(observability=WRITTEN)), [])

    def test_alignment_and_line_breaks_do_not_hide_the_consumer(self):
        text = (
            'resource "aws_cloudwatch_log_group" "api" {\n  name="x"\n}\n'
            'resource "aws_cloudwatch_log_metric_filter" "f" {\n'
            "  log_group_name =\n    aws_cloudwatch_log_group.api.name\n}\n"
        )
        self.assertEqual(orphan_findings(self._tree(observability=text)), [])

    def test_a_commented_out_consumer_does_not_count(self):
        text = (
            'resource "aws_cloudwatch_log_group" "api" {\n  name = "x"\n}\n'
            'resource "aws_cloudwatch_log_metric_filter" "f" {\n'
            "  # log_group_name = aws_cloudwatch_log_group.api.name\n}\n"
        )
        findings = orphan_findings(self._tree(observability=text))
        self.assertEqual(len(findings), 1, findings)

    def test_a_mention_inside_a_string_does_not_count(self):
        text = (
            'resource "aws_cloudwatch_log_group" "api" {\n  name = "x"\n}\n'
            'resource "aws_cloudwatch_dashboard" "d" {\n'
            '  dashboard_body = "aws_cloudwatch_log_group.api.name"\n}\n'
        )
        findings = orphan_findings(self._tree(observability=text))
        self.assertEqual(len(findings), 1, findings)

    def test_a_removed_block_is_not_a_consumer(self):
        # The way past the first version of this guard: the forget block in the
        # root names the address, which made the orphan look consumed.
        tree = self._tree(
            observability=ORPHAN,
            **{
                "environments/dev/workload": (
                    'module "observability" {\n'
                    '  source = "../../../modules/observability"\n}\n'
                    "removed {\n"
                    "  from = module.observability."
                    "aws_cloudwatch_log_group.contributor_insights\n"
                    "  lifecycle {\n    destroy = false\n  }\n}\n"
                )
            },
        )
        findings = orphan_findings(tree)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("contributor_insights", findings[0])

    def test_a_prefix_name_is_not_mistaken_for_the_group(self):
        # `.xray` must not be satisfied by `.xray_daemon`.
        text = (
            'resource "aws_cloudwatch_log_group" "xray" {\n  name = "x"\n}\n'
            'resource "aws_cloudwatch_log_group" "xray_daemon" {\n  name = "y"\n}\n'
            'resource "aws_ecs_task_definition" "t" {\n'
            "  g = aws_cloudwatch_log_group.xray_daemon.name\n}\n"
        )
        findings = orphan_findings(self._tree(observability=text))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("aws_cloudwatch_log_group.xray ", findings[0] + " ")

    # ─── the output chain ────────────────────────────────────────────────────

    MODULE_WITH_OUTPUT = (
        'resource "aws_cloudwatch_log_group" "xray" {\n  name = "x"\n}\n'
        'output "xray_log_group_name" {\n'
        "  value = one(aws_cloudwatch_log_group.xray[*].name)\n}\n"
    )

    def test_an_output_a_second_module_consumes_is_enough(self):
        tree = self._tree(
            **{
                "modules/observability": self.MODULE_WITH_OUTPUT,
                "environments/dev/workload": (
                    'module "observability" {\n'
                    '  source = "../../../modules/observability"\n}\n'
                    'module "compute" {\n'
                    '  source = "../../../modules/compute"\n'
                    "  xray_log_group_name = "
                    "module.observability.xray_log_group_name\n}\n"
                ),
            }
        )
        self.assertEqual(orphan_findings(tree), [])

    def test_an_output_only_re_exported_by_a_root_is_not_enough(self):
        # Re-export to a human is not a writer. This was the second bypass.
        tree = self._tree(
            **{
                "modules/observability": self.MODULE_WITH_OUTPUT,
                "environments/dev/workload": (
                    'module "observability" {\n'
                    '  source = "../../../modules/observability"\n}\n'
                    'output "xray_log_group_name" {\n'
                    "  value = module.observability.xray_log_group_name\n}\n"
                ),
            }
        )
        findings = orphan_findings(tree)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("no module argument", findings[0])

    def test_an_unused_output_alone_is_not_enough(self):
        tree = self._tree(**{"modules/observability": self.MODULE_WITH_OUTPUT})
        findings = orphan_findings(tree)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("exported by output xray_log_group_name", findings[0])

    def test_a_source_repoint_does_not_make_the_chain_vacuous(self):
        # Third bypass: pinning the module path by name meant a `source` edit
        # silently stopped the chain from being checked. The source is resolved.
        tree = self._tree(
            **{
                "modules/observability": self.MODULE_WITH_OUTPUT,
                "environments/dev/workload": (
                    'module "observability" {\n'
                    '  source = "../../../modules/somewhere-else"\n}\n'
                    'module "compute" {\n'
                    '  source = "../../../modules/compute"\n'
                    "  xray_log_group_name = "
                    "module.observability.xray_log_group_name\n}\n"
                ),
            }
        )
        findings = orphan_findings(tree)
        self.assertEqual(len(findings), 1, findings)

    # ─── contributor insights and the forget blocks ──────────────────────────

    def test_a_contributor_group_without_a_rule_is_a_finding(self):
        findings = contributor_findings(self._tree(observability=ORPHAN))
        self.assertTrue(any("declares no " in f for f in findings), findings)

    def test_a_contributor_group_with_a_rule_is_allowed(self):
        text = (
            ORPHAN
            + 'resource "aws_cloudwatch_contributor_insight_rule" "top" {\n'
            "  rule_name = \"top\"\n}\n"
        )
        findings = contributor_findings(self._tree(observability=text))
        self.assertEqual(
            [f for f in findings if "declares no " in f], [], findings
        )

    def test_the_retired_variable_coming_back_is_a_finding(self):
        text = f'variable "{RETIRED_VARIABLE}" {{\n  default = true\n}}\n'
        findings = contributor_findings(self._tree(observability=text))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("declared again", findings[0])

    def test_a_root_with_no_forget_block_is_not_a_finding(self):
        # Since #49 the roots carry none; absence must not fail the build.
        self.assertEqual(forget_findings('module "observability" {\n}\n'), [])

    def test_a_removed_block_for_another_type_is_out_of_scope(self):
        text = "removed {\n  from = module.network.aws_flow_log.this\n}\n"
        self.assertEqual(forget_findings(text), [])

    def test_a_forget_block_without_destroy_false_is_a_finding(self):
        text = f"removed {{\n  from = {FORGOTTEN_ADDRESS}\n}}\n"
        findings = forget_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("would DELETE", findings[0])

    def test_a_commented_out_destroy_false_does_not_count(self):
        text = (
            f"removed {{\n  from = {FORGOTTEN_ADDRESS}\n\n"
            "  lifecycle {\n"
            "    # destroy = false\n"
            "    destroy = true\n"
            "  }\n}\n"
        )
        findings = forget_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("would DELETE", findings[0])

    def test_destroy_false_outside_the_lifecycle_block_does_not_count(self):
        text = (
            f"removed {{\n  from = {FORGOTTEN_ADDRESS}\n"
            "  destroy = false\n}\n"
        )
        findings = forget_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("would DELETE", findings[0])

    def test_destroy_true_is_a_finding(self):
        text = (
            f"removed {{\n  from = {FORGOTTEN_ADDRESS}\n\n"
            "  lifecycle {\n    destroy = true\n  }\n}\n"
        )
        self.assertEqual(len(forget_findings(text)), 1)

    def test_an_indented_removed_block_is_still_seen(self):
        text = (
            f"  removed {{\n    from = {FORGOTTEN_ADDRESS}\n\n"
            "    lifecycle {\n      destroy = false\n    }\n  }\n"
        )
        self.assertEqual(forget_findings(text), [])

    def test_an_indented_orphan_log_group_is_still_caught(self):
        # Valid HCL, invisible to the column-zero-anchored first version.
        indented = "".join("  " + line + "\n" for line in ORPHAN.splitlines())
        findings = orphan_findings({TERRAFORM_DIR / "observability": indented})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("contributor_insights", findings[0])

    def test_the_real_forget_block_shape_passes(self):
        text = (
            f"removed {{\n  from = {FORGOTTEN_ADDRESS}\n\n"
            "  lifecycle {\n    destroy = false\n  }\n}\n"
        )
        self.assertEqual(forget_findings(text), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
