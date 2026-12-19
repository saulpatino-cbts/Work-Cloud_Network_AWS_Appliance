"""Offline guard: a CloudWatch alarm that notifies nobody, and an alarm or
dashboard that no root can create, must never come back.

AWS ARCH-08 (board issue #77). The observability module declared eight alarms
and a dashboard. The alarm topic had no subscription, so nothing reached a
person; `local.alarm_actions` carried a `!= null ? [...] : []` branch, so the
actions could resolve to the empty list; and the workload roots passed neither
`alb_arn_suffix` nor `enable_dashboard`, so the two ALB alarms and the whole
dashboard were declared but never created. Every one of those reads as working
monitoring in review and delivers nothing.

WHAT THIS GUARD ASSERTS, exactly:

1. DELIVERY. Every `aws_cloudwatch_metric_alarm` anywhere under
   `infra/terraform` sets both `alarm_actions` and `ok_actions`, and neither can
   resolve to an empty list. A literal `[]`, a missing attribute, and a `local`
   whose definition has an empty-list branch are all findings.
2. REACHABILITY. For each workload root, every `aws_cloudwatch_metric_alarm`
   and `aws_cloudwatch_dashboard` declared in `modules/observability` is created
   under that root's DEFAULTS — the module arguments the root actually passes,
   falling back to the module's own variable defaults, with each `count` /
   `for_each` gate evaluated.
3. WIRING. Both workload roots pass `alb_arn_suffix`, `enable_dashboard` and
   `alarm_notification_email` to the observability module, and `alb_arn_suffix`
   comes from the compute module rather than a literal.
4. SUBSCRIPTION. The module declares an `aws_sns_topic_subscription` against the
   alarm topic whose `endpoint` is a module variable, never a literal address,
   and that variable is declared in the module and in both workload roots. Its
   default is empty, which is the deliberate choice recorded in the variable's
   description: the topic exists and the alarms point at it even when no address
   is supplied.

WHAT IT DOES NOT PROVE:

  * Nothing about a live account. No plan, no apply, no AWS call. It cannot show
    that an alarm ever fired, that SNS accepted the subscription, that the
    recipient confirmed it (an SNS email subscription stays
    `PendingConfirmation` until a human clicks the link), or that the KMS key
    policy lets CloudWatch publish to the encrypted topic — that last one is
    `test_kms_key_policy.py`'s job, and it too is static.
  * Nothing about thresholds, periods or whether an alarm is a good alarm.
  * It does not build Terraform's dependency graph, so it cannot show the
    absence of a cycle between the compute and observability modules.
  * It resolves a module argument of the form `module.<name>.<output>` as
    "present and not null", which is true for an output reading a resource
    attribute and is how `alb_arn_suffix` is now passed. Every such assumption
    is listed by `unresolved_module_outputs()` and printed by the reachability
    test, so it is visible rather than silent.
  * It reads literal HCL as text. Any expression outside the small grammar
    below is reported as CANNOT RESOLVE OFFLINE and FAILS by that name. It is
    never treated as "fine" and never passes silently.

The grammar it evaluates: `true`, `false`, `null`, a quoted string, `var.NAME`,
`local.NAME`, `module.NAME.OUTPUT`, `X == null`, `X != null`, `!X`, `A && B`,
`A || B`, parentheses, and the ternaries `COND ? 1 : 0` and
`COND ? local.NAME : {}`.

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
OBSERVABILITY = TERRAFORM_DIR / "modules" / "observability"
WORKLOAD_ROOTS = (
    TERRAFORM_DIR / "environments" / "dev" / "workload",
    TERRAFORM_DIR / "environments" / "prod" / "workload",
)

ACTION_ATTRIBUTES = ("alarm_actions", "ok_actions")
GATED_TYPES = ("aws_cloudwatch_metric_alarm", "aws_cloudwatch_dashboard")

# The three arguments whose absence was the defect. Pinned by name so that
# deleting one fails here instead of quietly un-creating resources again.
REQUIRED_MODULE_ARGUMENTS = (
    "alarm_notification_email",
    "enable_dashboard",
    "alb_arn_suffix",
)
EMAIL_VARIABLE = "alarm_notification_email"


# ─── Sentinels ───────────────────────────────────────────────────────────────


class _Sentinel:
    def __init__(self, label):
        self.label = label

    def __repr__(self):
        return self.label


NULL = _Sentinel("NULL")
# A value the guard knows is present and not null (a module output reading a
# resource attribute) but whose content it cannot know offline.
PRESENT = _Sentinel("PRESENT")
UNRESOLVED = _Sentinel("UNRESOLVED")


class CannotResolve(Exception):
    """Raised for any expression outside the documented grammar."""


# ─── Lexing: HCL as text, with comments, strings and heredocs masked out ─────


def code_mask(text):
    """True for every character that is HCL code, False inside a comment, a
    quoted string or a heredoc, so a brace in any of those never opens a block."""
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


def blocks(text, header_pattern):
    """Yield (header match, body) for every top-level-visible block whose header
    matches, ignoring headers that appear inside a comment or a string."""
    mask = code_mask(text)
    for match in re.finditer(header_pattern, text):
        if not mask[match.start()]:
            continue
        open_index = text.find("{", match.end() - 1)
        if open_index < 0 or not mask[open_index]:
            continue
        close_index = _matching_brace(text, mask, open_index)
        if close_index is None:
            continue
        yield match, text[open_index + 1 : close_index]


RESOURCE_HEADER = r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{'
VARIABLE_HEADER = r'variable\s+"(?P<name>[^"]+)"\s*\{'
LOCALS_HEADER = r"(?m)^locals\s*\{"
MODULE_HEADER = r'module\s+"(?P<name>[^"]+)"\s*\{'


def attribute_expression(body, attribute):
    """The right-hand side of `attribute = ...`, whitespace-insensitive.

    A bracketed or braced value spanning several lines is returned whole; any
    other value runs to the end of its line. Returns None when the attribute is
    absent from this block."""
    mask = code_mask(body)
    for match in re.finditer(
        rf"(?m)^[ \t]*{re.escape(attribute)}[ \t]*=[ \t]*", body
    ):
        if not mask[match.start()]:
            continue
        start = match.end()
        if start < len(body) and body[start] in "[{":
            closer = {"[": "]", "{": "}"}[body[start]]
            end = _matching_brace(body, mask, start, body[start], closer)
            if end is None:
                raise CannotResolve(f"`{attribute}` has an unbalanced {body[start]}")
            return collapse(body[start : end + 1])
        return collapse(body[start:].split("\n", 1)[0])
    return None


def collapse(expression):
    """Collapse all whitespace, including newlines, to single spaces, and strip
    trailing commas, so alignment and line breaks never change a result."""
    text = re.sub(r"\s+", " ", expression).strip()
    return text.rstrip(",").strip()


def documents(directory):
    """Every .tf file in one directory, concatenated (locals, variables and
    resources of a module or root are visible to each other)."""
    return "\n".join(
        tf_source.read(path) for path in tf_source.terraform_files(directory)
    )


def terraform_files():
    return tf_source.terraform_files(TERRAFORM_DIR)


# ─── Terraform shapes ────────────────────────────────────────────────────────

LOCAL_DEFINITION = re.compile(r"(?m)^[ \t]*([A-Za-z_][A-Za-z0-9_-]*)[ \t]*=[ \t]*")


def locals_table(text):
    """local name -> expression, across every `locals {}` block in `text`."""
    table = {}
    for _, body in blocks(text, LOCALS_HEADER):
        mask = code_mask(body)
        for match in LOCAL_DEFINITION.finditer(body):
            if not mask[match.start()]:
                continue
            name = match.group(1)
            value = attribute_expression(body, name)
            if value is not None:
                table[name] = value
    return table


def variable_defaults(text):
    """variable name -> (has default, collapsed default expression)."""
    table = {}
    for match, body in blocks(text, VARIABLE_HEADER):
        default = attribute_expression(body, "default")
        table[match.group("name")] = (default is not None, default)
    return table


def resources(text, wanted_types=None):
    """(type, name, body) for every resource block, optionally filtered."""
    found = []
    for match, body in blocks(text, RESOURCE_HEADER):
        kind = match.group("type")
        if wanted_types is None or kind in wanted_types:
            found.append((kind, match.group("name"), body))
    return found


def module_arguments(text, module_name):
    """argument -> collapsed expression for one `module "<name>"` block, or None
    when the root declares no such module."""
    for match, body in blocks(text, MODULE_HEADER):
        if match.group("name") != module_name:
            continue
        arguments = {}
        mask = code_mask(body)
        for definition in LOCAL_DEFINITION.finditer(body):
            if not mask[definition.start()]:
                continue
            name = definition.group(1)
            arguments[name] = attribute_expression(body, name)
        return arguments
    return None


# ─── Expression evaluation (the documented grammar, nothing else) ────────────

QUOTED = re.compile(r'^"(?:[^"\\]|\\.)*"$')
VAR_REFERENCE = re.compile(r"^var\.([A-Za-z_][A-Za-z0-9_-]*)$")
LOCAL_REFERENCE = re.compile(r"^local\.([A-Za-z_][A-Za-z0-9_-]*)$")
MODULE_OUTPUT = re.compile(
    r"^module\.([A-Za-z_][A-Za-z0-9_-]*)\.([A-Za-z_][A-Za-z0-9_-]*)$"
)


def split_top_level(expression, operator):
    """Split on `operator` at bracket depth zero, outside strings."""
    mask = code_mask(expression)
    parts, depth, start, index = [], 0, 0, 0
    width = len(operator)
    while index < len(expression):
        char = expression[index]
        if mask[index]:
            if char in "([{":
                depth += 1
            elif char in ")]}":
                depth -= 1
            elif depth == 0 and expression.startswith(operator, index):
                parts.append(expression[start:index])
                index += width
                start = index
                continue
        index += 1
    parts.append(expression[start:])
    return [part.strip() for part in parts]


def unwrap(expression):
    expression = expression.strip()
    while expression.startswith("(") and expression.endswith(")"):
        mask = code_mask(expression)
        if _matching_brace(expression, mask, 0, "(", ")") != len(expression) - 1:
            break
        expression = expression[1:-1].strip()
    return expression


def truthy(expression, environment):
    """Evaluate a boolean expression to True or False, or raise CannotResolve."""
    expression = unwrap(expression)
    for operator, combine in (("||", any), ("&&", all)):
        parts = split_top_level(expression, operator)
        if len(parts) > 1:
            return combine(truthy(part, environment) for part in parts)
    if expression.startswith("!") and not expression.startswith("!="):
        return not truthy(expression[1:], environment)
    for operator, expected in (("!=", False), ("==", True)):
        sides = split_top_level(expression, operator)
        if len(sides) == 2:
            left, right = sides
            if right != "null":
                raise CannotResolve(
                    f"comparison against `{right}`, only `null` is supported: {expression}"
                )
            return (value(left, environment) is NULL) is expected
    resolved = value(expression, environment)
    if resolved is True or resolved is False:
        return resolved
    raise CannotResolve(f"not a boolean this guard can resolve: {expression}")


def value(expression, environment):
    """Resolve one value expression to True, False, NULL, PRESENT or a string."""
    expression = unwrap(expression)
    if expression == "true":
        return True
    if expression == "false":
        return False
    if expression == "null":
        return NULL
    if QUOTED.match(expression):
        return expression[1:-1]
    match = VAR_REFERENCE.match(expression)
    if match:
        if match.group(1) not in environment:
            raise CannotResolve(f"var.{match.group(1)} has no resolvable value")
        resolved = environment[match.group(1)]
        if resolved is UNRESOLVED:
            raise CannotResolve(f"var.{match.group(1)} is unresolved")
        return resolved
    if MODULE_OUTPUT.match(expression):
        # An output of another module in the same root. Offline the guard cannot
        # know its content; it knows an output reading a resource attribute is
        # not null. Recorded by unresolved_module_outputs() so it stays visible.
        return PRESENT
    raise CannotResolve(f"outside this guard's grammar: {expression}")


# ─── 1. Delivery: no alarm may have empty actions ────────────────────────────

TERNARY = re.compile(r"^(?P<cond>.+?)\s*\?\s*(?P<then>.+?)\s*:\s*(?P<other>.+)$")


def _list_branches(expression, local_table, seen=()):
    """Every list value `expression` can take, as a list of collapsed texts.

    Follows one `local.` reference at a time and both arms of a ternary, so an
    empty-list branch hidden behind a local is still found."""
    expression = unwrap(expression)
    match = LOCAL_REFERENCE.match(expression)
    if match:
        name = match.group(1)
        if name in seen:
            raise CannotResolve(f"local.{name} is self-referential")
        if name not in local_table:
            raise CannotResolve(f"local.{name} is not defined in this directory")
        return _list_branches(local_table[name], local_table, seen + (name,))
    if expression.startswith("["):
        return [expression]
    ternary = TERNARY.match(expression)
    if ternary:
        return _list_branches(
            ternary.group("then"), local_table, seen
        ) + _list_branches(ternary.group("other"), local_table, seen)
    raise CannotResolve(f"not a list this guard can resolve: {expression}")


def _is_empty_list(text):
    return re.fullmatch(r"\[\s*\]", text) is not None


def delivery_findings(text, local_table):
    """Findings about the alarm actions declared in one .tf document."""
    findings = []
    for kind, name, body in resources(text, {"aws_cloudwatch_metric_alarm"}):
        for attribute in ACTION_ATTRIBUTES:
            label = f"{kind}.{name}.{attribute}"
            try:
                expression = attribute_expression(body, attribute)
            except CannotResolve as error:
                findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
                continue
            if expression is None:
                findings.append(
                    f"{label}: not set, so the alarm changes state and notifies nobody"
                )
                continue
            try:
                branches = _list_branches(expression, local_table)
            except CannotResolve as error:
                findings.append(
                    f"{label}: CANNOT RESOLVE OFFLINE — {error}; a human must confirm "
                    "it is never empty"
                )
                continue
            empty = [branch for branch in branches if _is_empty_list(branch)]
            if empty:
                findings.append(
                    f"{label}: resolves to an empty list "
                    f"({' or '.join(empty)}), so the alarm notifies nobody"
                )
    return findings


# ─── 2. Reachability: can the root actually create the resource? ─────────────


def module_environment(root_text, module_text, module_name):
    """Values for the module's variables as the root configures them.

    A variable the root does not pass takes the module's declared default; a
    variable with neither is UNRESOLVED, which makes any gate using it fail."""
    arguments = module_arguments(root_text, module_name) or {}
    root_defaults = variable_defaults(root_text)
    module_defaults = variable_defaults(module_text)

    def root_value(expression):
        match = VAR_REFERENCE.match(unwrap(expression))
        if match:
            has_default, default = root_defaults.get(match.group(1), (False, None))
            if not has_default:
                return UNRESOLVED
            try:
                return value(default, {})
            except CannotResolve:
                return UNRESOLVED
        try:
            return value(expression, {})
        except CannotResolve:
            return UNRESOLVED

    environment = {}
    for name, (has_default, default) in module_defaults.items():
        if name in arguments:
            environment[name] = root_value(arguments[name])
        elif has_default:
            try:
                environment[name] = value(default, {})
            except CannotResolve:
                environment[name] = UNRESOLVED
        else:
            environment[name] = UNRESOLVED
    return environment


def unresolved_module_outputs(root_text, module_name):
    """Arguments the root supplies from another module's output. The guard
    treats these as present and not null; the test prints them."""
    arguments = module_arguments(root_text, module_name) or {}
    return {
        name: expression
        for name, expression in arguments.items()
        if expression and MODULE_OUTPUT.match(unwrap(expression))
    }


MAP_LITERAL = re.compile(r"^\{\s*\}$")


def _created_count(expression, environment, local_table):
    ternary = TERNARY.match(expression)
    if ternary:
        then, other = ternary.group("then").strip(), ternary.group("other").strip()
        if {then, other} != {"1", "0"}:
            raise CannotResolve(f"count branches are not 1 and 0: {expression}")
        chosen = then if truthy(ternary.group("cond"), environment) else other
        return chosen == "1"
    if expression in ("0", "1"):
        return expression == "1"
    raise CannotResolve(f"count expression outside the grammar: {expression}")


def _created_for_each(expression, environment, local_table, seen=()):
    expression = unwrap(expression)
    match = LOCAL_REFERENCE.match(expression)
    if match:
        name = match.group(1)
        if name in seen or name not in local_table:
            raise CannotResolve(f"local.{name} is not resolvable here")
        return _created_for_each(
            local_table[name], environment, local_table, seen + (name,)
        )
    ternary = TERNARY.match(expression)
    if ternary:
        chosen = (
            ternary.group("then")
            if truthy(ternary.group("cond"), environment)
            else ternary.group("other")
        )
        return _created_for_each(chosen, environment, local_table, seen)
    if MAP_LITERAL.match(expression):
        return False
    if expression.startswith("{"):
        return True
    raise CannotResolve(f"for_each expression outside the grammar: {expression}")


def reachability_findings(module_text, environment, local_table):
    """Resources of a gated type that the given environment never creates."""
    findings = []
    for kind, name, body in resources(module_text, set(GATED_TYPES)):
        label = f"{kind}.{name}"
        try:
            count = attribute_expression(body, "count")
            for_each = attribute_expression(body, "for_each")
            if count is not None and for_each is not None:
                raise CannotResolve("both count and for_each are set")
            if count is not None:
                created = _created_count(count, environment, local_table)
                gate = f"count = {count}"
            elif for_each is not None:
                created = _created_for_each(for_each, environment, local_table)
                gate = f"for_each = {for_each}"
            else:
                created, gate = True, "ungated"
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if not created:
            findings.append(
                f"{label}: declared but never created under this root's defaults ({gate})"
            )
    return findings


# ─── 3 and 4. Wiring and the subscription ────────────────────────────────────


def wiring_findings(root_text, module_name="observability"):
    arguments = module_arguments(root_text, module_name)
    if arguments is None:
        return [f'no module "{module_name}" block in this root']
    findings = []
    for required in REQUIRED_MODULE_ARGUMENTS:
        if required not in arguments:
            findings.append(
                f"the root does not pass `{required}` to module.{module_name}, so the "
                "module default decides it and the root cannot be configured"
            )
    suffix = arguments.get("alb_arn_suffix")
    if suffix is not None and not MODULE_OUTPUT.match(unwrap(suffix)):
        findings.append(
            f"`alb_arn_suffix` is `{suffix}`, not an output of the compute module"
        )
    return findings


def subscription_findings(module_text):
    """Findings about how the alarm topic reaches a person."""
    findings = []
    subscriptions = resources(module_text, {"aws_sns_topic_subscription"})
    if not subscriptions:
        findings.append(
            "the module declares no aws_sns_topic_subscription, so the alarm topic "
            "delivers to nobody"
        )
        return findings
    module_variables = variable_defaults(module_text)
    for _, name, body in subscriptions:
        label = f"aws_sns_topic_subscription.{name}"
        endpoint = attribute_expression(body, "endpoint")
        if endpoint is None:
            findings.append(f"{label}: no endpoint")
            continue
        match = VAR_REFERENCE.match(unwrap(endpoint))
        if not match:
            findings.append(
                f"{label}: endpoint is `{endpoint}`, not a module variable; this "
                "repository never hardcodes a value at a call site"
            )
            continue
        if match.group(1) not in module_variables:
            findings.append(
                f"{label}: endpoint reads var.{match.group(1)}, which the module "
                "does not declare"
            )
    return findings


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def test_alb_alarm_count_is_known_before_the_alb_is_created(self):
        module_text = documents(OBSERVABILITY)
        alarms = {
            name: body
            for _, name, body in resources(module_text, {"aws_cloudwatch_metric_alarm"})
        }
        for name in ("alb_latency_p99", "alb_5xx"):
            with self.subTest(alarm=name):
                self.assertRegex(alarms[name], r"(?m)^\s*count\s*=\s*var\.enable_alarms \? 1 : 0\s*$")
                self.assertRegex(alarms[name], r"(?m)^\s*LoadBalancer\s*=\s*var\.alb_arn_suffix\s*$")
        has_default, _ = variable_defaults(module_text)["alb_arn_suffix"]
        self.assertFalse(has_default, "both workload roots must name the ALB")

    def test_no_alarm_anywhere_can_notify_nobody(self):
        files = terraform_files()
        self.assertTrue(files, f"no .tf files found under {TERRAFORM_DIR}")
        checked = 0
        for path in files:
            text = path.read_text(encoding="utf-8")
            if not resources(text, {"aws_cloudwatch_metric_alarm"}):
                continue
            checked += 1
            local_table = locals_table(documents(path.parent))
            findings = delivery_findings(text, local_table)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))
        self.assertTrue(checked, "no aws_cloudwatch_metric_alarm found to check")

    def test_every_alarm_and_the_dashboard_are_created_by_both_workload_roots(self):
        module_text = documents(OBSERVABILITY)
        local_table = locals_table(module_text)
        gated = resources(module_text, set(GATED_TYPES))
        self.assertTrue(gated, "the observability module declares no alarms")
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.parent.name):
                root_text = documents(root)
                assumed = unresolved_module_outputs(root_text, "observability")
                if assumed:
                    print(
                        f"\n  [{root.parent.name}] resolved as present-and-not-null, "
                        "not evaluated offline: "
                        + ", ".join(f"{k} = {v}" for k, v in sorted(assumed.items()))
                    )
                environment = module_environment(root_text, module_text, "observability")
                findings = reachability_findings(module_text, environment, local_table)
                self.assertEqual(findings, [], "\n".join(findings))

    def test_both_workload_roots_wire_the_three_arguments(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root.parent.name):
                findings = wiring_findings(documents(root))
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_alarm_topic_has_a_subscription_fed_by_a_variable(self):
        findings = subscription_findings(documents(OBSERVABILITY))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_address_variable_is_declared_in_the_module_and_both_roots(self):
        # Declared with an empty default everywhere: an appliance deployed
        # without an address must still apply. The topic and the alarm actions
        # are NOT gated on it — that is the recorded decision for #77.
        for directory in (OBSERVABILITY,) + WORKLOAD_ROOTS:
            with self.subTest(directory=directory.relative_to(ROOT).as_posix()):
                declared = variable_defaults(documents(directory))
                self.assertIn(EMAIL_VARIABLE, declared)
                has_default, default = declared[EMAIL_VARIABLE]
                self.assertTrue(has_default, f"var.{EMAIL_VARIABLE} has no default")
                self.assertEqual(default, '""')


# ─── Negative self-tests: every one of these was the real defect, or a way
#     past an earlier version of this guard ──────────────────────────────────

ALARM = """resource "aws_cloudwatch_metric_alarm" "x" {
  alarm_name    = "x"
%s}
"""


class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_catches_a_literal_empty_action_list(self):
        text = ALARM % ("  alarm_actions = []\n  ok_actions    = []\n")
        findings = delivery_findings(text, {})
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(all("notifies nobody" in f for f in findings))

    def test_catches_the_original_defect_hidden_behind_a_local(self):
        # The shape the module actually had: a ternary with an empty-list arm.
        text = ALARM % (
            "  alarm_actions = local.alarm_actions\n"
            "  ok_actions    = local.alarm_actions\n"
        )
        table = {
            "alarms_topic_arn": "var.sns_topic_arn",
            "alarm_actions": "local.alarms_topic_arn != null ? [local.alarms_topic_arn] : []",
        }
        findings = delivery_findings(text, table)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(all("empty list" in f for f in findings))

    def test_accepts_an_unconditional_single_element_local(self):
        text = ALARM % (
            "  alarm_actions = local.alarm_actions\n"
            "  ok_actions    = local.alarm_actions\n"
        )
        self.assertEqual(
            delivery_findings(text, {"alarm_actions": "[local.alarms_topic_arn]"}), []
        )

    def test_catches_a_missing_ok_actions(self):
        text = ALARM % ('  alarm_actions = ["arn:aws:sns:::t"]\n')
        findings = delivery_findings(text, {})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("ok_actions: not set", findings[0])

    def test_an_unreadable_action_expression_fails_and_is_named(self):
        text = ALARM % (
            "  alarm_actions = concat(local.a, local.b)\n"
            "  ok_actions    = concat(local.a, local.b)\n"
        )
        findings = delivery_findings(text, {})
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(all("CANNOT RESOLVE OFFLINE" in f for f in findings))
        self.assertFalse(any("notifies nobody" in f for f in findings))

    def test_alignment_and_line_breaks_do_not_hide_an_empty_list(self):
        text = ALARM % ("  alarm_actions=[\n  ]\n  ok_actions   =   [ ]\n")
        findings = delivery_findings(text, {})
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(all("empty list" in f for f in findings))

    def test_a_commented_out_action_is_not_read_as_set(self):
        text = ALARM % (
            "  # alarm_actions = [local.topic]\n"
            "  ok_actions = [local.topic]\n"
        )
        findings = delivery_findings(text, {})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("alarm_actions: not set", findings[0])

    # ─── reachability ────────────────────────────────────────────────────────

    MODULE = (
        'variable "enable_alarms" {\n  type = bool\n  default = true\n}\n'
        'variable "enable_dashboard" {\n  type = bool\n  default = false\n}\n'
        'variable "alb_arn_suffix" {\n  type = string\n  default = null\n}\n'
        'resource "aws_cloudwatch_metric_alarm" "alb_5xx" {\n'
        "  count = var.enable_alarms && var.alb_arn_suffix != null ? 1 : 0\n}\n"
        'resource "aws_cloudwatch_dashboard" "platform" {\n'
        "  count = var.enable_dashboard ? 1 : 0\n}\n"
        'resource "aws_cloudwatch_metric_alarm" "ecs_cpu" {\n'
        "  for_each = local.alarm_services\n}\n"
        "locals {\n"
        '  services = {\n    api = "a"\n    web = "w"\n  }\n'
        "  alarm_services = var.enable_alarms ? local.services : {}\n"
        "}\n"
    )

    def _findings_for(self, root_text):
        return reachability_findings(
            self.MODULE,
            module_environment(root_text, self.MODULE, "observability"),
            locals_table(self.MODULE),
        )

    def test_catches_the_root_that_passes_nothing(self):
        root = 'module "observability" {\n  source = "../../../modules/observability"\n}\n'
        findings = self._findings_for(root)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(any("alb_5xx" in f for f in findings))
        self.assertTrue(any("platform" in f for f in findings))
        self.assertTrue(all("never created" in f for f in findings))

    def test_a_root_that_wires_both_creates_everything(self):
        root = (
            'variable "enable_dashboard" {\n  type = bool\n  default = true\n}\n'
            'module "observability" {\n'
            "  enable_dashboard = var.enable_dashboard\n"
            "  alb_arn_suffix   = module.compute.alb_arn_suffix\n}\n"
        )
        self.assertEqual(self._findings_for(root), [])
        self.assertEqual(
            unresolved_module_outputs(root, "observability"),
            {"alb_arn_suffix": "module.compute.alb_arn_suffix"},
        )

    def test_a_root_variable_defaulting_false_still_fails(self):
        # The symptom moved into the root; the guard must still see it.
        root = (
            'variable "enable_dashboard" {\n  type = bool\n  default = false\n}\n'
            'module "observability" {\n'
            "  enable_dashboard = var.enable_dashboard\n"
            "  alb_arn_suffix   = module.compute.alb_arn_suffix\n}\n"
        )
        findings = self._findings_for(root)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("aws_cloudwatch_dashboard.platform", findings[0])

    def test_for_each_gated_to_an_empty_map_is_a_finding(self):
        root = (
            'variable "enable_alarms" {\n  type = bool\n  default = false\n}\n'
            'module "observability" {\n'
            "  enable_alarms    = var.enable_alarms\n"
            "  enable_dashboard = true\n"
            "  alb_arn_suffix   = module.compute.alb_arn_suffix\n}\n"
        )
        findings = self._findings_for(root)
        self.assertTrue(any("ecs_cpu" in f and "never created" in f for f in findings))

    def test_a_gate_outside_the_grammar_fails_loudly(self):
        module = (
            'resource "aws_cloudwatch_dashboard" "d" {\n'
            "  count = length(var.widgets) > 0 ? 1 : 0\n}\n"
        )
        findings = reachability_findings(module, {"widgets": UNRESOLVED}, {})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    # ─── wiring and subscription ─────────────────────────────────────────────

    def test_a_root_missing_an_argument_is_a_finding(self):
        root = (
            'module "observability" {\n'
            "  alarm_notification_email = var.alarm_notification_email\n}\n"
        )
        findings = wiring_findings(root)
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(any("enable_dashboard" in f for f in findings))
        self.assertTrue(any("alb_arn_suffix" in f for f in findings))

    def test_a_hardcoded_alb_suffix_is_a_finding(self):
        root = (
            'module "observability" {\n'
            "  alarm_notification_email = var.alarm_notification_email\n"
            "  enable_dashboard         = true\n"
            '  alb_arn_suffix           = "app/cna-dev-use1-alb/abc123"\n}\n'
        )
        findings = wiring_findings(root)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("not an output of the compute module", findings[0])

    def test_a_topic_with_no_subscription_is_a_finding(self):
        module = 'resource "aws_sns_topic" "alarms" {\n  name = "x"\n}\n'
        findings = subscription_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("delivers to nobody", findings[0])

    def test_a_hardcoded_subscription_address_is_a_finding(self):
        module = (
            'resource "aws_sns_topic_subscription" "alarms_email" {\n'
            "  topic_arn = local.alarms_topic_arn\n"
            '  protocol  = "email"\n'
            '  endpoint  = "ops@example.com"\n}\n'
        )
        findings = subscription_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("never hardcodes a value at a call site", findings[0])

    def test_a_subscription_reading_an_undeclared_variable_is_a_finding(self):
        module = (
            'resource "aws_sns_topic_subscription" "alarms_email" {\n'
            "  endpoint = var.who_to_tell\n}\n"
        )
        findings = subscription_findings(module)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("which the module does not declare", findings[0])

    def test_the_real_subscription_shape_passes(self):
        module = (
            'variable "alarm_notification_email" {\n'
            "  type = string\n  default = \"\"\n}\n"
            'resource "aws_sns_topic_subscription" "alarms_email" {\n'
            '  count     = var.alarm_notification_email != "" ? 1 : 0\n'
            "  topic_arn = local.alarms_topic_arn\n"
            '  protocol  = "email"\n'
            "  endpoint  = var.alarm_notification_email\n}\n"
        )
        self.assertEqual(subscription_findings(module), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
