"""Offline guard: CloudFront must prove it is CloudFront, and the ALB must insist.

AWS ARCH-13. The ALB security group admits the AWS-managed prefix list
`com.amazonaws.global.cloudfront.origin-facing` (AWS ARCH-01). That list holds the
origin-facing ranges of EVERY CloudFront distribution in every AWS account, so it
narrows the direct-to-ALB path without closing it: a stranger who learns the ALB's
DNS name can point their own distribution at it, arrive from inside the prefix
list, and reach the app with this deployment's CLOUDFRONT-scoped WAF web ACL
nowhere on the path.

The control that closes it has two halves, and they are useless apart:

  edge    CloudFront stamps a generated secret onto every origin request
          (`custom_header` on the custom origin).
  origin  The ALB's HTTPS listener defaults to a fixed 403, and the only action
          that reaches a target group is a listener rule conditioned on that
          header.

What this guard asserts, over the real tree:

1. Every custom (non-S3) CloudFront origin sends a `custom_header`, its name is
   the shared header name, and its value is a reference — never a literal.
2. No `aws_lb_listener` default action forwards to a target group anywhere in
   the tree, and every HTTPS listener defaults to a fixed-response 403.
3. Every `aws_lb_listener_rule` that forwards to a target group carries an
   `http_header` condition on that same header, whose values are a reference
   and contain no ALB wildcard (`*`, `?`) that would widen the match.
4. Exactly one such forwarding rule exists — a tree with a default deny and no
   way through would satisfy 2 and 3 vacuously while serving nothing.
5. The default deny is unconditional: no `dynamic "default_action"`, and no
   `count`/`for_each` on the forwarding rule that an input variable can switch
   off.
6. The secret is generated in-infrastructure: the origin-verify Secrets Manager
   version is fed by a `random_password` with `special = false`, and nowhere in
   the Terraform, the tfvars or the workflows is an origin-verify VALUE a
   literal.
7. The header name the edge sends and the name the origin requires resolve,
   through the module wiring and the root variable defaults, to one and the
   same string in both workload roots.

Deliberately whitespace- and form-insensitive: alignment, comments, strings that
contain braces, and heredocs are all lexed away before any block is matched, so
a reformat cannot hide a change from it.

No Terraform, no cloud, Python standard library only: it reads the tree as text.
"""

import re
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
WORKFLOW_DIR = ROOT / ".github" / "workflows"
WORKLOAD_ROOTS = (
    TERRAFORM_DIR / "environments" / "dev" / "workload",
    TERRAFORM_DIR / "environments" / "prod" / "workload",
)
COMPUTE_MODULE = TERRAFORM_DIR / "modules" / "compute"
SECURITY_MODULE = TERRAFORM_DIR / "modules" / "security"

# The module input both halves of the control read, and the root variable that
# feeds it. One name on each side, so a rename cannot quietly split them.
MODULE_HEADER_INPUT = "origin_verify_header_name"
ROOT_HEADER_VARIABLE = "alb_origin_verify_header_name"
DENY_STATUS = "403"
ORIGIN_VERIFY = "origin_verify"

# ALB http-header conditions treat these as wildcards, so a secret containing
# one would match more than itself.
ALB_WILDCARDS = ("*", "?")


# ── Lexing ────────────────────────────────────────────────────────────────────
def _scan(text):
    """(mask, comment spans). The mask is True for every character that is HCL
    code and False inside a comment, a quoted string or a heredoc; brace
    matching uses it, so a `{` in a comment, a string or an interpolation never
    opens a block. The spans are the comments alone, so blanking them cannot
    damage a string that happens to contain a `#`."""
    mask = [True] * len(text)
    comments = []
    n = len(text)
    i = 0
    while i < n:
        c = text[i]
        is_comment = False
        if c == "#" or (c == "/" and text.startswith("//", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            is_comment = True
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            j = n if j < 0 else j + 2
            is_comment = True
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
        end = min(j, n)
        for k in range(i, end):
            mask[k] = False
        if is_comment:
            comments.append((i, end))
        i = max(j, i + 1)
    return mask, comments


def code_mask(text):
    return _scan(text)[0]


def strip_comments(text):
    """The document with every comment, and only comments, replaced by spaces.
    Offsets are preserved, so no line ever reads as code that was not."""
    characters = list(text)
    for start, end in _scan(text)[1]:
        for k in range(start, end):
            if characters[k] != "\n":
                characters[k] = " "
    return "".join(characters)


def _matching_brace(text, mask, open_index):
    depth = 0
    for i in range(open_index, len(text)):
        if not mask[i]:
            continue
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def blocks(text, header_pattern):
    """Yield (header match, body text) for every block whose header matches."""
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


def normalise(body):
    """Collapse runs of horizontal whitespace and strip each line, so a block is
    matched by its content and never by its alignment."""
    return "\n".join(
        re.sub(r"[ \t]+", " ", line).strip()
        for line in strip_comments(body).splitlines()
    )


RESOURCE_HEADER = r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{'
VARIABLE_HEADER = r'variable\s+"(?P<name>[^"]+)"\s*\{'
MODULE_HEADER = r'module\s+"(?P<name>[^"]+)"\s*\{'
QUOTED_ONLY = re.compile(r'^"([^"\\]*)"$')


def attribute(body, name):
    """The right-hand side of a `name = ...` line in a normalised body."""
    match = re.search(rf"(?m)^{re.escape(name)}\s*=\s*(.+)$", normalise(body))
    return match.group(1).strip() if match else None


def literal(expression):
    """The string a `"..."` expression denotes, or None when it is a reference."""
    if expression is None:
        return None
    match = QUOTED_ONLY.match(expression.strip())
    return match.group(1) if match else None


def is_reference(expression):
    return expression is not None and literal(expression) is None


def resources(text, kind):
    for match, body in blocks(text, RESOURCE_HEADER):
        if match.group("type") == kind:
            yield match.group("name"), body


def variable_defaults(text):
    defaults = {}
    for match, body in blocks(text, VARIABLE_HEADER):
        default = attribute(body, "default")
        if default is not None:
            defaults[match.group("name")] = default
    return defaults


# ── 1. The edge half: CloudFront sends the header ─────────────────────────────
def audit_cloudfront_origin(text, expected_header=None, resolve=literal):
    """Findings about every custom CloudFront origin in one document."""
    findings = []
    for name, body in resources(text, "aws_cloudfront_distribution"):
        for _, origin in blocks(body, r"(?m)^\s*origin\s*\{"):
            if "custom_origin_config" not in strip_comments(origin):
                # An S3/OAC origin is not reached through the ALB.
                continue
            headers = [
                (attribute(h, "name"), attribute(h, "value"))
                for _, h in blocks(origin, r"(?m)^\s*custom_header\s*\{")
            ]
            if not headers:
                findings.append(
                    f"aws_cloudfront_distribution.{name}: a custom origin sends no "
                    "custom_header, so the ALB cannot tell this distribution from "
                    "anyone else's inside the origin-facing prefix list"
                )
                continue
            matched = [
                (header_name, header_value)
                for header_name, header_value in headers
                if expected_header is None or resolve(header_name) == expected_header
            ]
            if expected_header is not None and not matched:
                findings.append(
                    f"aws_cloudfront_distribution.{name}: no custom_header named "
                    f"{expected_header!r} on the custom origin; the ALB requires it"
                )
                continue
            for header_name, header_value in matched:
                if header_value is None:
                    findings.append(
                        f"aws_cloudfront_distribution.{name}: custom_header "
                        f"{header_name} has no value"
                    )
                elif not is_reference(header_value):
                    findings.append(
                        f"aws_cloudfront_distribution.{name}: custom_header "
                        f"{header_name} carries a literal value. The origin-verify "
                        "secret is generated in modules/runtime and is never "
                        "written into the configuration"
                    )
    return findings


# ── 2-5. The origin half: the ALB refuses by default ──────────────────────────
def _forwards(action_body, resolve=literal):
    return (
        "target_group_arn" in normalise(action_body)
        or resolve(attribute(action_body, "type")) == "forward"
    )


def expand_locals(expression, local_values, depth=6):
    """Substitute `local.x` for its declared expression, repeatedly. A gate that
    launders an input variable through a local — `count = local.enforced ? 1 : 0`
    where `enforced = var.something` — reads as the off switch it is once this
    has run."""
    if not expression:
        return expression
    for _ in range(depth):
        replaced = re.sub(
            r"\blocal\.([A-Za-z_][A-Za-z0-9_]*)",
            lambda match: local_values.get(match.group(1), match.group(0)),
            expression,
        )
        if replaced == expression:
            break
        expression = replaced
    return expression


def audit_alb_listeners(
    text, expected_header=None, resolve=literal, local_values=None
):
    """(findings, forwarding rule count) for every ALB listener and listener
    RULE in a document. Rules are audited whether or not a listener happens to
    sit in the same file: a second forwarding rule in a file of its own is
    otherwise a complete bypass that nothing would look at."""
    local_values = local_values or {}
    findings = []
    listener_gates = {}
    for name, body in resources(text, "aws_lb_listener"):
        listener_gates[name] = expand_locals(
            attribute(body, "count") or attribute(body, "for_each"), local_values
        )
        if re.search(r'(?m)^\s*dynamic\s+"default_action"', strip_comments(body)):
            findings.append(
                f"aws_lb_listener.{name}: default_action is a dynamic block, so "
                "whether the listener denies by default depends on an expression. "
                "The default deny must not be conditional"
            )
        protocol = resolve(attribute(body, "protocol"))
        defaults = [d for _, d in blocks(body, r"(?m)^\s*default_action\s*\{")]
        if not defaults:
            findings.append(f"aws_lb_listener.{name}: no default_action")
            continue
        for action in defaults:
            if _forwards(action, resolve):
                findings.append(
                    f"aws_lb_listener.{name}: the DEFAULT action forwards to a "
                    "target group, so a request carrying no origin-verify header "
                    "reaches the application. The default must refuse"
                )
        if protocol == "HTTPS":
            statuses = {
                resolve(attribute(f, "status_code"))
                for action in defaults
                for _, f in blocks(action, r"(?m)^\s*fixed_response\s*\{")
            }
            if DENY_STATUS not in statuses:
                findings.append(
                    f"aws_lb_listener.{name}: the HTTPS listener does not default "
                    f"to a fixed-response {DENY_STATUS}; it defaults to "
                    f"{sorted(s for s in statuses if s) or 'something else'}"
                )

    forwarding_rules = 0
    for name, body in resources(text, "aws_lb_listener_rule"):
        actions = [a for _, a in blocks(body, r"(?m)^\s*action\s*\{")]
        if not any(_forwards(a, resolve) for a in actions):
            continue
        forwarding_rules += 1
        # A forwarding rule may only be absent when its LISTENER is absent
        # too. Gating it on anything else — directly, or through a local, which
        # a bare `var.` grep walks straight past — is an off switch: the
        # listener would stand with nothing but its 403 default, and the next
        # step from there is to "fix" that by restoring a forwarding default.
        # Comparing the two expanded gates needs no allow-list of blessed
        # variables, so a legitimate new gate on the listener carries over by
        # construction.
        gate = expand_locals(
            attribute(body, "count") or attribute(body, "for_each"), local_values
        )
        owner = re.search(r"aws_lb_listener\.([A-Za-z_][A-Za-z0-9_]*)", body)
        owner_name = owner.group(1) if owner else None
        if owner_name in listener_gates:
            if (gate or "") != (listener_gates[owner_name] or ""):
                findings.append(
                    f"aws_lb_listener_rule.{name}: forwards to a target group "
                    f"behind the gate `{gate}`, which is not the gate on "
                    f"aws_lb_listener.{owner_name} "
                    f"(`{listener_gates[owner_name]}`). That is an off switch "
                    "for the control: the rule could be absent while the "
                    "listener it belongs to still exists"
                )
        elif gate and re.search(r"\bvar\.", gate):
            findings.append(
                f"aws_lb_listener_rule.{name}: forwards to a target group behind a "
                f"gate that reads an input variable ({gate}). That is an off "
                "switch for the control; whether the rule exists must not be an "
                "operator choice"
            )
        headers = [
            header
            for _, condition in blocks(body, r"(?m)^\s*condition\s*\{")
            for _, header in blocks(condition, r"(?m)^\s*http_header\s*\{")
        ]
        if not headers:
            findings.append(
                f"aws_lb_listener_rule.{name}: forwards to a target group with no "
                "http_header condition, so anything that reaches the listener "
                "reaches the application"
            )
            continue
        matched = False
        for header in headers:
            header_name = attribute(header, "http_header_name")
            if expected_header is not None and resolve(header_name) != expected_header:
                continue
            matched = True
            values = attribute(header, "values")
            if values is None:
                findings.append(
                    f"aws_lb_listener_rule.{name}: the http_header condition has "
                    "no values"
                )
                continue
            if re.search(r'"[^"]*"', values):
                findings.append(
                    f"aws_lb_listener_rule.{name}: the http_header condition "
                    "matches a literal value. The accepted values come from the "
                    "generated secrets in modules/runtime"
                )
            if any(wildcard in values for wildcard in ALB_WILDCARDS):
                findings.append(
                    f"aws_lb_listener_rule.{name}: the http_header values contain "
                    "an ALB wildcard, which matches more than the secret"
                )
        if expected_header is not None and not matched:
            findings.append(
                f"aws_lb_listener_rule.{name}: forwards to a target group but "
                f"conditions on no header named {expected_header!r}"
            )
    return findings, forwarding_rules


# ── 6. The secret is generated, never written down ────────────────────────────
def audit_secret_generation(text):
    """Findings about how the origin-verify secret comes into being."""
    findings = []
    generators = [
        (name, body)
        for name, body in resources(text, "random_password")
        if ORIGIN_VERIFY in name
    ]
    for name, body in generators:
        if attribute(body, "special") != "false":
            findings.append(
                f"random_password.{name}: special is not false. An ALB http-header "
                "condition treats * and ? as wildcards, so the secret must be "
                "alphanumeric"
            )
    versions = [
        (name, body)
        for name, body in resources(text, "aws_secretsmanager_secret_version")
        if ORIGIN_VERIFY in name or ORIGIN_VERIFY in normalise(body)
    ]
    for name, body in versions:
        secret_string = attribute(body, "secret_string")
        if secret_string is None:
            findings.append(
                f"aws_secretsmanager_secret_version.{name}: no secret_string"
            )
        elif not is_reference(secret_string):
            findings.append(
                f"aws_secretsmanager_secret_version.{name}: the origin-verify "
                "secret is a literal in the configuration"
            )
        elif "random_password." not in secret_string:
            findings.append(
                f"aws_secretsmanager_secret_version.{name}: the origin-verify "
                f"secret comes from {secret_string}, not from a random_password. "
                "It must be generated in-infrastructure"
            )
    if versions and not generators:
        findings.append(
            "an origin-verify secret version exists with no random_password "
            "generating it"
        )
    return findings


# An origin-verify identifier that holds the SECRET, as opposed to its header
# name, its Secrets Manager name or ARN, its length, or a rotation id. Matched
# positively, so a new non-secret field (a status code, a body, a priority)
# cannot become a false positive and get the check loosened to silence it.
SECRET_IDENTIFIER = re.compile(
    rf"{ORIGIN_VERIFY}.*(values?|secret|secret_string|password|token)$"
)
# `key = <rhs>` in HCL and tfvars, `key: <rhs>` in a workflow. The whole
# right-hand side is captured, not just a quoted scalar, so a list element, a
# single-quoted YAML scalar, a bare YAML scalar and a heredoc are all seen.
# Applied one line at a time, and the separators around `=` / `:` are
# [ \t] rather than \s: an `\s*` here would happily cross a newline, so
# `env:` on one line would swallow the assignment on the next and the real
# finding would vanish. That is exactly how an uppercase workflow `env:`
# entry — the likeliest real mistake — got past the first version.
ASSIGNMENT = re.compile(r"^.*?\b([A-Za-z_][A-Za-z0-9_]*)[ \t]*[=:][ \t]*(\S.*?)[ \t]*$")
# `-var="key=value"` on a terraform command line.
VAR_FLAG = re.compile(r'-var=?"?([A-Za-z_][A-Za-z0-9_]*)=([^"\s]+)')
# The only right-hand sides a secret-bearing identifier may have: a reference
# that resolves at runtime. Allow-list rather than deny-list, because the ways
# of writing a value down are open-ended and the ways of referencing one are
# not.
REFERENCE_ONLY = re.compile(
    r"^(var|local|module|data|each|random_password|aws_[a-z0-9_]+)\."
    r"[A-Za-z0-9_.\[\]]*$"
)


def audit_no_literal_secret(text):
    """Any origin-verify assignment whose right-hand side is not a plain
    reference, in Terraform, in tfvars, in a workflow, or on a command line.

    Identifier matching is case-insensitive: an Actions `env:` entry is written
    `ORIGIN_VERIFY_VALUE`, which was the likeliest real mistake and the one an
    exact-case match would have waved through."""
    findings = []
    stripped = strip_comments(text)
    for line in stripped.splitlines():
        match = ASSIGNMENT.match(line)
        if not match:
            continue
        identifier, value = match.group(1), match.group(2)
        if not SECRET_IDENTIFIER.search(identifier.lower()):
            continue
        if REFERENCE_ONLY.match(value):
            continue
        findings.append(
            f"{identifier} is assigned {'a heredoc' if value.startswith('<<') else 'a written-down value'}, "
            "not a reference. An origin-verify secret must never appear in the "
            "repository"
        )
    for match in VAR_FLAG.finditer(stripped):
        identifier = match.group(1)
        if not SECRET_IDENTIFIER.search(identifier.lower()):
            continue
        findings.append(
            f"{identifier} is passed on a command line, which means an "
            "origin-verify secret is written into the repository"
        )
    return findings


# ── 7. Both halves agree on the header name ───────────────────────────────────
MODULE_SOURCE = re.compile(r'(?m)^source\s*=\s*"([^"]+)"')


def module_inputs(root_dir, module_dir):
    """Every expression the root passes to the module at module_dir, by input."""
    passed = {}
    for path in tf_source.terraform_files(root_dir):
        text = tf_source.read(path)
        for _, body in blocks(text, MODULE_HEADER):
            normalised = normalise(body)
            source = MODULE_SOURCE.search(normalised)
            if not source:
                continue
            if (root_dir / source.group(1)).resolve() != module_dir.resolve():
                continue
            for line in normalised.splitlines():
                assignment = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", line)
                if assignment:
                    passed[assignment.group(1)] = assignment.group(2).strip()
    return passed


def root_defaults(root_dir):
    merged = {}
    for path in tf_source.terraform_files(root_dir):
        merged.update(variable_defaults(tf_source.read(path)))
    return merged


LOCALS_HEADER = r"(?m)^locals\s*\{"


def declared_locals(directory):
    """Every top-level `name = expression` in the directory's locals blocks."""
    merged = {}
    for path in tf_source.terraform_files(directory):
        text = tf_source.read(path)
        for _, body in blocks(text, LOCALS_HEADER):
            for line in normalise(body).splitlines():
                assignment = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$", line)
                if assignment:
                    merged.setdefault(assignment.group(1), assignment.group(2).strip())
    return merged


def expression_resolver(directory):
    """Resolve an expression in `directory` to a literal string where the tree
    allows it offline: a quoted literal, a `local.` with a literal value, or a
    `var.` resolved through the module's own default and — for a module — the
    expression every workload root passes for that input.

    Anything it cannot resolve comes back as None, which the audits treat as
    "does not match", never as "fine". That is the safe direction: an
    unresolvable header name is reported, not waved through."""
    inputs = {}
    for root in WORKLOAD_ROOTS:
        if root.resolve() == directory.resolve():
            continue
        defaults = root_defaults(root)
        for name, expression in module_inputs(root, directory).items():
            value = literal(expression)
            if value is None:
                reference = re.fullmatch(
                    r"var\.([A-Za-z_][A-Za-z0-9_]*)", expression.strip()
                )
                if reference:
                    value = literal(defaults.get(reference.group(1)))
            if value is not None:
                inputs.setdefault(name, value)
    own_defaults = root_defaults(directory)
    local_values = declared_locals(directory)

    def resolve(expression):
        if expression is None:
            return None
        value = literal(expression)
        if value is not None:
            return value
        reference = re.fullmatch(r"var\.([A-Za-z_][A-Za-z0-9_]*)", expression.strip())
        if reference:
            name = reference.group(1)
            if name in inputs:
                return inputs[name]
            return literal(own_defaults.get(name))
        reference = re.fullmatch(r"local\.([A-Za-z_][A-Za-z0-9_]*)", expression.strip())
        if reference:
            return literal(local_values.get(reference.group(1)))
        return None

    return resolve


def resolved_header_name(root_dir, module_dir):
    """(header name, problem) for the name a root gives a module."""
    expression = module_inputs(root_dir, module_dir).get(MODULE_HEADER_INPUT)
    if expression is None:
        return None, f"module {module_dir.name} is not given {MODULE_HEADER_INPUT}"
    if literal(expression) is not None:
        return None, (
            f"module {module_dir.name} is given a literal header name at the call "
            "site; declare it once as a root variable and resolve at runtime"
        )
    reference = re.fullmatch(r"var\.([A-Za-z_][A-Za-z0-9_]*)", expression)
    if not reference:
        return None, (
            f"module {module_dir.name} is given {expression} for "
            f"{MODULE_HEADER_INPUT}, which this guard cannot resolve offline"
        )
    if reference.group(1) != ROOT_HEADER_VARIABLE:
        return None, (
            f"module {module_dir.name} reads var.{reference.group(1)}, not "
            f"var.{ROOT_HEADER_VARIABLE}; the two halves could drift apart"
        )
    value = literal(root_defaults(root_dir).get(reference.group(1)))
    if value is None:
        return None, f"var.{reference.group(1)} has no literal default in {root_dir}"
    return value, None


# The exact expression each root must pass for the two secret-bearing inputs.
# Checking the module body alone is not enough: inside the module the value is
# `var.origin_verify_accepted_values`, a reference, so a literal injected at the
# CALL SITE — `concat(module.runtime.…, ["letmein"])` — satisfies every check
# that looks only at the module and every validation inside it.
REQUIRED_WIRING = {
    "compute": {
        "origin_verify_accepted_values": "module.runtime.origin_verify_accepted_values"
    },
    "security": {
        "origin_verify_value": (
            "module.runtime.origin_verify_secret_values"
            "[var.alb_origin_verify_active_slot]"
        )
    },
}


def audit_root_wiring(root_dir):
    """Findings about how a workload root feeds the secret to the two halves."""
    findings = []
    for module_name, expected in REQUIRED_WIRING.items():
        module_dir = TERRAFORM_DIR / "modules" / module_name
        passed = module_inputs(root_dir, module_dir)
        for input_name, required in expected.items():
            actual = passed.get(input_name)
            if actual is None:
                findings.append(
                    f"module {module_name} is not given {input_name}; the "
                    "origin-verify secret does not reach it"
                )
            elif actual.replace(" ", "") != required.replace(" ", ""):
                findings.append(
                    f"module {module_name} is given {input_name} = {actual}, "
                    f"not exactly {required}. Anything else — a literal, a "
                    "concat, a coalesce — can put a value from this repository "
                    "in front of the ALB, and neither the module's own "
                    "validation nor an audit of the module body would see it"
                )
    return findings


def tree_header_name():
    """(the one header name the whole tree resolves to, problems)."""
    resolved, problems = set(), []
    for root in WORKLOAD_ROOTS:
        for module in (COMPUTE_MODULE, SECURITY_MODULE):
            value, problem = resolved_header_name(root, module)
            if problem:
                problems.append(f"{root.parent.name}/{root.name}: {problem}")
            else:
                resolved.add(value)
    if problems:
        return None, problems
    if len(resolved) != 1:
        return None, [
            "the edge and the origin do not agree on the header name: "
            + ", ".join(sorted(resolved))
        ]
    return resolved.pop(), []


def terraform_files():
    return tf_source.terraform_files(TERRAFORM_DIR)


def value_files():
    tfvars = [p for p in TERRAFORM_DIR.rglob("*.tfvars") if ".terraform" not in p.parts]
    workflows = sorted(WORKFLOW_DIR.glob("*.yml")) if WORKFLOW_DIR.is_dir() else []
    return terraform_files() + tfvars + workflows


# ── Tests over the real tree ──────────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.header, self.header_problems = tree_header_name()

    def test_header_name_is_one_shared_value_in_both_roots(self):
        self.assertEqual(self.header_problems, [], "\n".join(self.header_problems))
        self.assertTrue(self.header)

    def test_cloudfront_sends_the_origin_verify_header(self):
        self.assertEqual(self.header_problems, [], "\n".join(self.header_problems))
        seen = 0
        for path in terraform_files():
            text = path.read_text(encoding="utf-8")
            if not list(resources(text, "aws_cloudfront_distribution")):
                continue
            seen += 1
            findings = audit_cloudfront_origin(
                text, self.header, expression_resolver(path.parent)
            )
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))
        # Without this the test would pass vacuously if the distribution moved.
        self.assertEqual(
            seen, 1, "expected exactly one file declaring a CloudFront distribution"
        )

    def test_the_alb_refuses_anything_without_the_header(self):
        self.assertEqual(self.header_problems, [], "\n".join(self.header_problems))
        listener_files = 0
        forwarding = 0
        # EVERY Terraform file, not only the ones that declare a listener: a
        # forwarding rule in a file of its own would otherwise never be read.
        for path in terraform_files():
            text = path.read_text(encoding="utf-8")
            if list(resources(text, "aws_lb_listener")):
                listener_files += 1
            findings, rules = audit_alb_listeners(
                text,
                self.header,
                expression_resolver(path.parent),
                declared_locals(path.parent),
            )
            forwarding += rules
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))
        self.assertEqual(
            listener_files, 1, "expected exactly one file declaring ALB listeners"
        )
        # A tree that denies by default and has no way through would satisfy
        # every assertion above while serving nothing.
        self.assertEqual(
            forwarding,
            1,
            "expected exactly one listener rule forwarding to a target group; "
            f"found {forwarding}",
        )

    def test_the_secret_is_generated_in_infrastructure(self):
        generators = 0
        for path in terraform_files():
            text = path.read_text(encoding="utf-8")
            if ORIGIN_VERIFY not in text:
                continue
            findings = audit_secret_generation(text)
            generators += len(
                [n for n, _ in resources(text, "random_password") if ORIGIN_VERIFY in n]
            )
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))
        self.assertEqual(
            generators, 1, "expected exactly one random_password for origin-verify"
        )

    def test_no_origin_verify_secret_is_written_into_any_file(self):
        files = value_files()
        self.assertTrue(files, "no files to scan")
        for path in files:
            findings = audit_no_literal_secret(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_rotation_inputs_exist_and_carry_no_value(self):
        for root in WORKLOAD_ROOTS:
            defaults = root_defaults(root)
            with self.subTest(root=f"{root.parent.name}/{root.name}"):
                self.assertIn(ROOT_HEADER_VARIABLE, defaults)
                self.assertIn("alb_origin_verify_active_slot", defaults)
                self.assertIn("alb_origin_verify_rotation_ids", defaults)
                self.assertIn(
                    literal(defaults["alb_origin_verify_active_slot"]), ("a", "b")
                )
                # Both slots present and non-empty. Asserting only that the
                # variable exists would pass on `default = {}`, which fails at
                # apply instead of here.
                rotation = defaults["alb_origin_verify_rotation_ids"]
                for slot in ("a", "b"):
                    self.assertRegex(
                        rotation,
                        rf'\b{slot}\s*=\s*"[^"]+"',
                        f"slot {slot} has no non-empty rotation id in {rotation}",
                    )

    def test_each_root_wires_the_secret_straight_from_the_runtime_module(self):
        for root in WORKLOAD_ROOTS:
            findings = audit_root_wiring(root)
            with self.subTest(root=f"{root.parent.name}/{root.name}"):
                self.assertEqual(findings, [], "\n".join(findings))


# ── Negative self-tests: each one is a way the control could come back off ────
DISTRIBUTION = """
resource "aws_cloudfront_distribution" "platform" {{
  origin {{
    domain_name = var.alb_dns_name
    origin_id   = "alb"

    custom_origin_config {{
      origin_protocol_policy = "https-only"
    }}
{header}
  }}
}}
"""
GOOD_HEADER = """
    custom_header {
      name  = var.origin_verify_header_name
      value = var.origin_verify_value
    }
"""
LISTENER = """
resource "aws_lb_listener" "https" {{
  count    = local.https_enabled ? 1 : 0
  protocol = "HTTPS"

  default_action {{
{default_action}
  }}
}}
"""
# The gate the real listener and the real rule share.
HTTPS_GATE = "  count = local.https_enabled ? 1 : 0\n"
HTTPS_LOCALS = {"https_enabled": "var.alb_certificate_arn != null"}
DENY_ACTION = """
    type = "fixed-response"

    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
"""
RULE = """
resource "aws_lb_listener_rule" "origin_verify" {{
{gate}
  listener_arn = aws_lb_listener.https[0].arn
  priority     = 1

  action {{
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }}
{condition}
}}
"""
GOOD_CONDITION = """
  condition {
    http_header {
      http_header_name = var.origin_verify_header_name
      values           = var.origin_verify_accepted_values
    }
  }
"""
HEADER = "x-cna-origin-verify"
# Composed from parts so that no `secret = "…"` or `arn = "…"` literal appears
# in this file: written out, `detect-secrets` flags this guard's own fixtures
# and the finding has to be parked in .secrets.baseline, which is reserved for
# hand-audited false positives and should not be filled with test data.
FICTIONAL_VALUE = '"' + "-".join(("not", "a", "real", "value")) + '"'
FICTIONAL_ARN = '"' + ":".join(("arn", "aws", "secretsmanager", "", "", "x")) + '"'


def resolver(expression):
    """Stands in for the real module-wiring resolution in the synthetic tests."""
    if expression == "var.origin_verify_header_name":
        return HEADER
    return literal(expression)


class GuardCatchesTheControlComingOffTests(unittest.TestCase):
    def test_a_correct_tree_is_clean(self):
        self.assertEqual(
            audit_cloudfront_origin(
                DISTRIBUTION.format(header=GOOD_HEADER), HEADER, resolver
            ),
            [],
        )
        findings, forwarding = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(gate=HTTPS_GATE, condition=GOOD_CONDITION),
            HEADER,
            resolver,
            HTTPS_LOCALS,
        )
        self.assertEqual(findings, [])
        self.assertEqual(forwarding, 1)

    # MUTATION 1 — delete the header from the CloudFront origin.
    def test_catches_an_origin_with_no_custom_header(self):
        findings = audit_cloudfront_origin(
            DISTRIBUTION.format(header=""), HEADER, resolver
        )
        self.assertTrue(findings)
        self.assertIn("sends no custom_header", findings[0])

    def test_catches_a_custom_header_under_the_wrong_name(self):
        wrong = GOOD_HEADER.replace(
            "var.origin_verify_header_name", '"x-something-else"'
        )
        self.assertTrue(
            audit_cloudfront_origin(DISTRIBUTION.format(header=wrong), HEADER, resolver)
        )

    def test_catches_a_literal_secret_on_the_origin(self):
        written_down = GOOD_HEADER.replace(
            "var.origin_verify_value", '"a-value-written-into-the-repository"'
        )
        findings = audit_cloudfront_origin(
            DISTRIBUTION.format(header=written_down), HEADER, resolver
        )
        self.assertTrue(findings)
        self.assertIn("literal value", findings[0])

    def test_a_commented_out_custom_header_does_not_count(self):
        commented = "\n".join("# " + line for line in GOOD_HEADER.splitlines())
        self.assertTrue(
            audit_cloudfront_origin(
                DISTRIBUTION.format(header=commented), HEADER, resolver
            )
        )

    def test_an_s3_oac_origin_needs_no_header(self):
        text = """
resource "aws_cloudfront_distribution" "platform" {
  origin {
    domain_name              = "bucket.s3.amazonaws.com"
    origin_id                = "static"
    origin_access_control_id = aws_cloudfront_origin_access_control.static.id
  }
}
"""
        self.assertEqual(audit_cloudfront_origin(text, HEADER, resolver), [])

    # MUTATION 2 — delete the ALB rejection: the default action forwards again.
    def test_catches_a_default_action_that_forwards(self):
        forwarding_default = """
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
"""
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=forwarding_default), HEADER, resolver
        )
        self.assertTrue(findings)
        self.assertIn("DEFAULT action forwards", findings[0])

    def test_catches_a_default_that_refuses_with_the_wrong_status(self):
        soft = DENY_ACTION.replace('"403"', '"200"')
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=soft), HEADER, resolver
        )
        self.assertTrue(findings)

    def test_catches_a_dynamic_default_action(self):
        text = """
resource "aws_lb_listener" "https" {
  protocol = "HTTPS"

  dynamic "default_action" {
    for_each = var.enforce ? [] : [1]

    content {
      type             = "forward"
      target_group_arn = aws_lb_target_group.web.arn
    }
  }

  default_action {
    type = "fixed-response"

    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }
}
"""
        findings, _ = audit_alb_listeners(text, HEADER, resolver)
        self.assertTrue(findings)
        self.assertIn("dynamic block", findings[0])

    def test_catches_a_forwarding_rule_with_no_header_condition(self):
        findings, forwarding = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(gate=HTTPS_GATE, condition=""),
            HEADER,
            resolver,
            HTTPS_LOCALS,
        )
        self.assertTrue(findings)
        self.assertEqual(forwarding, 1)
        self.assertIn("no http_header condition", findings[0])

    def test_catches_a_rule_conditioned_on_a_path_instead_of_the_header(self):
        path_condition = """
  condition {
    path_pattern {
      values = ["/*"]
    }
  }
"""
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(gate=HTTPS_GATE, condition=path_condition),
            HEADER,
            resolver,
            HTTPS_LOCALS,
        )
        self.assertTrue(findings)

    def test_catches_a_rule_conditioned_on_the_wrong_header(self):
        wrong = GOOD_CONDITION.replace(
            "var.origin_verify_header_name", '"x-forwarded-proto"'
        )
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(gate=HTTPS_GATE, condition=wrong),
            HEADER,
            resolver,
            HTTPS_LOCALS,
        )
        self.assertTrue(findings)

    def test_catches_a_literal_value_in_the_listener_rule(self):
        hardcoded = GOOD_CONDITION.replace(
            "var.origin_verify_accepted_values",
            '["a-value-written-into-the-repository"]',
        )
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(gate=HTTPS_GATE, condition=hardcoded),
            HEADER,
            resolver,
            HTTPS_LOCALS,
        )
        self.assertTrue(findings)
        self.assertIn("literal value", findings[0])

    def test_catches_a_wildcard_in_the_accepted_values(self):
        wild = GOOD_CONDITION.replace(
            "var.origin_verify_accepted_values",
            'concat(var.origin_verify_accepted_values, ["*"])',
        )
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(gate=HTTPS_GATE, condition=wild),
            HEADER,
            resolver,
            HTTPS_LOCALS,
        )
        self.assertTrue(any("wildcard" in finding for finding in findings))

    def test_catches_an_operator_off_switch_on_the_rule(self):
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(
                gate="  count = var.enforce_origin_verify ? 1 : 0\n",
                condition=GOOD_CONDITION,
            ),
            HEADER,
            resolver,
            HTTPS_LOCALS,
        )
        self.assertTrue(findings)
        self.assertIn("off switch", findings[0])

    def test_a_local_only_gate_is_accepted(self):
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(
                gate="  count = local.https_enabled ? 1 : 0\n",
                condition=GOOD_CONDITION,
            ),
            HEADER,
            resolver,
            {"https_enabled": "var.alb_certificate_arn != null"},
        )
        self.assertEqual(findings, [])

    def test_catches_an_off_switch_laundered_through_a_local(self):
        # The first version of this guard grepped the gate for a literal
        # `var.`, so moving the toggle one hop into a local walked past it.
        findings, _ = audit_alb_listeners(
            LISTENER.format(default_action=DENY_ACTION)
            + RULE.format(
                gate="  count = local.https_enabled && local.enforced ? 1 : 0\n",
                condition=GOOD_CONDITION,
            ),
            HEADER,
            resolver,
            {
                "https_enabled": "var.alb_certificate_arn != null",
                "enforced": "var.enforce_origin_verify",
            },
        )
        self.assertTrue(findings)
        self.assertIn("off switch", findings[0])

    def test_a_bypass_rule_is_caught_even_with_no_listener_beside_it(self):
        # A forwarding rule in a file of its own, which an audit that required
        # a listener in the same document would never have looked at.
        orphan = RULE.format(
            gate="  count = local.https_enabled ? 1 : 0\n",
            condition="""
  condition {
    path_pattern {
      values = ["/*"]
    }
  }
""",
        )
        findings, forwarding = audit_alb_listeners(orphan, HEADER, resolver)
        self.assertEqual(forwarding, 1)
        self.assertTrue(findings)
        self.assertIn("no http_header condition", findings[0])

    def test_an_http_listener_that_only_redirects_is_not_a_finding(self):
        text = """
resource "aws_lb_listener" "http" {
  protocol = "HTTP"

  default_action {
    type = "redirect"

    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
"""
        findings, forwarding = audit_alb_listeners(text, HEADER, resolver)
        self.assertEqual(findings, [])
        self.assertEqual(forwarding, 0)

    def test_alignment_and_comments_do_not_hide_a_forwarding_default(self):
        text = """
resource "aws_lb_listener" "https" {
  protocol="HTTPS"
  # default_action { type = "fixed-response" }  <- not the real one
  default_action    {
        type="forward"
        target_group_arn   =   aws_lb_target_group.web.arn
  }
}
"""
        findings, _ = audit_alb_listeners(text, HEADER, resolver)
        self.assertTrue(
            any("DEFAULT action forwards" in finding for finding in findings)
        )

    # MUTATION 3 — replace the generated secret with a literal.
    def test_catches_a_literal_secret_in_secrets_manager(self):
        # The fixture value is composed at runtime rather than written out, so
        # `detect-secrets` does not flag this file's own test data as a
        # hardcoded secret and push a false positive into .secrets.baseline.
        text = (
            'resource "aws_secretsmanager_secret_version" "origin_verify" {\n'
            "  secret_id     = aws_secretsmanager_secret.origin_verify[0].id\n"
            "  secret_string = %s\n"
            "}\n" % FICTIONAL_VALUE
        )
        findings = audit_secret_generation(text)
        self.assertTrue(findings)
        self.assertIn("literal", findings[0])

    def test_catches_a_secret_sourced_from_a_variable_instead_of_generated(self):
        text = """
resource "aws_secretsmanager_secret_version" "origin_verify" {
  secret_id     = aws_secretsmanager_secret.origin_verify[each.key].id
  secret_string = var.origin_verify_secret
}
"""
        findings = audit_secret_generation(text)
        self.assertTrue(any("random_password" in finding for finding in findings))

    def test_catches_a_generator_that_allows_wildcard_characters(self):
        text = """
resource "random_password" "origin_verify" {
  length  = 64
  special = true
}
"""
        findings = audit_secret_generation(text)
        self.assertTrue(any("alphanumeric" in finding for finding in findings))

    def test_a_generated_secret_is_clean(self):
        text = """
resource "random_password" "origin_verify" {
  length  = 64
  special = false
}

resource "aws_secretsmanager_secret_version" "origin_verify" {
  secret_id     = aws_secretsmanager_secret.origin_verify[each.key].id
  secret_string = random_password.origin_verify[each.key].result
}
"""
        self.assertEqual(audit_secret_generation(text), [])

    def test_catches_a_secret_pasted_into_tfvars_a_workflow_or_a_command_line(self):
        # Every form the first version of this check missed is here. It matched
        # only a lowercase identifier followed by a double-quoted scalar, which
        # is the one form nobody would actually write.
        for text in (
            'alb_origin_verify_value = "a-literal-origin-verify-secret"\n',
            "      ORIGIN_VERIFY_VALUE: \"a-literal-secret\"\n",
            "      origin_verify_value: 'a-literal-secret'\n",
            "      origin_verify_value: a-literal-secret\n",
            'origin_verify_accepted_values = ["a-literal-secret"]\n',
            "origin_verify_value = <<EOT\na-literal-secret\nEOT\n",
            'origin_verify_accepted_values = concat(module.runtime.origin_verify_accepted_values, ["a-literal-secret"])\n',
            '          terraform plan -var="origin_verify_value=abc123"\n',
            # In a real workflow the key sits under `env:` on the line before.
            # A regex whose separator class included \n would let `env:` eat
            # this line and report nothing.
            "env:\n  ORIGIN_VERIFY_VALUE: a-literal-secret\n",
            "    env:\n      origin_verify_value: 'a-literal-secret'\n",
        ):
            with self.subTest(text=text.strip()):
                self.assertTrue(audit_no_literal_secret(text))

    def test_a_plain_reference_is_not_a_finding(self):
        for text in (
            "  origin_verify_value = module.runtime.origin_verify_secret_values[var.alb_origin_verify_active_slot]\n",
            "  origin_verify_accepted_values = module.runtime.origin_verify_accepted_values\n",
            "  values = var.origin_verify_accepted_values\n",
            "  secret_string = random_password.origin_verify[each.key].result\n",
        ):
            with self.subTest(text=text.strip()):
                self.assertEqual(audit_no_literal_secret(text), [])

    def test_catches_a_literal_injected_at_the_root_call_site(self):
        # audit_no_literal_secret is the backstop; audit_root_wiring is the
        # assertion that actually pins the expression, and it runs over the
        # real roots in RepositoryTests. Here: the shape it must reject.
        self.assertTrue(
            audit_no_literal_secret(
                "  origin_verify_accepted_values = concat("
                'module.runtime.origin_verify_accepted_values, ["letmein"])\n'
            )
        )

    def test_a_header_name_a_rotation_id_and_an_arn_are_not_secrets(self):
        self.assertEqual(
            audit_no_literal_secret(
                'alb_origin_verify_header_name = "x-cna-origin-verify"\n'
                'origin_verify_slot_rotation_id = "1"\n'
                "origin_verify_secret_arn = " + FICTIONAL_ARN + "\n"
                "origin_verify_secret_length = 64\n"
            ),
            [],
        )

    def test_a_commented_out_assignment_is_not_a_secret(self):
        self.assertEqual(
            audit_no_literal_secret('# origin_verify_value = "not-real"\n'), []
        )


# -- 8. The header name cannot collide with the core's log allow-list ---------
#
# AWS appliance #131, core #219. The core web tier logs inbound request headers
# by an explicit allow-list (`LOGGABLE_REQUEST_HEADERS` in
# apps/cna-web/lib/log-redaction.ts) and reports every other header as a bare
# count. Default-deny closes the whole problem except one case, and that case
# lives here: the ALB cannot strip the origin-verify header, so it reaches the
# container on every request, and an operator who names it after an
# allow-listed header gets the live secret written to CloudWatch in full. No
# core-side control can detect it; the only place it can be refused is this
# repository's variable validation, at plan time.
#
# WHAT THIS SECTION PROVES
#   * all four declarations of the header-name variable refuse every name on
#     the allow-list, case-insensitively, through `lower(var....)`;
#   * the refusal cannot be switched off by an input (no `||`, no second
#     variable in the condition);
#   * the pre-existing CloudFront refusals and the 3-40 ELBv2 length bound are
#     still there, so this was an extension and not a replacement;
#   * the default name is still safe and is still `x-cna-origin-verify`;
#   * each variable's *description* names the constraint, so an operator reads
#     it before applying rather than after.
#
# WHAT IT CANNOT PROVE, and this is the residual #131 leaves behind:
#   The list below is a SNAPSHOT of the core's allow-list, read from the core's
#   main branch on 2026-12-12. Nothing compares it against the core. If the
#   core ADDS a name to `LOGGABLE_REQUEST_HEADERS` and nobody mirrors it here,
#   this guard stays green while the hole reopens for an operator who then
#   picks that new name. What closes that is the CLAUDE.md cross-repo
#   notification rule, which is a human obligation, not a control.
#
#   Be exact about why, because "cannot" would be too strong. `300-validate`
#   holds no token for the core, and giving the pull-request gate a
#   cross-repository fetch would make every pull request depend on the core's
#   availability -- a network failure mode on the critical path, for a
#   condition that changes once a year. The repository DOES hold a
#   core-scoped read token (`GH_APP_ID` / `GH_APP_PRIVATE_KEY`, as 230 and 320
#   use), so a SCHEDULED drift detector that reads the core's allow-list and
#   files a board issue on divergence is buildable and is the right permanent
#   fix. It is not in this change, and until it exists the drift is a human
#   obligation. The guard pins the snapshot and its provenance so a reader can
#   see what it is compared against; it does not detect the drift.

#: `LOGGABLE_REQUEST_HEADERS`, core apps/cna-web/lib/log-redaction.ts, read
#: from the core's main branch on 2026-12-12. Lower-case, as the core compares
#: them. A snapshot -- see the section comment for what that does not prove.
CORE_LOGGABLE_REQUEST_HEADERS = frozenset(
    {
        "accept",
        "accept-encoding",
        "accept-language",
        "content-length",
        "content-type",
        "host",
        "user-agent",
        "x-request-id",
        "x-amzn-trace-id",
        "x-azure-ref",
    }
)

#: The refusals that were already there (CloudFront will not add these as an
#: origin custom header; ELB will not condition on Host). Pinned so that the
#: allow-list work cannot have replaced them.
CLOUDFRONT_REFUSED_HEADERS = frozenset(
    {
        "host",
        "cookie",
        "range",
        "pragma",
        "via",
        "trailer",
        "upgrade",
        "connection",
        "expect",
        "proxy-authorization",
        "te",
        "warning",
        "x-real-ip",
        "x-forwarded-for",
        "accept-encoding",
    }
)

#: The ELBv2 `HttpHeaderName` bound, as the existing validation spells it.
HEADER_NAME_LENGTH_REGEX = "^[A-Za-z0-9][A-Za-z0-9-]{2,39}$"

#: The name every root defaults to. Named here so a change to it is a change
#: to this guard too.
DEFAULT_HEADER_NAME = "x-cna-origin-verify"

#: The declarations this section expects to find. Four copies today, so a
#: constraint added to one and forgotten on another is a finding.
EXPECTED_HEADER_NAME_DECLARATIONS = frozenset(
    {
        (SECURITY_MODULE / "variables.tf", MODULE_HEADER_INPUT),
        (COMPUTE_MODULE / "variables.tf", MODULE_HEADER_INPUT),
        (WORKLOAD_ROOTS[0] / "variables.tf", ROOT_HEADER_VARIABLE),
        (WORKLOAD_ROOTS[1] / "variables.tf", ROOT_HEADER_VARIABLE),
    }
)

#: Matches any variable whose name ends in the module input's name, so a
#: fifth copy -- a new environment root, a third module -- is discovered
#: rather than silently unguarded.
HEADER_NAME_VARIABLE_PATTERN = re.compile(
    r'variable\s+"([A-Za-z0-9_]*' + re.escape(MODULE_HEADER_INPUT) + r')"'
)


def discovered_header_name_declarations():
    """Every (file, variable) declaration of a header-name variable in the
    Terraform tree, found rather than listed."""
    found = set()
    for path in terraform_files():
        text = strip_comments(path.read_text(encoding="utf-8"))
        for name in HEADER_NAME_VARIABLE_PATTERN.findall(text):
            found.add((path, name))
    return found


HEADER_NAME_DECLARATIONS = tuple(sorted(EXPECTED_HEADER_NAME_DECLARATIONS))

VALIDATION_HEADER = r"validation\s*\{"


def flatten(body):
    """One line of code, comments and alignment gone. Matching a multi-line
    HCL expression by hand is otherwise a question of how it was wrapped."""
    return re.sub(r"\s+", " ", normalise(body)).strip()


def validation_conditions(variable_body):
    """The flattened `condition` expression of every validation block, in
    order. The expression runs to `error_message`, which HCL requires."""
    conditions = []
    for _, validation_body in blocks(variable_body, VALIDATION_HEADER):
        flat = flatten(validation_body)
        head = flat.split("error_message")[0]
        match = re.match(r"condition\s*=\s*(.+)$", head.strip())
        conditions.append(match.group(1).strip() if match else "")
    return conditions


def names_denied_by(condition, variable_name):
    """The lower-cased header names a `!contains([...], lower(var.X))` term in
    this condition refuses. A comparison that is not lower-cased matches
    nothing here, and so denies nothing -- which is the point: HTTP header
    names are case-insensitive, and a case-sensitive refusal is not one."""
    pattern = re.compile(
        r"!\s*contains\(\s*\[(?P<items>[^\]]*)\]\s*,\s*lower\(\s*var\."
        + re.escape(variable_name)
        + r"\s*\)\s*\)"
    )
    denied = set()
    for match in pattern.finditer(condition):
        denied.update(re.findall(r'"([^"]*)"', match.group("items")))
    return denied


def declared_variable(text, variable_name):
    """The body of `variable "<variable_name>"`, or None."""
    for match, body in blocks(text, VARIABLE_HEADER):
        if match.group("name") == variable_name:
            return body
    return None


def audit_header_name_constraint(text, variable_name):
    """Findings about one header-name variable declaration.

    Every finding is a way the #131 constraint, or the refusals it was added
    beside, could come back off.
    """
    findings = []
    body = declared_variable(text, variable_name)
    if body is None:
        return ['variable "%s" is not declared' % variable_name]

    conditions = validation_conditions(body)
    denied = set()
    for condition in conditions:
        denied |= names_denied_by(condition, variable_name)

    missing = sorted(CORE_LOGGABLE_REQUEST_HEADERS - denied)
    if missing:
        findings.append(
            "%s does not refuse the core's loggable header name(s) %s "
            "(case-insensitively, via lower(var.%s)); the origin-verify secret "
            "would be logged in full if an operator chose one"
            % (variable_name, ", ".join(missing), variable_name)
        )

    weakened = sorted(CLOUDFRONT_REFUSED_HEADERS - denied)
    if weakened:
        findings.append(
            "%s no longer refuses the header name(s) CloudFront or ELB reject: %s"
            % (variable_name, ", ".join(weakened))
        )

    # The refusal must not be reachable past an operator switch. Any condition
    # that carries one of these refusals is held to it.
    for condition in conditions:
        if not names_denied_by(condition, variable_name):
            continue
        if "||" in condition:
            findings.append(
                "%s: a header-name refusal is behind a `||`, so it can be "
                "satisfied without refusing anything" % variable_name
            )
        others = {
            name
            for name in re.findall(r"var\.([A-Za-z0-9_]+)", condition)
            if name != variable_name
        }
        if others:
            findings.append(
                "%s: a header-name refusal reads another variable (%s), so an "
                "input can switch it off" % (variable_name, ", ".join(sorted(others)))
            )

    if HEADER_NAME_LENGTH_REGEX not in flatten(body):
        findings.append(
            "%s no longer bounds the name to the ELBv2 HttpHeaderName maximum "
            "(%s)" % (variable_name, HEADER_NAME_LENGTH_REGEX)
        )

    default = literal(attribute(body, "default"))
    if default is not None:
        if default.lower() in denied:
            findings.append(
                "%s defaults to %r, which its own validation refuses"
                % (variable_name, default)
            )
        if default != DEFAULT_HEADER_NAME:
            findings.append(
                "%s defaults to %r, not the shared %r"
                % (variable_name, default, DEFAULT_HEADER_NAME)
            )

    # The operator has to be able to read the constraint before applying, not
    # discover it from a failed plan or a comment in the source.
    description = literal(attribute(body, "description")) or ""
    # Whole tokens, not substrings: `accept-encoding` in the text must not
    # stand in for `accept`, and `ghost` must not stand in for `host`.
    stated = set(re.split(r"[^a-z0-9-]+", description.lower()))
    unstated = sorted(CORE_LOGGABLE_REQUEST_HEADERS - stated)
    if unstated:
        findings.append(
            "%s's description does not name the refused header(s) %s; an "
            "operator must see the constraint before applying, not only in a "
            "comment" % (variable_name, ", ".join(unstated))
        )
    return findings


class HeaderNameCannotCollideWithTheCoreLogAllowListTests(unittest.TestCase):
    """AWS #131 over the real tree."""

    def test_every_declaration_refuses_every_loggable_header_name(self):
        for path, variable_name in HEADER_NAME_DECLARATIONS:
            with self.subTest(declaration=str(path.relative_to(ROOT)).replace("\\", "/")):
                findings = audit_header_name_constraint(
                    path.read_text(encoding="utf-8"), variable_name
                )
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_default_the_tree_resolves_to_is_not_loggable(self):
        """The wiring test above proves one name; this proves it is a safe one."""
        header, problems = tree_header_name()
        self.assertEqual(problems, [], "\n".join(problems))
        self.assertEqual(header, DEFAULT_HEADER_NAME)
        self.assertNotIn(header.lower(), CORE_LOGGABLE_REQUEST_HEADERS)

    def test_no_declaration_escapes_the_audit(self):
        """A fifth copy -- a new environment root, a third module -- would
        otherwise be unguarded, which is the drift this section exists for."""
        discovered = discovered_header_name_declarations()
        missing = discovered - EXPECTED_HEADER_NAME_DECLARATIONS
        gone = EXPECTED_HEADER_NAME_DECLARATIONS - discovered
        self.assertEqual(
            (sorted(str(p) for p, _ in missing), sorted(str(p) for p, _ in gone)),
            ([], []),
            "the set of header-name declarations changed; audit the new one or "
            "drop the old one from EXPECTED_HEADER_NAME_DECLARATIONS",
        )

    def test_the_four_declarations_refuse_the_same_names(self):
        """A constraint added to one copy and forgotten on another is the
        failure mode four copies of a variable actually have."""
        refused = {}
        for path, variable_name in HEADER_NAME_DECLARATIONS:
            body = declared_variable(path.read_text(encoding="utf-8"), variable_name)
            self.assertIsNotNone(body, path)
            denied = set()
            for condition in validation_conditions(body):
                denied |= names_denied_by(condition, variable_name)
            refused[str(path.relative_to(ROOT)).replace("\\", "/")] = frozenset(denied)
        self.assertEqual(
            len(set(refused.values())),
            1,
            "the declarations refuse different sets of names: "
            + "; ".join("%s -> %s" % (k, sorted(v)) for k, v in sorted(refused.items())),
        )


# -- Negative self-tests: each one is a way the #131 constraint could come off -
def header_variable_fixture(
    variable_name="origin_verify_header_name",
    loggable=CORE_LOGGABLE_REQUEST_HEADERS,
    cloudfront=CLOUDFRONT_REFUSED_HEADERS,
    comparison=None,
    extra_condition="",
    comment_out_loggable=False,
    length_regex=HEADER_NAME_LENGTH_REGEX,
    default=DEFAULT_HEADER_NAME,
    describe_loggable=True,
    description_names=None,
):
    """A synthetic declaration in the shape of the real ones."""
    comparison = comparison or "lower(var.%s)" % variable_name

    def quoted(names):
        return ", ".join('"%s"' % name for name in sorted(names))

    description = "Header CloudFront stamps on every origin request."
    if describe_loggable:
        named = CORE_LOGGABLE_REQUEST_HEADERS if description_names is None else description_names
        description += " Must not be named after a header the core web tier is allowed to log (%s)." % ", ".join(
            sorted(named)
        )
    lines = [
        'variable "%s" {' % variable_name,
        '  description = "%s"' % description,
        "  type        = string",
    ]
    if default is not None:
        lines.append('  default     = "%s"' % default)
    if length_regex is not None:
        lines += [
            "  validation {",
            '    condition     = can(regex("%s", var.%s))' % (length_regex, variable_name),
            '    error_message = "bad length."',
            "  }",
        ]
    if cloudfront:
        lines += [
            "  validation {",
            "    condition     = !contains([%s], lower(var.%s))" % (quoted(cloudfront), variable_name),
            '    error_message = "CloudFront refuses it."',
            "  }",
        ]
    if loggable:
        block = [
            "  validation {",
            "    condition     = %s!contains([%s], %s)"
            % (extra_condition, quoted(loggable), comparison),
            '    error_message = "the core would log it."',
            "  }",
        ]
        if comment_out_loggable:
            block = ["  # " + line.strip() for line in block]
        lines += block
    lines.append("}")
    return "\n".join(lines) + "\n"


class GuardCatchesTheHeaderNameConstraintComingOffTests(unittest.TestCase):
    def audit(self, **kwargs):
        return audit_header_name_constraint(
            header_variable_fixture(**kwargs), "origin_verify_header_name"
        )

    def test_a_correct_declaration_is_clean(self):
        self.assertEqual(self.audit(), [])

    def test_catches_the_whole_allow_list_validation_removed(self):
        findings = self.audit(loggable=frozenset())
        self.assertTrue(any("x-request-id" in f for f in findings), findings)

    def test_catches_one_name_quietly_dropped(self):
        findings = self.audit(loggable=CORE_LOGGABLE_REQUEST_HEADERS - {"x-request-id"})
        self.assertTrue(any("x-request-id" in f for f in findings), findings)

    def test_catches_a_case_sensitive_comparison(self):
        """`X-Request-Id` must be refused as surely as `x-request-id`."""
        findings = self.audit(comparison="var.origin_verify_header_name")
        self.assertTrue(any("case-insensitively" in f for f in findings), findings)

    def test_catches_the_refusal_put_behind_an_operator_switch(self):
        findings = self.audit(extra_condition="var.allow_unsafe_header_name || ")
        self.assertTrue(any("`||`" in f for f in findings), findings)
        self.assertTrue(any("allow_unsafe_header_name" in f for f in findings), findings)

    def test_catches_the_cloudfront_refusals_replaced_instead_of_extended(self):
        findings = self.audit(cloudfront=frozenset())
        self.assertTrue(any("CloudFront or ELB reject" in f for f in findings), findings)

    def test_catches_the_length_bound_removed(self):
        findings = self.audit(length_regex=None)
        self.assertTrue(any("HttpHeaderName maximum" in f for f in findings), findings)

    def test_catches_a_default_the_validation_would_refuse(self):
        findings = self.audit(default="x-request-id")
        self.assertTrue(any("its own validation refuses" in f for f in findings), findings)

    def test_catches_the_default_renamed(self):
        findings = self.audit(default="x-cna-edge-secret")
        self.assertTrue(any("not the shared" in f for f in findings), findings)

    def test_catches_a_constraint_stated_only_in_a_comment(self):
        findings = self.audit(describe_loggable=False)
        self.assertTrue(any("description does not name" in f for f in findings), findings)

    def test_catches_a_short_name_covered_only_by_a_longer_one(self):
        """`accept-encoding` in the description must not stand in for `accept`:
        the check is on whole tokens, not substrings."""
        findings = self.audit(
            description_names=CORE_LOGGABLE_REQUEST_HEADERS - {"accept"}
        )
        self.assertTrue(
            any("refused header(s) accept;" in f for f in findings), findings
        )

    def test_catches_a_name_misspelt_into_a_longer_word(self):
        """`ghost` must not satisfy `host`."""
        findings = self.audit(
            description_names=(CORE_LOGGABLE_REQUEST_HEADERS - {"host"}) | {"ghost"}
        )
        self.assertTrue(
            any("description does not name" in f for f in findings), findings
        )

    def test_a_commented_out_validation_does_not_count(self):
        findings = self.audit(comment_out_loggable=True)
        self.assertTrue(any("x-request-id" in f for f in findings), findings)

    def test_a_missing_declaration_is_a_finding(self):
        self.assertEqual(
            audit_header_name_constraint("", "origin_verify_header_name"),
            ['variable "origin_verify_header_name" is not declared'],
        )



if __name__ == "__main__":
    unittest.main(verbosity=2)
