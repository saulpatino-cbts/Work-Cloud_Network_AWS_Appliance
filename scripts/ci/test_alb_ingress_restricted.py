"""Offline guard: the ALB must never regain an ungated path from the open internet.

AWS ARCH-01: the ALB security group accepted 80 and 443 from 0.0.0.0/0, so anyone
who learned its DNS name reached the app around the WAF web ACL attached to the
CloudFront distribution. The fix admits TCP 443 only from the AWS-managed
CloudFront origin-facing prefix list, and keeps the open pair behind
var.restrict_alb_ingress_to_cloudfront for a deployment that intentionally runs
without CloudFront.

What this guard asserts:

1. No ALB ingress rule anywhere under infra/terraform opens the IPv4 or IPv6
   internet unless it is gated off under the default. "Opens the internet"
   includes a CIDR supplied by a variable whose default is open, and a set of
   rules that between them cover 0.0.0.0/0 (the 0.0.0.0/1 + 128.0.0.0/1 split).
2. The CloudFront prefix-list rule exists in both platform roots, is gated ON by
   default, and is TCP 443 only.
3. var.restrict_alb_ingress_to_cloudfront is declared in both platform roots and
   its DECLARED DEFAULT is true. The literal `false` is not forbidden anywhere —
   the escape hatch has to be reachable.
4. Every workflow that plans or destroys the platform root passes the toggle, and
   resolves it so that an unset repository variable means restricted.

It is deliberately whitespace- and form-insensitive: alignment, the security
group reference it matches, aws_security_group_rule, inline `ingress {}` blocks
and IPv6 are all covered, because each of those was a way past the first version
of this guard.

No Terraform, no cloud, Python standard library only: it reads the tree as text.
"""

import ipaddress
import re
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
WORKFLOW_DIR = ROOT / ".github" / "workflows"
PLATFORM_ROOTS = (
    TERRAFORM_DIR / "environments" / "dev" / "platform",
    TERRAFORM_DIR / "environments" / "prod" / "platform",
)
TOGGLE = "restrict_alb_ingress_to_cloudfront"
PREFIX_LIST_NAME = "com.amazonaws.global.cloudfront.origin-facing"
ALLOW_VARIABLE = "ALLOW_DIRECT_ALB_INGRESS"

OPEN_V4 = ipaddress.ip_network("0.0.0.0/0")
OPEN_V6 = ipaddress.ip_network("::/0")

# Attribute names that carry the source range of an ingress rule, across the
# modern per-rule resource, the legacy aggregate resource and inline blocks.
CIDR_ATTRS = ("cidr_ipv4", "cidr_blocks", "cidr_ipv6", "ipv6_cidr_blocks")


# ── Lexing ────────────────────────────────────────────────────────────────────
def code_mask(text):
    """True for every character that is HCL code, False inside a comment, a
    quoted string or a heredoc. Brace matching uses this so a `{` in a comment,
    a string or an interpolation never opens a block."""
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


def _blocks(text, header_pattern):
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
    return "\n".join(re.sub(r"[ \t]+", " ", line).strip() for line in body.splitlines())


# ── Variable defaults ─────────────────────────────────────────────────────────
VARIABLE_HEADER = re.compile(r'variable\s+"(?P<name>[^"]+)"\s*\{')


def variable_defaults(text):
    """Map variable name -> the literal text of its `default`, when it has one."""
    defaults = {}
    for match, body in _blocks(text, VARIABLE_HEADER.pattern):
        default = re.search(r"(?m)^\s*default\s*=\s*(.+)$", body)
        if default:
            defaults[match.group("name")] = default.group(1).strip()
    return defaults


def collect_variable_defaults(paths):
    merged = {}
    for path in paths:
        merged.update(variable_defaults(path.read_text(encoding="utf-8")))
    return merged


# ── Ingress rule model ────────────────────────────────────────────────────────
RESOURCE_HEADER = re.compile(r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{')
INLINE_INGRESS_HEADER = re.compile(r"(?m)^\s*ingress\s*\{")
QUOTED = re.compile(r'"([^"]*)"')
VAR_REFERENCE = re.compile(r"\bvar\.([A-Za-z_][A-Za-z0-9_-]*)")


class IngressRule:
    def __init__(self, kind, name, body, sg_reference):
        self.kind = kind
        self.name = name
        self.body = normalise(body)
        self.sg_reference = sg_reference

    @property
    def targets_alb(self):
        return "alb" in self.sg_reference.lower()

    @property
    def gated_off_by_default(self):
        """count = var.<toggle> ? 0 : 1 — created only when an operator
        deliberately turns the restriction off."""
        return (
            re.search(rf"count\s*=\s*var\.{TOGGLE}\s*\?\s*0\s*:\s*1", self.body)
            is not None
        )

    @property
    def gated_on_by_default(self):
        return (
            re.search(rf"count\s*=\s*var\.{TOGGLE}\s*\?\s*1\s*:\s*0", self.body)
            is not None
        )

    def source_networks(self, defaults):
        """Every source network this rule admits, resolving a CIDR that arrives
        through a variable to that variable's declared default."""
        networks = []
        for line in self.body.splitlines():
            attribute = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
            if not attribute or attribute.group(1) not in CIDR_ATTRS:
                continue
            value = attribute.group(2)
            for name in VAR_REFERENCE.findall(value):
                value += " " + defaults.get(name, "")
            for literal in QUOTED.findall(value):
                try:
                    networks.append(ipaddress.ip_network(literal.strip(), strict=False))
                except ValueError:
                    continue
        return networks

    @property
    def protocol(self):
        match = re.search(r'(?:ip_)?protocol\s*=\s*"([^"]+)"', self.body)
        return match.group(1) if match else None

    def port(self, which):
        match = re.search(rf"{which}_port\s*=\s*(\d+)", self.body)
        return int(match.group(1)) if match else None


def ingress_rules(text):
    """Every ingress rule in a .tf document, in all three forms."""
    rules = []
    for match, body in _blocks(text, RESOURCE_HEADER.pattern):
        kind, name = match.group("type"), match.group("name")
        normalised = normalise(body)
        if kind == "aws_vpc_security_group_ingress_rule":
            target = re.search(r"(?m)^security_group_id\s*=\s*(.+)$", normalised)
            rules.append(
                IngressRule(kind, name, body, target.group(1) if target else "")
            )
        elif kind == "aws_security_group_rule":
            if not re.search(r'(?m)^type\s*=\s*"ingress"', normalised):
                continue
            target = re.search(r"(?m)^security_group_id\s*=\s*(.+)$", normalised)
            rules.append(
                IngressRule(kind, name, body, target.group(1) if target else "")
            )
        elif kind == "aws_security_group":
            # Inline ingress blocks belong to the security group that holds them,
            # so the group's own resource name is the reference.
            for _, inline in _blocks(body, INLINE_INGRESS_HEADER.pattern):
                rules.append(
                    IngressRule("ingress", name, inline, f"aws_security_group.{name}")
                )
    return rules


# ── The audit ─────────────────────────────────────────────────────────────────
def audit_alb_ingress(text, defaults=None):
    """Findings for one .tf document. Empty list means the document is clean."""
    defaults = defaults or {}
    findings = []
    ungated_v4 = []
    for rule in ingress_rules(text):
        if not rule.targets_alb or rule.gated_off_by_default:
            continue
        for network in rule.source_networks(defaults):
            if network.version == 4:
                ungated_v4.append(network)
                if network == OPEN_V4:
                    findings.append(
                        f"{rule.kind}.{rule.name} admits the whole IPv4 internet "
                        f"({network}) without gating it on var.{TOGGLE}"
                    )
            elif network == OPEN_V6:
                findings.append(
                    f"{rule.kind}.{rule.name} admits the whole IPv6 internet "
                    f"(::/0) without gating it on var.{TOGGLE}"
                )
    if ungated_v4:
        collapsed = list(ipaddress.collapse_addresses(ungated_v4))
        if OPEN_V4 in collapsed and not any(
            f"({OPEN_V4})" in finding for finding in findings
        ):
            findings.append(
                "ALB ingress rules together cover the whole IPv4 internet "
                f"({' + '.join(str(n) for n in sorted(ungated_v4, key=str))}) "
                f"without gating on var.{TOGGLE}"
            )
    return findings


def audit_prefix_list_rule(text):
    """Findings about the CloudFront prefix-list rule in a platform root."""
    findings = []
    if PREFIX_LIST_NAME not in text:
        findings.append(f"the {PREFIX_LIST_NAME} prefix list is not referenced")
    candidates = [
        rule
        for rule in ingress_rules(text)
        if rule.targets_alb and "prefix_list_id" in rule.body
    ]
    if len(candidates) != 1:
        findings.append(
            f"expected exactly one ALB prefix-list ingress rule, found {len(candidates)}"
        )
        return findings
    rule = candidates[0]
    if not rule.gated_on_by_default:
        findings.append(
            f"{rule.name} is not created under the default (count = var.{TOGGLE} ? 1 : 0)"
        )
    if rule.protocol != "tcp":
        findings.append(f"{rule.name} protocol is {rule.protocol!r}, expected 'tcp'")
    if (rule.port("from"), rule.port("to")) != (443, 443):
        findings.append(
            f"{rule.name} ports are {rule.port('from')}-{rule.port('to')}, expected 443-443"
        )
    return findings


# ── X-Forwarded-For processing mode (AWS ARCH-27) ─────────────────────────────
# The core's break-glass admin rate limiter keys on X-Forwarded-For, second
# element from the right. That is only the viewer IP CloudFront appended while
# every hop appends and none rewrites. "preserve" hands the key to the caller;
# "remove" takes the limiter's trusted path away. "append" is the AWS default,
# which is exactly why it needs pinning: the dependency was silent, so a change
# to it would have been silent too.
XFF_ATTR = "xff_header_processing_mode"
XFF_REQUIRED = "append"
LB_HEADER = re.compile(r'resource\s+"aws_lb"\s+"(?P<name>[^"]+)"\s*\{')
# `load_balancer_type` defaults to "application" when absent, so an aws_lb that
# does not declare it is still an ALB and still in scope.
LB_TYPE = re.compile(r'(?m)^\s*load_balancer_type\s*=\s*"([^"]*)"')


def audit_xff_processing(text, defaults=None):
    """Findings about X-Forwarded-For handling on every ALB in one document.

    Deny by absence as well as by value: an ALB that simply omits the attribute
    is a finding, because relying on the provider default is the state this
    guard exists to end.
    """
    defaults = defaults or {}
    findings = []
    for match, body in _blocks(text, LB_HEADER.pattern):
        name = match.group("name")
        kind = LB_TYPE.search(body)
        if kind and kind.group(1) != "application":
            continue
        declared = re.search(
            rf"(?m)^\s*{XFF_ATTR}\s*=\s*(?P<value>[^\n#]+)", normalise(body)
        )
        if not declared:
            findings.append(
                f'aws_lb "{name}" does not declare {XFF_ATTR}. The AWS default is '
                f'"{XFF_REQUIRED}", which is the value the core\'s rate limiter '
                "needs, but an unstated default is not a pinned one: declare it."
            )
            continue
        value = declared.group("value").strip()
        literal = QUOTED.fullmatch(value)
        if literal:
            resolved = literal.group(1)
        else:
            reference = VAR_REFERENCE.fullmatch(value)
            if not reference:
                findings.append(
                    f'aws_lb "{name}" sets {XFF_ATTR} to {value!r}, which this '
                    "guard cannot resolve offline. Use a literal, or a variable "
                    "whose default it can read."
                )
                continue
            variable = reference.group(1)
            if variable not in defaults:
                findings.append(
                    f'aws_lb "{name}" sets {XFF_ATTR} from var.{variable}, whose '
                    "default this guard could not find"
                )
                continue
            resolved = defaults[variable].strip().strip('"')
        if resolved != XFF_REQUIRED:
            findings.append(
                f'aws_lb "{name}" sets {XFF_ATTR} to "{resolved}", not '
                f'"{XFF_REQUIRED}". The core\'s break-glass rate limiter reads '
                "X-Forwarded-For second-from-right and depends on append-only "
                "hops; changing this is a cross-repository contract change."
            )
    return findings


# Platform plans take only these variables; a terraform invocation whose -var set
# is a subset of them is a platform invocation and must carry the toggle.
PLATFORM_VARS = {"region", "region_short", TOGGLE}
TERRAFORM_INVOCATION = re.compile(
    r"terraform\s+(plan|destroy)\b(?P<args>(?:[^\n]*\\\n)*[^\n]*)"
)


def platform_terraform_invocations(workflow_text):
    """Every `terraform plan|destroy` in a workflow that targets a platform root."""
    found = []
    for match in TERRAFORM_INVOCATION.finditer(workflow_text):
        args = match.group("args")
        names = set(re.findall(r'-var="?([A-Za-z_][A-Za-z0-9_]*)=', args))
        if names and names <= PLATFORM_VARS:
            found.append((match.group(1), names))
    return found


def audit_workflow_wiring(workflow_text):
    findings = []
    invocations = platform_terraform_invocations(workflow_text)
    for action, names in invocations:
        if TOGGLE not in names:
            findings.append(
                f"a platform `terraform {action}` does not pass -var={TOGGLE}; "
                "that path would plan a different configuration"
            )
    if invocations:
        resolver = re.search(
            r"RESTRICT_ALB_INGRESS_TO_CLOUDFRONT:\s*\$\{\{(?P<expr>[^}]*)\}\}",
            workflow_text,
        )
        if not resolver:
            findings.append(
                "the toggle is passed but never bound in a job `env:` block"
            )
        else:
            expression = normalise(resolver.group("expr"))
            if ALLOW_VARIABLE not in expression:
                findings.append(
                    f"the toggle is not resolved from vars.{ALLOW_VARIABLE}"
                )
            if not re.search(r"\|\|\s*'true'\s*$", expression):
                findings.append(
                    "an unset vars."
                    + ALLOW_VARIABLE
                    + " must resolve explicitly to 'true' (restricted), "
                    "not to an empty string"
                )
    return findings


def terraform_files():
    return tf_source.terraform_files(TERRAFORM_DIR)


# ── Tests over the real tree ──────────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_no_ungated_open_alb_ingress_anywhere(self):
        files = terraform_files()
        self.assertTrue(files, f"no .tf files found under {TERRAFORM_DIR}")
        for path in files:
            defaults = collect_variable_defaults(tf_source.terraform_files(path.parent))
            findings = audit_alb_ingress(path.read_text(encoding="utf-8"), defaults)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_cloudfront_prefix_list_rule_is_tcp_443_and_default_on(self):
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                findings = audit_prefix_list_rule(
                    (root / "main.tf").read_text(encoding="utf-8")
                )
                self.assertEqual(findings, [], "\n".join(findings))

    def test_toggle_is_declared_and_its_default_is_true(self):
        # The declared default is what matters. The literal `false` is NOT
        # forbidden: the escape hatch must stay reachable through the pipeline.
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                defaults = variable_defaults(
                    (root / "variables.tf").read_text(encoding="utf-8")
                )
                self.assertIn(
                    TOGGLE, defaults, f"var.{TOGGLE} is not declared with a default"
                )
                self.assertEqual(defaults[TOGGLE], "true")

    def test_every_alb_pins_xff_processing_to_append(self):
        files = terraform_files()
        self.assertTrue(files, f"no .tf files found under {TERRAFORM_DIR}")
        seen = 0
        for path in files:
            text = path.read_text(encoding="utf-8")
            if not LB_HEADER.search(text):
                continue
            seen += 1
            defaults = collect_variable_defaults(tf_source.terraform_files(path.parent))
            findings = audit_xff_processing(text, defaults)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))
        # If the ALB moves or is renamed this drops to zero and the test would
        # pass vacuously, so the count is part of the assertion.
        self.assertEqual(seen, 1, "expected exactly one file declaring an aws_lb")

    def test_every_platform_plan_path_passes_the_toggle(self):
        wired = []
        for path in sorted(WORKFLOW_DIR.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            findings = audit_workflow_wiring(text)
            with self.subTest(workflow=path.name):
                self.assertEqual(findings, [], "\n".join(findings))
            if platform_terraform_invocations(text):
                wired.append(path.name)
        # 210 (plan job + apply-job re-plan), 330 teardown, 350/360 drift.
        self.assertEqual(
            wired,
            [
                "210-deploy.yml",
                "330-teardown.yml",
                "350-drift-dev.yml",
                "360-drift-prod.yml",
            ],
            "the set of workflows that plan or destroy the platform root changed; "
            "every one of them must pass the toggle",
        )


# ── Negative self-tests: each one is a way past an earlier guard ──────────────
def _rule(body, name="alb_https"):
    return f'resource "aws_vpc_security_group_ingress_rule" "{name}" {{\n{body}}}\n'


class GuardCatchesEvasionTests(unittest.TestCase):
    def test_catches_the_original_defect(self):
        defect = _rule(
            "  security_group_id = aws_security_group.alb.id\n"
            '  description       = "HTTPS from the internet"\n'
            '  cidr_ipv4         = "0.0.0.0/0"\n'
            "  from_port         = 443\n"
            "  to_port           = 443\n"
            '  ip_protocol       = "tcp"\n'
        )
        self.assertTrue(audit_alb_ingress(defect))

    def test_catches_a_cidr_from_a_variable_whose_default_is_open(self):
        text = _rule(
            "  security_group_id = aws_security_group.alb.id\n"
            "  cidr_ipv4         = var.alb_admin_cidr\n"
            '  ip_protocol       = "tcp"\n'
        )
        defaults = {"alb_admin_cidr": '"0.0.0.0/0"'}
        self.assertTrue(audit_alb_ingress(text, defaults))
        self.assertFalse(
            audit_alb_ingress(text, {"alb_admin_cidr": '"203.0.113.0/24"'})
        )

    def test_catches_the_two_halves_split(self):
        text = _rule(
            "  security_group_id = aws_security_group.alb.id\n"
            '  cidr_ipv4         = "0.0.0.0/1"\n',
            name="alb_lower",
        ) + _rule(
            "  security_group_id = aws_security_group.alb.id\n"
            '  cidr_ipv4         = "128.0.0.0/1"\n',
            name="alb_upper",
        )
        self.assertTrue(audit_alb_ingress(text))

    def test_sees_a_rule_whose_attributes_are_aligned_differently(self):
        text = _rule(
            "security_group_id=aws_security_group.alb.id\n"
            '      cidr_ipv4   =   "0.0.0.0/0"\n'
        )
        self.assertTrue(audit_alb_ingress(text))

    def test_sees_a_security_group_referenced_through_a_local_or_variable(self):
        for reference in (
            "local.alb_sg_id",
            "var.alb_security_group_id",
            "module.net.alb_sg",
        ):
            with self.subTest(reference=reference):
                text = _rule(
                    f"  security_group_id = {reference}\n"
                    '  cidr_ipv4         = "0.0.0.0/0"\n'
                )
                self.assertTrue(audit_alb_ingress(text))

    def test_sees_the_legacy_aggregate_resource(self):
        text = (
            'resource "aws_security_group_rule" "alb_open" {\n'
            '  type              = "ingress"\n'
            "  security_group_id = aws_security_group.alb.id\n"
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "  from_port         = 443\n"
            "  to_port           = 443\n"
            '  protocol          = "tcp"\n'
            "}\n"
        )
        self.assertTrue(audit_alb_ingress(text))

    def test_sees_an_inline_ingress_block(self):
        text = (
            'resource "aws_security_group" "alb" {\n'
            '  name_prefix = "x-alb-"\n'
            "  ingress {\n"
            "    from_port   = 443\n"
            "    to_port     = 443\n"
            '    protocol    = "tcp"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
        )
        self.assertTrue(audit_alb_ingress(text))

    def test_a_narrow_ipv6_range_is_not_a_finding(self):
        text = _rule(
            "  security_group_id = aws_security_group.alb.id\n"
            '  cidr_ipv6         = "2001:db8::/32"\n'
        )
        self.assertEqual(audit_alb_ingress(text), [])

    def test_the_open_ipv6_range_is_a_finding(self):
        text = _rule(
            "  security_group_id = aws_security_group.alb.id\n"
            '  cidr_ipv6         = "::/0"\n'
        )
        self.assertTrue(audit_alb_ingress(text))

    def test_a_gated_open_rule_is_accepted(self):
        text = _rule(
            f"  count             = var.{TOGGLE} ? 0 : 1\n"
            "  security_group_id = aws_security_group.alb.id\n"
            '  cidr_ipv4         = "0.0.0.0/0"\n'
        )
        self.assertEqual(audit_alb_ingress(text), [])

    def test_an_open_rule_on_another_security_group_is_not_an_alb_finding(self):
        text = _rule(
            "  security_group_id = aws_security_group.app.id\n"
            '  cidr_ipv4         = "0.0.0.0/0"\n',
            name="app_open",
        )
        self.assertEqual(audit_alb_ingress(text), [])

    def test_a_referenced_group_named_alb_is_not_the_target(self):
        # app_from_alb's TARGET is the app group; only security_group_id counts.
        text = _rule(
            "  security_group_id            = aws_security_group.app.id\n"
            "  referenced_security_group_id = aws_security_group.alb.id\n"
            '  ip_protocol                  = "-1"\n',
            name="app_from_alb",
        )
        self.assertEqual(audit_alb_ingress(text), [])

    def test_prefix_list_rule_must_be_tcp_443(self):
        def document(protocol):
            return (
                'resource "aws_vpc_security_group_ingress_rule" "alb_https_cloudfront" {\n'
                f"  count             = var.{TOGGLE} ? 1 : 0\n"
                "  security_group_id = aws_security_group.alb.id\n"
                "  prefix_list_id    = data.aws_ec2_managed_prefix_list.cf[0].id\n"
                "  from_port         = 443\n"
                "  to_port           = 443\n"
                f'  ip_protocol       = "{protocol}"\n'
                "}\n"
                f"# {PREFIX_LIST_NAME}\n"
            )

        self.assertEqual(audit_prefix_list_rule(document("tcp")), [])
        self.assertTrue(audit_prefix_list_rule(document("-1")))

    def test_prefix_list_rule_must_not_widen_its_ports(self):
        text = (
            f'resource "aws_vpc_security_group_ingress_rule" "alb_https_cloudfront" {{\n'
            f"  count             = var.{TOGGLE} ? 1 : 0\n"
            "  security_group_id = aws_security_group.alb.id\n"
            "  prefix_list_id    = data.aws_ec2_managed_prefix_list.cf[0].id\n"
            "  from_port         = 0\n"
            "  to_port           = 65535\n"
            '  ip_protocol       = "tcp"\n'
            "}\n"
            f"# {PREFIX_LIST_NAME}\n"
        )
        self.assertTrue(audit_prefix_list_rule(text))

    def test_toggle_default_false_is_a_finding(self):
        declaration = (
            f'variable "{TOGGLE}" {{\n'
            '  description = "x"\n'
            "  type        = bool\n"
            "  default     = false\n"
            "}\n"
        )
        self.assertEqual(variable_defaults(declaration)[TOGGLE], "false")

    def test_a_platform_plan_without_the_toggle_is_a_finding(self):
        workflow = (
            "jobs:\n  plan:\n    env:\n"
            "      RESTRICT_ALB_INGRESS_TO_CLOUDFRONT: ${{ vars."
            + ALLOW_VARIABLE
            + " == 'true' && 'false' || 'true' }}\n"
            "    steps:\n      - run: |\n"
            "          terraform plan -out=tfplan \\\n"
            '            -var="region=$AWS_REGION" \\\n'
            '            -var="region_short=$AWS_REGION_SHORT"\n'
        )
        self.assertTrue(audit_workflow_wiring(workflow))

    def test_an_empty_string_fallback_is_a_finding(self):
        workflow = (
            "jobs:\n  plan:\n    env:\n"
            "      RESTRICT_ALB_INGRESS_TO_CLOUDFRONT: ${{ vars."
            + ALLOW_VARIABLE
            + " == 'true' && 'false' || '' }}\n"
            "    steps:\n      - run: |\n"
            "          terraform plan -out=tfplan \\\n"
            '            -var="region=$AWS_REGION" \\\n'
            f'            -var="{TOGGLE}=$RESTRICT_ALB_INGRESS_TO_CLOUDFRONT"\n'
        )
        self.assertTrue(audit_workflow_wiring(workflow))

    def test_a_workload_plan_is_not_mistaken_for_a_platform_plan(self):
        workflow = (
            "jobs:\n  plan:\n    steps:\n      - run: |\n"
            "          terraform plan -out=tfplan \\\n"
            '            -var="region=$AWS_REGION" \\\n'
            '            -var="vpc_id=$VPC" \\\n'
            '            -var="api_image=$API"\n'
        )
        self.assertEqual(platform_terraform_invocations(workflow), [])


# ── Negative self-tests for the XFF pin (AWS ARCH-27) ─────────────────────────
def _alb(body, name="this"):
    return f'resource "aws_lb" "{name}" {{\n{body}}}\n'


class GuardCatchesXffRegressionTests(unittest.TestCase):
    APPEND = f'  {XFF_ATTR} = "append"\n'

    def test_catches_the_original_state_where_nothing_was_declared(self):
        # This is the tree exactly as it was before ARCH-27: correct by the
        # provider default, unstated, and therefore silently changeable.
        findings = audit_xff_processing(
            _alb('  load_balancer_type = "application"\n  internal = false\n')
        )
        self.assertTrue(findings)
        self.assertIn(XFF_ATTR, findings[0])

    def test_catches_preserve(self):
        findings = audit_xff_processing(
            _alb(f'  load_balancer_type = "application"\n  {XFF_ATTR} = "preserve"\n')
        )
        self.assertTrue(findings)
        self.assertIn("preserve", findings[0])

    def test_catches_remove(self):
        findings = audit_xff_processing(
            _alb(f'  load_balancer_type = "application"\n  {XFF_ATTR} = "remove"\n')
        )
        self.assertTrue(findings)

    def test_accepts_append(self):
        findings = audit_xff_processing(
            _alb(f'  load_balancer_type = "application"\n{self.APPEND}')
        )
        self.assertEqual(findings, [])

    def test_an_aws_lb_without_a_declared_type_is_still_in_scope(self):
        # load_balancer_type defaults to "application"; an ALB cannot escape the
        # guard by leaving the type out.
        findings = audit_xff_processing(_alb("  internal = false\n"))
        self.assertTrue(findings)

    def test_a_network_load_balancer_is_out_of_scope(self):
        findings = audit_xff_processing(
            _alb('  load_balancer_type = "network"\n', name="nlb")
        )
        self.assertEqual(findings, [])

    def test_catches_a_variable_whose_default_is_not_append(self):
        findings = audit_xff_processing(
            _alb(f'  load_balancer_type = "application"\n  {XFF_ATTR} = var.xff_mode\n'),
            {"xff_mode": '"preserve"'},
        )
        self.assertTrue(findings)
        self.assertIn("preserve", findings[0])

    def test_accepts_a_variable_whose_default_is_append(self):
        findings = audit_xff_processing(
            _alb(f'  load_balancer_type = "application"\n  {XFF_ATTR} = var.xff_mode\n'),
            {"xff_mode": '"append"'},
        )
        self.assertEqual(findings, [])

    def test_catches_a_variable_whose_default_cannot_be_found(self):
        findings = audit_xff_processing(
            _alb(f'  load_balancer_type = "application"\n  {XFF_ATTR} = var.xff_mode\n')
        )
        self.assertTrue(findings)

    def test_catches_an_expression_it_cannot_resolve(self):
        # An unresolvable expression is reported, not waved through: a guard
        # that stays quiet on what it cannot read is false assurance.
        findings = audit_xff_processing(
            _alb(
                f'  load_balancer_type = "application"\n'
                f'  {XFF_ATTR} = local.modes["alb"]\n'
            )
        )
        self.assertTrue(findings)

    def test_alignment_does_not_hide_the_value(self):
        findings = audit_xff_processing(
            _alb(
                f'  load_balancer_type         = "application"\n'
                f'  {XFF_ATTR}        =    "preserve"\n'
            )
        )
        self.assertTrue(findings)

    def test_a_commented_out_append_does_not_satisfy_the_guard(self):
        findings = audit_xff_processing(
            _alb(
                f'  load_balancer_type = "application"\n'
                f'  # {XFF_ATTR} = "append"\n'
                f'  {XFF_ATTR} = "preserve"\n'
            )
        )
        self.assertTrue(findings)
        self.assertIn("preserve", findings[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
