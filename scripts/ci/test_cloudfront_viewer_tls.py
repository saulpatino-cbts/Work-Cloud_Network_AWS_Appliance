"""Offline guard: the CloudFront viewer TLS floor must stay honest.

Board AWS ARCH-10 (#79). The distribution sets

    minimum_protocol_version = var.acm_certificate_arn != null ? "TLSv1.2_2021" : "TLSv1"

and `var.acm_certificate_arn` has no default in either workload root, so an
appliance deployed without a custom domain serves its `*.cloudfront.net` name
with a viewer floor of TLSv1 — TLSv1.0 and TLSv1.1 are accepted.

That second arm is NOT a loosening this repository chose, and it is NOT
something this repository can raise. Verified against current AWS documentation
on 2026-12-12:

  "If the distribution uses the CloudFront domain name such as
   d111111abcdef8.cloudfront.net (you set CloudFrontDefaultCertificate to true),
   CloudFront automatically sets the security policy to TLSv1 regardless of the
   value that you set here."
  https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ViewerCertificate.html

  A policy such as TLSv1.2_2021 is selectable only with a custom certificate and
  sni-only.
  https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistValuesGeneral.html

So there is no code fix. Writing `TLSv1.2_2021` on both arms would make the
Terraform read as a hardened appliance while AWS went on serving TLSv1 — a
silently ineffective setting, which is worse than the finding. What this guard
does instead is pin the honest shape and the operator-facing statement, so the
condition cannot be quietly reworded away or "hardened" into a lie.

WHAT THIS GUARD ASSERTS, exactly:

1. SHAPE. Every `aws_cloudfront_distribution` under `infra/terraform` has
   exactly one `viewer_certificate` block, and in it:
     * `minimum_protocol_version` is a ternary on the SAME variable that drives
       `cloudfront_default_certificate`;
     * the custom-certificate arm is one of the policies AWS offers with a
       custom certificate and sni-only, and at least TLSv1.2_2021;
     * the default-certificate arm is exactly `"TLSv1"` — the value AWS
       actually applies. Anything else is a claim AWS ignores;
     * `cloudfront_default_certificate` is `<var> == null`, `acm_certificate_arn`
       is `<var>`, and `ssl_support_method` is `"sni-only"` on the custom arm
       and `null` on the default arm.
2. STATEMENT. `README.md` still carries the operator-facing paragraph: the
   heading phrase, the fact that TLSv1.0 and TLSv1.1 are accepted without a
   custom certificate, the AWS page the claim rests on, the two inputs that
   raise the floor, and this guard's own filename.

WHAT IT DOES NOT PROVE:

  * Nothing about a live account. No plan, no apply, no AWS call. It has not
    observed a TLS handshake and cannot show which policy a deployed
    distribution is serving.
  * It does not re-check AWS. The quoted behaviour was read from the pages above
    on 2026-12-12 and is pinned here as text; if AWS changes it, this guard will
    keep enforcing the old truth until a human updates it.
  * It does not decide whether prod must have a custom domain. That is board
    AWS R-004 (#57), a human decision.
  * It reads literal HCL as text. An expression outside the small grammar below
    is reported as CANNOT RESOLVE OFFLINE and FAILS by that name; it is never
    treated as acceptable.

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
README = ROOT / "README.md"

DISTRIBUTION_TYPE = "aws_cloudfront_distribution"

# Policies AWS offers with a custom certificate and sni-only, strongest first,
# quoted from the DownloadDistValuesGeneral page (checked 2026-12-12). The
# custom-certificate arm must be one of these.
ACCEPTED_CUSTOM_POLICIES = ("TLSv1.3_2025", "TLSv1.2_2025", "TLSv1.2_2021")

# The value AWS applies on the default certificate, whatever is written.
FORCED_DEFAULT_POLICY = "TLSv1"

VIEWER_CERTIFICATE_DOC = (
    "https://docs.aws.amazon.com/cloudfront/latest/APIReference/"
    "API_ViewerCertificate.html"
)

# Phrases the operator-facing statement must keep. Each one is a fact a reader
# needs; losing any of them turns the paragraph back into "we set TLS 1.2".
README_REQUIRED = (
    "Viewer TLS floor on the CloudFront distribution",
    "TLSv1.0 and TLSv1.1",
    "regardless of the value that you set here",
    VIEWER_CERTIFICATE_DOC,
    "CNA_CUSTOM_DOMAIN_NAME",
    "CNA_CLOUDFRONT_CERTIFICATE_ARN",
    "scripts/ci/test_cloudfront_viewer_tls.py",
)


class CannotResolve(Exception):
    """Raised for any expression outside the documented grammar."""


# ─── Lexing: HCL as text, with comments, strings and heredocs masked out ─────


def code_mask(text):
    """True for every character that is HCL code, False inside a comment, a
    quoted string or a heredoc."""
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
    """Yield (header match, body) for every block whose header matches outside a
    comment or a string."""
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
VIEWER_CERTIFICATE_HEADER = r"(?m)^[ \t]*viewer_certificate[ \t]*\{"


def collapse(expression):
    """Collapse all whitespace, including newlines, to single spaces, and strip
    a trailing comma, so alignment and line breaks never change a result."""
    return re.sub(r"\s+", " ", expression).strip().rstrip(",").strip()


def attribute_expression(body, attribute):
    """The right-hand side of `attribute = ...`, whitespace-insensitive, or None
    when the attribute is absent from this block."""
    mask = code_mask(body)
    for match in re.finditer(rf"(?m)^[ \t]*{re.escape(attribute)}[ \t]*=[ \t]*", body):
        if not mask[match.start()]:
            continue
        start = match.end()
        if start < len(body) and body[start] in "[{":
            closer = {"[": "]", "{": "}"}[body[start]]
            end = _matching_brace(body, mask, start, body[start], closer)
            if end is None:
                raise CannotResolve(f"`{attribute}` has an unbalanced {body[start]}")
            return collapse(body[start : end + 1])
        # A value may continue on the next line; take to the end of the block
        # and stop at the first line that starts a new attribute or closes one.
        rest = body[start:]
        lines, taken = rest.split("\n"), []
        for index, line in enumerate(lines):
            taken.append(line)
            if index + 1 >= len(lines):
                break
            following = lines[index + 1]
            if re.match(r"[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*[={]", following):
                break
            if not following.strip():
                break
        return collapse("\n".join(taken))
    return None


def terraform_files():
    return tf_source.terraform_files(TERRAFORM_DIR)


# ─── The grammar: `<cond> ? <then> : <else>` and the pieces around it ────────

TERNARY = re.compile(r"^(?P<cond>.+?)\s*\?\s*(?P<then>.+?)\s*:\s*(?P<other>.+)$")
# The certificate reference is `var.X`, or `local.X` when the module derives
# it (AWS #51: the optional Route 53-validated certificate). Either way ONE
# reference drives every attribute of the block.
VAR_NOT_NULL = re.compile(r"^(?P<name>(?:var|local)\.[A-Za-z_][A-Za-z0-9_-]*)\s*!=\s*null$")
VAR_IS_NULL = re.compile(r"^(?P<name>(?:var|local)\.[A-Za-z_][A-Za-z0-9_-]*)\s*==\s*null$")
QUOTED = re.compile(r'^"(?P<value>[^"\\]*)"$')


def unquote(expression):
    """The string a quoted literal holds, or None when it is not one."""
    match = QUOTED.match(expression.strip())
    return match.group("value") if match else None


def arms(expression, attribute):
    """(variable name, custom-certificate arm, default-certificate arm) for a
    ternary gated on `var.X != null`."""
    ternary = TERNARY.match(expression)
    if not ternary:
        raise CannotResolve(
            f"`{attribute}` is `{expression}`, not a "
            "`var.X != null ? <custom> : <default>` ternary (or local.X)"
        )
    condition = ternary.group("cond").strip()
    match = VAR_NOT_NULL.match(condition)
    if not match:
        raise CannotResolve(
            f"`{attribute}` is gated on `{condition}`, not on `var.X != null`"
        )
    return (
        match.group("name"),
        ternary.group("then").strip(),
        ternary.group("other").strip(),
    )


# ─── Findings ────────────────────────────────────────────────────────────────


# A DECLARATION of the type, however it is spaced — `\s*`, not `\s+`, so a
# header that is not even valid HCL is still seen as an attempt to declare one.
# Anchored on the `resource` keyword, which is code: the type name itself sits
# inside a string and is masked, and a bare reference such as
# `aws_cloudfront_distribution.platform[*].id` in an outputs.tf is not a
# declaration and must not drag the file into this guard.
DECLARES_TYPE = re.compile(r'resource\s*"' + re.escape(DISTRIBUTION_TYPE) + r'"')


def declares_type(text):
    """True when this document tries to declare an aws_cloudfront_distribution,
    parsably or not."""
    mask = code_mask(text)
    return any(mask[m.start()] for m in DECLARES_TYPE.finditer(text))


def viewer_certificate_findings(text):
    """Findings about every aws_cloudfront_distribution in one document.

    Fails CLOSED: a document that names the type in code but out of which no
    distribution block can be parsed is a finding, not a pass. Returning [] for
    something this guard could not read is how a guard goes quietly vacuous."""
    findings = []
    parsed = 0
    for match, body in blocks(text, RESOURCE_HEADER):
        if match.group("type") != DISTRIBUTION_TYPE:
            continue
        parsed += 1
        label = f"{DISTRIBUTION_TYPE}.{match.group('name')}"
        certificates = [inner for _header, inner in blocks(body, VIEWER_CERTIFICATE_HEADER)]
        if len(certificates) != 1:
            findings.append(
                f"{label}: {len(certificates)} `viewer_certificate` blocks, expected 1"
            )
            continue
        findings.extend(_one_certificate(label, certificates[0]))
    if parsed == 0 and declares_type(text):
        findings.append(
            f"CANNOT RESOLVE OFFLINE — `{DISTRIBUTION_TYPE}` appears as code in "
            "this document but no resource block could be parsed out of it. "
            "This guard does not pass what it cannot read."
        )
    return findings


def _one_certificate(label, body):
    findings = []
    try:
        policy = attribute_expression(body, "minimum_protocol_version")
        default_certificate = attribute_expression(body, "cloudfront_default_certificate")
        certificate_arn = attribute_expression(body, "acm_certificate_arn")
        support_method = attribute_expression(body, "ssl_support_method")
    except CannotResolve as error:
        return [f"{label}: CANNOT RESOLVE OFFLINE — {error}"]

    if policy is None:
        return [
            f"{label}: `minimum_protocol_version` is not set, so AWS picks the "
            "viewer floor and nothing in review says which"
        ]

    try:
        variable, custom, default = arms(policy, "minimum_protocol_version")
    except CannotResolve as error:
        return [f"{label}: CANNOT RESOLVE OFFLINE — {error}"]

    custom_value = unquote(custom)
    default_value = unquote(default)
    if custom_value is None or default_value is None:
        return [
            f"{label}: CANNOT RESOLVE OFFLINE — an arm of "
            f"`minimum_protocol_version` is not a string literal: {policy}"
        ]

    if custom_value not in ACCEPTED_CUSTOM_POLICIES:
        findings.append(
            f"{label}: with a custom certificate the viewer floor is "
            f'"{custom_value}", not one of '
            f"{', '.join(ACCEPTED_CUSTOM_POLICIES)}. That arm is the one AWS "
            "honours, so it is the one that has to be strong."
        )
    if default_value != FORCED_DEFAULT_POLICY:
        findings.append(
            f"{label}: with the DEFAULT CloudFront certificate the configuration "
            f'claims "{default_value}", but AWS "automatically sets the security '
            f'policy to {FORCED_DEFAULT_POLICY} regardless of the value that you '
            f"set here" + '" (' + VIEWER_CERTIFICATE_DOC + "). Writing anything "
            f'else here is a setting AWS ignores. Keep "{FORCED_DEFAULT_POLICY}" '
            "and raise the floor with a custom domain and certificate."
        )

    expected_default = f"{variable} == null"
    if default_certificate is None or collapse(default_certificate) != expected_default:
        findings.append(
            f"{label}: `cloudfront_default_certificate` is "
            f"`{default_certificate}`, expected `{expected_default}` — it must "
            "track the same variable as the protocol ternary, or the two can "
            "disagree about which certificate is in use."
        )
    if certificate_arn is None or collapse(certificate_arn) != f"{variable}":
        findings.append(
            f"{label}: `acm_certificate_arn` is `{certificate_arn}`, expected "
            f"`{variable}`"
        )
    if support_method is None:
        findings.append(f"{label}: `ssl_support_method` is not set")
    else:
        try:
            method_variable, method_custom, method_default = arms(
                support_method, "ssl_support_method"
            )
        except CannotResolve as error:
            findings.append(f"{label}: CANNOT RESOLVE OFFLINE — {error}")
            return findings
        if method_variable != variable:
            findings.append(
                f"{label}: `ssl_support_method` is gated on {method_variable} "
                f"but the protocol ternary is gated on {variable}"
            )
        if unquote(method_custom) != "sni-only":
            findings.append(
                f"{label}: `ssl_support_method` is `{method_custom}` with a custom "
                'certificate, expected "sni-only" — the dedicated-IP (vip) option '
                "offers only TLSv1 and SSLv3."
            )
        if method_default.strip() != "null":
            findings.append(
                f"{label}: `ssl_support_method` is `{method_default}` with the "
                "default certificate, expected `null` — AWS takes no value there."
            )
    return findings


def readme_findings(readme_text):
    return [
        f"README.md no longer contains {phrase!r}; the operator-facing statement "
        "of the TLSv1 condition is how an unraisable floor stays visible."
        for phrase in README_REQUIRED
        if phrase not in readme_text
    ]


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def test_viewer_preflights_match_terraform_input_contract(self):
        security = TERRAFORM_DIR / "modules" / "security"
        variables = (security / "variables.tf").read_text(encoding="utf-8")
        # AWS #51: a custom domain pairs with an existing certificate ARN OR a
        # Route 53 zone the module validates a new certificate in. The
        # workflows below still carry only the ARN pairing; the zone path is
        # reachable from a root variable, not yet from a repository variable.
        pairing = (
            '!var.enable_cloudfront || (var.custom_domain_name == "") '
            "== (var.acm_certificate_arn == null && var.route53_zone_id == null)"
        )
        self.assertRegex(variables, r"(?m)^\s*condition\s*=\s*" + re.escape(pairing) + r"\s*$")

        def terraform_pattern(name, empty):
            prefix = f"!var.enable_cloudfront || var.{name} == {empty} || can(regex("
            expression = re.search(
                r"(?m)^\s*condition\s*=\s*" + re.escape(prefix) + rf'"([^"]+)", var\.{name}\)\)\s*$',
                variables,
            )
            self.assertIsNotNone(expression, f"missing Terraform format validation for {name}")
            return expression.group(1).replace("\\\\", "\\")

        tf_domain = terraform_pattern("custom_domain_name", '""')
        tf_arn = terraform_pattern("acm_certificate_arn", "null")

        target_account = "111111111111"
        arn_base = f"arn:aws:acm:us-east-1:{target_account}:certificate/"
        canonical = arn_base + "01234567-89ab-cdef-0123-456789abcdef"
        domain = "cna.example.com"
        # Terraform checks format only; the workflow also checks target-account
        # membership. The workflow's empty ARN is omitted when passed to HCL.
        samples = (
            ("default", "", "", True, True),
            ("valid pair", domain, canonical, True, True),
            ("mixed-case hostname", "CNA.Example.COM", canonical, True, True),
            ("shape-compatible non-UUID ID", domain, arn_base + "a" * 36, True, True),
            ("malformed ID", domain, arn_base + "g" * 36, False, False),
            ("short ID", domain, arn_base + "a" * 35, False, False),
            ("wrong Region", domain, canonical.replace("us-east-1", "us-west-2"), False, False),
            ("wrong target account", domain, canonical.replace(target_account, "222222222222"), True, False),
            ("missing domain", "", canonical, False, False),
            ("missing certificate", domain, "", False, False),
            ("URL", "https://cna.example.com", canonical, False, False),
            ("wildcard", "*.example.com", canonical, False, False),
            ("port", "cna.example.com:443", canonical, False, False),
            ("trailing dot", "cna.example.com.", canonical, False, False),
        )
        preflights = (
            ("100-validate-prereqs.yml", "CNA_", "AWS_TARGET_ACCOUNT_ID"),
            ("210-deploy.yml", "", "ACCOUNT_ID"),
            ("350-drift-dev.yml", "", "ACCOUNT_ID"),
            ("360-drift-prod.yml", "", "ACCOUNT_ID"),
        )

        def accepts(patterns, hostname, certificate):
            if not hostname and not certificate:
                return True
            return all(
                value and re.fullmatch(pattern, value)
                for pattern, value in zip(patterns, (hostname, certificate), strict=True)
            )

        for filename, prefix, account_var in preflights:
            with self.subTest(workflow=filename):
                text = (ROOT / ".github" / "workflows" / filename).read_text(encoding="utf-8")
                host_ref = f'"${prefix}CUSTOM_DOMAIN_NAME"'
                arn_ref = f'"${prefix}CLOUDFRONT_CERTIFICATE_ARN"'
                outer = f"if [[ -n {host_ref} || -n {arn_ref} ]]; then"
                inner = f"if [[ -z {host_ref} || -z {arn_ref} || ! {host_ref} =~ "
                guard = re.search(
                    re.escape(outer) + r"\s+" + re.escape(inner) + r"(?P<domain>\S+)"
                    + re.escape(f" || ! {arn_ref} =~ ") + r"(?P<arn>\S+) \]\]; then",
                    text,
                )
                self.assertIsNotNone(guard, "missing preflight pair/empty/format guard")
                workflow_domain, workflow_arn = guard.group("domain", "arn")
                account_binding = "${" + account_var + "}"
                self.assertIn(account_binding, workflow_arn)
                self.assertEqual(workflow_domain, tf_domain)
                self.assertEqual(workflow_arn.replace(account_binding, "[0-9]{12}"), tf_arn)
                bound_arn = workflow_arn.replace(account_binding, target_account)
                for sample, hostname, certificate, tf_ok, workflow_ok in samples:
                    with self.subTest(sample=sample):
                        self.assertEqual(accepts((tf_domain, tf_arn), hostname, certificate), tf_ok)
                        self.assertEqual(accepts((workflow_domain, bound_arn), hostname, certificate), workflow_ok)

    def test_only_the_distribution_alias_is_lowercased(self):
        security = TERRAFORM_DIR / "modules" / "security"
        local_source = (security / "locals.tf").read_text(encoding="utf-8")
        main = (security / "main.tf").read_text(encoding="utf-8")
        self.assertRegex(
            local_source,
            r'(?m)^\s*aliases\s*=\s*var\.custom_domain_name != "" \? \[lower\(var\.custom_domain_name\)\] : \[\]\s*$',
        )
        self.assertRegex(main, r"(?m)^\s*aliases\s*=\s*local\.aliases\s*$")

    def test_every_distribution_states_an_honest_viewer_floor(self):
        files = terraform_files()
        self.assertTrue(files, f"no .tf files found under {TERRAFORM_DIR}")
        checked = 0
        for path in files:
            text = path.read_text(encoding="utf-8")
            # Selected on "declares the type, however spaced", not on a
            # single-spaced `resource "…"` literal: a file this guard cannot
            # parse must reach the fail-closed branch rather than be skipped
            # before it. A file that only REFERENCES a distribution, such as
            # modules/security/outputs.tf, declares none and is not in scope.
            if not declares_type(text):
                continue
            checked += 1
            findings = viewer_certificate_findings(text)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))
        self.assertTrue(checked, f"no {DISTRIBUTION_TYPE} found to check")

    def test_the_readme_still_states_the_condition(self):
        findings = readme_findings(README.read_text(encoding="utf-8"))
        self.assertEqual(findings, [], "\n".join(findings))


# ─── Negative self-tests: the finding, and every way past an earlier version
#     of this guard ─────────────────────────────────────────────────────────

REAL = """resource "aws_cloudfront_distribution" "platform" {
  viewer_certificate {
    cloudfront_default_certificate = var.acm_certificate_arn == null
    acm_certificate_arn            = var.acm_certificate_arn
    ssl_support_method             = var.acm_certificate_arn != null ? "sni-only" : null
    minimum_protocol_version       = var.acm_certificate_arn != null ? "TLSv1.2_2021" : "TLSv1"
  }
}
"""


def _with(policy):
    return REAL.replace(
        'var.acm_certificate_arn != null ? "TLSv1.2_2021" : "TLSv1"', policy
    )


class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_the_real_shape_passes(self):
        self.assertEqual(viewer_certificate_findings(REAL), [])

    def test_the_silently_ineffective_hardening_is_a_finding(self):
        # The change this finding exists to prevent: "fix" it by writing a
        # strong policy on the arm AWS ignores.
        findings = viewer_certificate_findings(
            _with('var.acm_certificate_arn != null ? "TLSv1.2_2021" : "TLSv1.2_2021"')
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("regardless of the value that you set here", findings[0])
        self.assertIn("a setting AWS ignores", findings[0])

    def test_a_weak_custom_arm_is_a_finding(self):
        findings = viewer_certificate_findings(
            _with('var.acm_certificate_arn != null ? "TLSv1.1_2016" : "TLSv1"')
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("the one AWS honours", findings[0])

    def test_a_stronger_custom_arm_is_allowed(self):
        self.assertEqual(
            viewer_certificate_findings(
                _with('var.acm_certificate_arn != null ? "TLSv1.3_2025" : "TLSv1"')
            ),
            [],
        )

    # Whitespace insensitivity, proved rather than asserted. The first version
    # of this test squashed every space out of the fixture, which also removed
    # the space HCL requires after `resource` — the fixture parsed to ZERO
    # distributions and `findings == []` was true of an empty string. Each case
    # below keeps the document parsable and checks BOTH directions: the good
    # value still passes, and the bad value is still caught.
    WHITESPACE_VARIANTS = {
        "tabs and ragged alignment": lambda t: t.replace(
            "    minimum_protocol_version       = ", "\tminimum_protocol_version\t=\t"
        ),
        "the ternary split across lines": lambda t: t.replace(
            '= var.acm_certificate_arn != null ? "TLSv1.2_2021" : "TLSv1"',
            '= var.acm_certificate_arn != null\n      ? "TLSv1.2_2021"\n      : "TLSv1"',
        ),
        "a blank line inside the block": lambda t: t.replace(
            "  viewer_certificate {\n", "  viewer_certificate {\n\n"
        ),
        "extra spaces around the header": lambda t: t.replace(
            'resource "aws_cloudfront_distribution" "platform" {',
            'resource   "aws_cloudfront_distribution"   "platform"   {',
        ),
    }

    def test_whitespace_variants_still_parse_and_still_pass(self):
        for label, mutate in self.WHITESPACE_VARIANTS.items():
            with self.subTest(variant=label):
                text = mutate(REAL)
                # The document must still be READ, not merely not-fail.
                self.assertEqual(
                    len([m for m, _b in blocks(text, RESOURCE_HEADER)]),
                    1,
                    f"the {label} fixture no longer parses, so the case is vacuous",
                )
                self.assertEqual(viewer_certificate_findings(text), [])

    def test_whitespace_variants_still_catch_the_bad_value(self):
        bad = _with('var.acm_certificate_arn != null ? "TLSv1.2_2021" : "TLSv1.2_2021"')
        for label, mutate in self.WHITESPACE_VARIANTS.items():
            with self.subTest(variant=label):
                findings = viewer_certificate_findings(mutate(bad))
                self.assertEqual(len(findings), 1, f"{label}: {findings}")
                self.assertIn("a setting AWS ignores", findings[0])

    def test_an_unparsable_distribution_fails_closed(self):
        # `resource"aws_cloudfront_distribution"` is not valid HCL, but a guard
        # must not answer "fine" to something it could not read.
        findings = viewer_certificate_findings(REAL.replace(" ", ""))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])
        self.assertIn("does not pass what it cannot read", findings[0])

    def test_a_document_that_never_declares_the_type_is_not_a_finding(self):
        self.assertEqual(viewer_certificate_findings('variable "x" {}\n'), [])

    def test_a_file_that_only_references_a_distribution_is_out_of_scope(self):
        # modules/security/outputs.tf reads attributes off the distribution. It
        # declares none, so it must not be dragged into the fail-closed branch
        # — an earlier draft of this guard failed on exactly that file.
        text = (
            'output "cloudfront_domain_name" {\n'
            "  value = one(aws_cloudfront_distribution.platform[*].domain_name)\n}\n"
        )
        self.assertEqual(viewer_certificate_findings(text), [])

    def test_the_type_named_only_in_a_comment_is_not_a_finding(self):
        self.assertEqual(
            viewer_certificate_findings("# aws_cloudfront_distribution is elsewhere\n"),
            [],
        )

    def test_a_commented_out_policy_is_not_read_as_set(self):
        text = REAL.replace(
            "    minimum_protocol_version", "    # minimum_protocol_version"
        )
        findings = viewer_certificate_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("is not set", findings[0])

    def test_a_missing_viewer_certificate_block_is_a_finding(self):
        text = 'resource "aws_cloudfront_distribution" "platform" {\n  enabled = true\n}\n'
        findings = viewer_certificate_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("0 `viewer_certificate` blocks", findings[0])

    def test_a_flat_policy_outside_the_grammar_fails_loudly(self):
        findings = viewer_certificate_findings(_with('"TLSv1.2_2021"'))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    def test_a_second_variable_driving_the_certificate_is_a_finding(self):
        # The arms would agree with each other and disagree with reality.
        text = REAL.replace(
            "cloudfront_default_certificate = var.acm_certificate_arn == null",
            "cloudfront_default_certificate = var.use_default_certificate",
        )
        findings = viewer_certificate_findings(text)
        self.assertTrue(
            any("cloudfront_default_certificate" in f for f in findings), findings
        )

    def test_vip_support_method_is_a_finding(self):
        text = REAL.replace(
            'var.acm_certificate_arn != null ? "sni-only" : null',
            'var.acm_certificate_arn != null ? "vip" : null',
        )
        findings = viewer_certificate_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("vip", findings[0])

    # ─── the README statement ────────────────────────────────────────────────

    def test_a_readme_that_drops_the_exposure_sentence_is_a_finding(self):
        text = "\n".join(README_REQUIRED[1:])
        findings = readme_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("Viewer TLS floor", findings[0])

    def test_a_readme_with_every_phrase_passes(self):
        self.assertEqual(readme_findings("\n".join(README_REQUIRED)), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
