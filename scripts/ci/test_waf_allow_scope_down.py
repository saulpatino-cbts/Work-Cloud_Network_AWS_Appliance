"""Offline guard: a WAF Allow cannot be reached through a dot-segment (AWS #198).

An Allow ends rule evaluation, so the AWS managed rule groups the CloudFront
web ACL runs after it (CRS, KnownBadInputs, SQLi) never see a request it
allows. The Auth.js Allow rules scope that exemption down to `/auth/` and
`/api/auth/` with a LOWERCASE-only STARTS_WITH on `uri_path`, so before #198
`/auth/../api/x` qualified: it starts with `/auth/`, and the origin resolves it
to `/api/x`. Every managed group was skipped for an arbitrary API route.

WHAT THIS GUARD ASSERTS, for every `rule` with an `allow {}` action in every
`aws_wafv2_web_acl` and `aws_wafv2_rule_group` under `infra/terraform`:

1. SCOPED. Every branch that can satisfy the rule passes a positive
   `uri_path` test: an `and_statement` is scoped when one of its children
   is, an `or_statement` only when all of them are, and a `not_statement`
   never is. So an Allow with no path test, or one that ORs the auth prefix
   with a header match, is refused: either skips the managed groups on any
   path the client picks (review of #201).
2. HARDENED. Its top-level `and_statement` carries, as direct children, two
   `not_statement`s, each around a byte match CONTAINS on `uri_path` whose
   first text transformation is URL_DECODE: one for ".." and one for "%" (the
   exclusion this repository uses). The alternative the issue named is also
   accepted here: every positive path test applies URL_DECODE,
   NORMALIZE_PATH_WIN, LOWERCASE in that priority order.
3. MODELLED. The rule's statement tree is evaluated against BYPASS_URIS and
   LEGITIMATE_URIS with the documented transformations (the same model as
   `test_portal_token_log_protection.py`). A condition on any other field
   (query argument, header, cookie, label) is assumed to take whichever value
   lets the request through, because the client controls it. No BYPASS URI may
   reach the Allow, and an Auth.js rule must still allow every LEGITIMATE URI.
   BYPASS_URIS include a double-encoded dot (`%252e`), which one URL_DECODE
   leaves as `%2e`, and the reverse case `/api/x/..%2f..%2fauth/signin`, which
   URL_DECODE + NORMALIZE_PATH_WIN resolve to `/auth/signin`. So the model
   accepts the shape in main.tf (exclude ".." and "%" after one decode) and
   refuses normalisation alone, whatever check 2 allows.
4. READABLE. Every path test is literal and uses only modelled
   transformations, and anything the model cannot read is a finding, not a
   pass. That covers any other statement type that inspects `uri_path`, such
   as `size_constraint_statement` or `regex_pattern_set_reference_statement`,
   and an action the model cannot see: a `dynamic "action"`, an
   `action { dynamic "allow" {...} }`, and a `dynamic "rule"` that holds
   either one or a literal `allow {}`. Any `dynamic` block in an Allow rule's
   statement tree (a `dynamic "statement"` inside an or_statement, say) is
   refused too: the branch it generates is invisible to the model.

What this guard does NOT prove: how the origin resolves a path, which
CloudFront forwards unchanged (#198 infers, and does not test, that the web
tier resolves `..`), or the web ACL's real WCU total (only the WAF
CheckCapacity API can give that). The transformation model approximates
AWS's documentation, read 2026-12-21:
  https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html
  https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html
  https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-not.html
"""

import functools
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_portal_token_log_protection as portal  # noqa: E402
import tf_source  # noqa: E402

SECURITY_MAIN = "modules/security/main.tf"

#: Each would reach an API route at an origin that resolves `..`, or decodes
#: deeper than WAF does. None may be allowed.
BYPASS_URIS = (
    "/auth/../api/x",
    "/auth/%2e%2e/api",
    "/AUTH/..%2fapi",
    "\\auth\\..\\api",
    "/auth/..\\api/x",
    "/auth/.%2e/api/x",
    "/auth/%2E%2E/api/x",
    "/auth/%252e%252e/api/x",
    "/auth/%u002e%u002e/api/x",
    "/api/auth/../../api/x",
    "/api/auth/x/..%5c..%5c..%5capi/x",
    "/auth/..;/api/x",
    "/api/x/..%2f..%2fauth/signin",
    "/auth/%252E%252E/api/x",
    "/api/private",
)

#: The Auth.js routes the Allow rules exist for. Each must still be allowed.
LEGITIMATE_URIS = (
    "/auth/signin",
    "/auth/callback/microsoft-entra-id",
    "/api/auth/callback/microsoft-entra-id",
    "/api/auth/session",
    "/api/auth/csrf",
)

AUTH_PREFIXES = ("/auth/", "/api/auth/")
NORMALISED = ("URL_DECODE", "NORMALIZE_PATH_WIN", "LOWERCASE")

WAF_CONTAINERS = re.compile(
    r'(?m)^[ \t]*resource[ \t]+"(?P<first>aws_wafv2_(?:web_acl|rule_group))"[ \t]+"(?P<second>[^"]+)"[ \t]*\{'
)
DYNAMIC_RULE = re.compile(r'(?m)^[ \t]*dynamic[ \t]+"rule"[ \t]*\{')
DYNAMIC_ACTION = re.compile(r'(?m)^[ \t]*dynamic[ \t]+"action"[ \t]*\{')
DYNAMIC_ALLOW = re.compile(r'(?m)^[ \t]*dynamic[ \t]+"allow"[ \t]*\{')
DYNAMIC_ANY = re.compile(r'(?m)^[ \t]*dynamic[ \t]+"(?P<label>[^"]*)"[ \t]*\{')
ANY_ALLOW = re.compile(r'(?m)^[ \t]*(?:allow|dynamic[ \t]+"(?:allow|action)")[ \t]*\{')
URI_PATH = re.compile(r"(?m)^[ \t]*uri_path[ \t]*\{")
CHILD_HEAD = re.compile(r"(?m)^[ \t]*(?P<name>[a-z_]+)[ \t]*\{")
nested = portal.nested


def children(body, name):
    """Bodies of the blocks named `name` directly inside `body`."""
    heads = {m.start() for m in nested(name).finditer(portal.top_level(body))}
    return [b for m, b in tf_source.blocks(body, nested(name)) if m.start() in heads]


def _literal(body, name):
    """(decoded string, reason) for `name = "..."` at the top of `body`."""
    raw = portal.attribute(body, name)
    quoted = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', raw or "")
    if not quoted:
        return None, f"{name} is not a string literal ({raw!r})"
    return portal.hcl_string(quoted.group(1))


def _path_node(kind, body, errors):
    fields = children(body, "field_to_match")
    if len(fields) != 1 or not children(fields[0], "uri_path"):
        return ("other",)
    if kind == "byte":
        needle, reason = _literal(body, "search_string")
        constraint = portal.string_value(body, "positional_constraint")
    else:
        needle, reason = _literal(body, "regex_string")
        constraint = "REGEX"
    if needle is None:
        errors.append(f"a uri_path {kind} match: {reason}; the model cannot read it.")
        return ("error",)
    if constraint not in ("CONTAINS", "STARTS_WITH", "EXACTLY", "ENDS_WITH", "REGEX"):
        errors.append(f"a uri_path byte match has positional_constraint {constraint!r}, which is not modelled.")
        return ("error",)
    pairs = []
    for item in children(body, "text_transformation"):
        priority = portal.attribute(item, "priority")
        transformation = portal.string_value(item, "type")
        if priority is None or not priority.isdigit() or transformation is None:
            errors.append(
                f"a uri_path match on {needle!r} has a non-literal text_transformation "
                f"(priority={priority!r}, type={transformation!r})."
            )
            return ("error",)
        pairs.append((int(priority), transformation))
    if len({p for p, _ in pairs}) != len(pairs):
        errors.append(f"a uri_path match on {needle!r} repeats a text_transformation priority.")
        return ("error",)
    types = tuple(t for _, t in sorted(pairs) if t != "NONE")
    unknown = [t for t in types if t not in portal.TRANSFORMATIONS]
    if unknown:
        errors.append(f"a uri_path match on {needle!r} uses {unknown}, which the model does not know.")
        return ("error",)
    return ("path", kind, needle, constraint, types)


def parse_statement(body, errors):
    """The tree of the one statement directly inside `body` (a `statement`)."""
    heads = [m.group("name") for m in CHILD_HEAD.finditer(portal.top_level(body))]
    if len(heads) != 1:
        errors.append(f"a statement holds {heads}, not exactly one statement type.")
        return ("error",)
    name = heads[0]
    inner = children(body, name)[0]
    if name in ("and_statement", "or_statement"):
        kids = [parse_statement(b, errors) for b in children(inner, "statement")]
        return (name[:-10], tuple(kids))
    if name == "not_statement":
        kids = children(inner, "statement")
        if len(kids) != 1:
            errors.append("a not_statement must hold exactly one statement.")
            return ("error",)
        return ("not", parse_statement(kids[0], errors))
    if name == "byte_match_statement":
        return _path_node("byte", inner, errors)
    if name == "regex_match_statement":
        return _path_node("regex", inner, errors)
    if URI_PATH.search(inner):
        errors.append(
            f"a {name} inspects uri_path, which the model does not evaluate; it is refused "
            "rather than treated as a client-controlled condition."
        )
        return ("error",)
    return ("other",)


@functools.lru_cache(maxsize=None)
def parse_rule(rule):
    """(tree, errors, is_allow) for one `rule` body. Cached: the self-tests
    re-read the same rules many times."""
    errors = []
    actions = children(rule, "action")
    is_allow = bool(actions) and bool(children(actions[0], "allow"))
    if DYNAMIC_ACTION.search(portal.top_level(rule)) or any(
        DYNAMIC_ALLOW.search(portal.top_level(a)) for a in actions
    ):
        is_allow = True
        errors.append(
            'its action is generated by a dynamic block ("action" or "allow"); the model '
            "cannot tell whether it allows, so it is refused."
        )
    statements = children(rule, "statement")
    generated = [m.group("label") for m in DYNAMIC_ANY.finditer(portal.top_level(rule))]
    generated = [label for label in generated if label not in ("action",)]
    for statement in statements:
        generated += [m.group("label") for m in DYNAMIC_ANY.finditer(statement)]
    if generated:
        errors.append(
            f"its statement tree holds dynamic block(s) {sorted(set(generated))}; a generated "
            "branch is invisible to the model (it could OR in a header match), so it is refused."
        )
        return ("error",), tuple(errors), is_allow
    if len(statements) != 1:
        errors.append("the rule must hold exactly one statement.")
        return ("error",), tuple(errors), is_allow
    return parse_statement(statements[0], errors), tuple(errors), is_allow


def _transform(value, types):
    for transformation in types:
        value = portal.TRANSFORMATIONS[transformation](value)
    return value


def matches(node, uri, positive=True):
    """Whether the statement matches `uri`. A condition the model does not
    inspect takes the value that helps the client: True where it counts
    positively, False under an odd number of NOTs."""
    kind = node[0]
    if kind == "and":
        return all(matches(k, uri, positive) for k in node[1])
    if kind == "or":
        return any(matches(k, uri, positive) for k in node[1])
    if kind == "not":
        return not matches(node[1], uri, not positive)
    if kind != "path":
        return positive
    _, _, needle, constraint, types = node
    value = _transform(uri, types)
    if constraint == "CONTAINS":
        return needle in value
    if constraint == "STARTS_WITH":
        return value.startswith(needle)
    if constraint == "ENDS_WITH":
        return value.endswith(needle)
    if constraint == "EXACTLY":
        return value == needle
    try:
        return re.search(needle, value) is not None
    except re.error:
        return positive


def path_nodes(node, negated=False):
    """(path node, negated) for every path test in the tree."""
    if node[0] in ("and", "or"):
        for kid in node[1]:
            yield from path_nodes(kid, negated)
    elif node[0] == "not":
        yield from path_nodes(node[1], not negated)
    elif node[0] == "path":
        yield node, negated


def scoped(node):
    """True when the node can only match if a positive path test holds."""
    if node[0] == "path":
        return True
    if node[0] == "and":
        return any(scoped(k) for k in node[1])
    if node[0] == "or":
        return bool(node[1]) and all(scoped(k) for k in node[1])
    return False


def _is_exclusion(node, wanted):
    if node[0] != "not" or node[1][0] != "path":
        return False
    _, _, needle, constraint, types = node[1]
    return needle == wanted and constraint == "CONTAINS" and types[:1] == ("URL_DECODE",)


def rule_findings(where, rule):
    tree, errors, is_allow = parse_rule(rule)
    if not is_allow:
        return []
    name = portal.string_value(rule, "name") or "?"
    where = f"{where}: Allow rule {name!r}"
    findings = [f"{where}: {e}" for e in errors]
    positives = [n for n, negated in path_nodes(tree) if not negated]
    if not positives:
        findings.append(
            f"{where} has no uri_path scope-down; it skips every managed rule group on every path."
        )
        return findings
    if not scoped(tree):
        findings.append(
            f"{where}: some branch of its statement can match without a positive uri_path "
            "test (an OR with a header, cookie or query condition); that branch allows any "
            "path the client picks."
        )
    kids = tree[1] if tree[0] == "and" else ()
    missing = [w for w in ("..", "%") if not any(_is_exclusion(k, w) for k in kids)]
    normalised = all(n[4][:3] == NORMALISED for n in positives)
    if missing and not normalised:
        findings.append(
            f"{where}: its path scope-down is not ANDed with NOT (uri_path, URL_DECODE, "
            f"CONTAINS {missing}) and not normalised with {list(NORMALISED)}; "
            "`/auth/../api/x` or `/auth/%252e%252e/api/x` would skip the managed rule groups "
            "(AWS #198)."
        )
    allowed = [uri for uri in BYPASS_URIS if matches(tree, uri)]
    if allowed:
        findings.append(
            f"{where} allows {allowed}; each resolves outside the Auth.js paths at the origin "
            "and would skip CRS, KnownBadInputs and SQLi (AWS #198)."
        )
    if any(n[2] in AUTH_PREFIXES for n in positives):
        refused = [uri for uri in LEGITIMATE_URIS if not matches(tree, uri)]
        if refused:
            findings.append(f"{where} no longer allows the Auth.js routes {refused}.")
    return findings


def all_findings(files):
    findings = []
    containers = 0
    for path, text in files.items():
        for match, body in portal.blocks(text, WAF_CONTAINERS):
            containers += 1
            where = f"{path}: {match.group('first')}.{match.group('second')}"
            for _, dynamic in tf_source.blocks(body, DYNAMIC_RULE):
                if ANY_ALLOW.search(dynamic):
                    findings.append(
                        f'{where}: a dynamic "rule" carries an allow action, or an action generated '
                        "by a dynamic block; this guard cannot model its scope-down, so it is refused."
                    )
            for rule in children(body, "rule"):
                findings.extend(rule_findings(where, rule))
    if not containers:
        findings.append("no aws_wafv2_web_acl or aws_wafv2_rule_group found under infra/terraform.")
    return findings


class WafAllowScopeDownTests(unittest.TestCase):
    def test_no_allow_rule_is_reachable_through_a_dot_segment(self):
        findings = all_findings(portal.sources())
        self.assertEqual(findings, [], "\n" + "\n".join(findings))


def _exclusion(needle, transformation="URL_DECODE"):
    return (
        "        statement {\n"
        "          not_statement {\n"
        "            statement {\n"
        "              byte_match_statement {\n"
        f'                search_string         = "{needle}"\n'
        '                positional_constraint = "CONTAINS"\n'
        "                field_to_match {\n"
        "                  uri_path {}\n"
        "                }\n"
        "                text_transformation {\n"
        "                  priority = 0\n"
        f'                  type     = "{transformation}"\n'
        "                }\n"
        "              }\n"
        "            }\n"
        "          }\n"
        "        }\n"
    )


DOTS = _exclusion("..")
PERCENT = _exclusion("%")


class SelfTests(unittest.TestCase):
    """The guard must fail on the shapes it exists to catch."""

    def setUp(self):
        self.files = portal.sources()

    def mutated(self, old, new, count=1):
        files = dict(self.files)
        text = files[SECURITY_MAIN]
        self.assertGreaterEqual(text.count(old), count, "mutation anchor missing")
        files[SECURITY_MAIN] = text.replace(old, new, count)
        return all_findings(files)

    def test_the_tree_carries_both_exclusions_on_every_auth_rule(self):
        self.assertEqual(self.files[SECURITY_MAIN].count(DOTS + PERCENT), 3)

    def test_dropping_the_dot_exclusion_is_caught(self):
        findings = self.mutated(DOTS, "")
        self.assertTrue(any("CONTAINS ['..']" in f for f in findings), findings)
        self.assertTrue(any("'/auth/../api/x'" in f for f in findings), findings)

    def test_dropping_the_percent_exclusion_lets_a_double_encoded_dot_through(self):
        findings = self.mutated(PERCENT, "")
        self.assertTrue(any("'/auth/%252e%252e/api/x'" in f for f in findings), findings)
        self.assertTrue(any("CONTAINS ['%']" in f for f in findings), findings)

    def test_swapping_the_percent_exclusion_for_encoding_checks_is_caught(self):
        findings = self.mutated(PERCENT, _exclusion("%2e") + _exclusion("%u"), count=3)
        self.assertTrue(any("CONTAINS ['%']" in f for f in findings), findings)
        self.assertTrue(any("'/auth/%252E%252E/api/x'" in f for f in findings), findings)

    def test_an_ored_header_branch_is_caught(self):
        header = (
            "            statement {\n"
            "              size_constraint_statement {\n"
            '                comparison_operator = "GT"\n'
            "                size                = 0\n"
            "                field_to_match {\n"
            "                  single_header {\n"
            '                    name = "x-anything"\n'
            "                  }\n"
            "                }\n"
            "                text_transformation {\n"
            "                  priority = 0\n"
            '                  type     = "NONE"\n'
            "                }\n"
            "              }\n"
            "            }\n"
        )
        anchor = (
            "          or_statement {\n"
            "            statement {\n"
            "              byte_match_statement {\n"
            '                search_string         = "/auth/"\n'
        )
        findings = self.mutated(anchor, anchor.replace("          or_statement {\n", "          or_statement {\n" + header, 1))
        self.assertTrue(any("without a positive uri_path test" in f for f in findings), findings)
        self.assertTrue(any(" allows [" in f and "'/api/private'" in f for f in findings), findings)

    def test_unmodelled_statements_on_uri_path_are_refused(self):
        replacements = (
            ('comparison_operator   = "GT"', "size                  = 0", "size_constraint_statement"),
            ('arn                   = "x"', "", "regex_pattern_set_reference_statement"),
        )
        for first, second, statement in replacements:
            with self.subTest(statement=statement):
                new = (
                    DOTS.replace("byte_match_statement", statement)
                    .replace('search_string         = ".."', first)
                    .replace('positional_constraint = "CONTAINS"', second)
                )
                findings = self.mutated(DOTS, new)
                self.assertTrue(
                    any(f"a {statement} inspects uri_path" in f for f in findings), findings
                )

    def test_a_generated_or_branch_is_refused(self):
        anchor = (
            "          or_statement {\n"
            "            statement {\n"
            "              byte_match_statement {\n"
            '                search_string         = "/auth/"\n'
        )
        branch = (
            "          or_statement {\n"
            '            dynamic "statement" {\n'
            "              for_each = [1]\n"
            "              content {\n"
            "                size_constraint_statement {\n"
            '                  comparison_operator = "GT"\n'
            "                  size                = 0\n"
            "                  field_to_match {\n"
            "                    single_header {\n"
            '                      name = "x-anything"\n'
            "                    }\n"
            "                  }\n"
            "                  text_transformation {\n"
            "                    priority = 0\n"
            '                    type     = "NONE"\n'
            "                  }\n"
            "                }\n"
            "              }\n"
            "            }\n"
        )
        findings = self.mutated(anchor, anchor.replace("          or_statement {\n", branch, 1))
        self.assertTrue(any("dynamic block(s) ['statement']" in f for f in findings), findings)

    def test_any_dynamic_block_in_the_statement_tree_is_refused(self):
        for label in ("text_transformation", "field_to_match"):
            with self.subTest(label=label):
                new = DOTS.replace(
                    "                text_transformation {\n",
                    f'                dynamic "{label}" {{\n                  for_each = []\n                  content {{}}\n                }}\n'
                    "                text_transformation {\n",
                    1,
                )
                self.assertNotEqual(new, DOTS)
                findings = self.mutated(DOTS, new)
                self.assertTrue(any(f"dynamic block(s) ['{label}']" in f for f in findings), findings)

    def test_a_dynamic_action_is_refused(self):
        allow = "    action {\n      allow {}\n    }\n"
        shapes = (
            '    dynamic "action" {\n      for_each = [1]\n      content {\n        allow {}\n      }\n    }\n',
            '    action {\n      dynamic "allow" {\n        for_each = [1]\n        content {}\n      }\n    }\n',
        )
        for shape in shapes:
            with self.subTest(shape=shape):
                findings = self.mutated(allow, shape)
                self.assertTrue(any("generated by a dynamic block" in f for f in findings), findings)

    def test_a_dynamic_rule_with_a_dynamic_allow_is_refused(self):
        files = dict(self.files)
        files["modules/security/extra.tf"] = (
            'resource "aws_wafv2_web_acl" "x" {\n'
            '  dynamic "rule" {\n'
            "    for_each = []\n"
            "    content {\n"
            "      action {\n"
            '        dynamic "allow" {\n'
            "          for_each = [1]\n"
            "          content {}\n"
            "        }\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        findings = all_findings(files)
        self.assertTrue(any('dynamic "rule"' in f for f in findings), findings)

    def test_an_undecoded_dot_exclusion_is_caught(self):
        findings = self.mutated(DOTS, _exclusion("..", "LOWERCASE"))
        self.assertTrue(any("'/auth/%2e%2e/api'" in f for f in findings), findings)

    def test_dropping_both_exclusions_from_every_rule_is_caught(self):
        findings = self.mutated(DOTS + PERCENT, "", count=3)
        allowed = [f for f in findings if " allows [" in f and "'/auth/../api/x'" in f]
        self.assertEqual(len(allowed), 3, findings)

    def test_an_exclusion_that_is_not_negated_breaks_the_auth_routes(self):
        findings = self.mutated(
            DOTS, DOTS.replace("not_statement", "or_statement")
        )
        self.assertTrue(any("no longer allows the Auth.js routes" in f for f in findings), findings)

    def test_normalisation_alone_allows_the_reverse_case(self):
        prefix = (
            '                positional_constraint = "STARTS_WITH"\n'
            "                field_to_match {\n"
            "                  uri_path {}\n"
            "                }\n"
            "                text_transformation {\n"
            "                  priority = 0\n"
            '                  type     = "LOWERCASE"\n'
            "                }\n"
        )
        normalised = (
            '                positional_constraint = "STARTS_WITH"\n'
            "                field_to_match {\n"
            "                  uri_path {}\n"
            "                }\n"
            "                text_transformation {\n"
            "                  priority = 0\n"
            '                  type     = "URL_DECODE"\n'
            "                }\n"
            "                text_transformation {\n"
            "                  priority = 1\n"
            '                  type     = "NORMALIZE_PATH_WIN"\n'
            "                }\n"
            "                text_transformation {\n"
            "                  priority = 2\n"
            '                  type     = "LOWERCASE"\n'
            "                }\n"
        )
        files = dict(self.files)
        text = files[SECURITY_MAIN].replace(DOTS + PERCENT, "")
        self.assertEqual(text.count(prefix), 6)
        files[SECURITY_MAIN] = text.replace(prefix, normalised)
        findings = all_findings(files)
        self.assertFalse(any("not ANDed" in f for f in findings), findings)
        self.assertTrue(any("'/api/x/..%2f..%2fauth/signin'" in f for f in findings), findings)
        self.assertFalse(any("'/auth/../api/x'" in f for f in findings), findings)

    def test_an_unmodelled_transformation_is_refused(self):
        findings = self.mutated(DOTS, _exclusion("..", "HTML_ENTITY_DECODE"))
        self.assertTrue(any("does not know" in f for f in findings), findings)

    def test_a_non_literal_search_string_is_refused(self):
        findings = self.mutated(DOTS, DOTS.replace('".."', "var.dots"))
        self.assertTrue(any("not a string literal" in f for f in findings), findings)

    def test_an_unscoped_allow_is_caught(self):
        files = dict(self.files)
        files["modules/security/extra.tf"] = (
            'resource "aws_wafv2_rule_group" "x" {\n'
            "  rule {\n"
            '    name     = "allow-everything"\n'
            "    priority = 1\n"
            "    action {\n      allow {}\n    }\n"
            "    statement {\n"
            "      size_constraint_statement {\n"
            '        comparison_operator = "GT"\n'
            "        size                = 0\n"
            "        field_to_match {\n"
            "          single_header {\n"
            '            name = "x"\n'
            "          }\n"
            "        }\n"
            "      }\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        findings = all_findings(files)
        self.assertTrue(any("no uri_path scope-down" in f for f in findings), findings)

    def test_a_dynamic_allow_rule_is_refused(self):
        files = dict(self.files)
        files["modules/security/extra.tf"] = (
            'resource "aws_wafv2_web_acl" "x" {\n'
            '  dynamic "rule" {\n'
            "    for_each = []\n"
            "    content {\n"
            "      action {\n        allow {}\n      }\n"
            "    }\n"
            "  }\n"
            "}\n"
        )
        findings = all_findings(files)
        self.assertTrue(any('dynamic "rule"' in f for f in findings), findings)

    def test_the_model_treats_client_controlled_fields_adversarially(self):
        path = ("path", "byte", "/auth/", "STARTS_WITH", ("LOWERCASE",))
        self.assertTrue(matches(("and", (path, ("other",))), "/auth/x"))
        self.assertTrue(matches(("and", (path, ("not", ("other",)))), "/auth/x"))
        self.assertFalse(matches(("and", (path, ("other",))), "/api/x"))

    def test_the_issue_paths_are_in_the_model(self):
        for uri in ("/auth/../api/x", "/auth/%2e%2e/api", "/AUTH/..%2fapi", "\\auth\\..\\api"):
            self.assertIn(uri, BYPASS_URIS)


if __name__ == "__main__":
    unittest.main()
