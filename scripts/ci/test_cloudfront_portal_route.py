"""Offline guard: the delivery-portal route reaches the web tier, uncached (AWS #167).

Core #260 (merged as core PR #263) moved the 30-day client portal link to an
indirection in the web tier: `GET /api/portal/<token>` and
`GET /api/portal/<token>/d/<name>` validate an HMAC-signed token and answer
with a 302 to a freshly minted, 300-second presigned URL. The route sets
`Cache-Control: private, no-store` on every answer. The core's verdict for this
appliance was "no Terraform change is needed — verify the routing still holds,
and never add a CDN caching rule for `/api/portal/*`", because:

  * a CloudFront-cached 302 would hand one client another client's short-lived
    storage credential, and would keep serving it after the token is revoked;
  * a behaviour or listener rule that sends `/api/portal/*` anywhere but the
    web service breaks every portal link in the field at once.

Nothing pinned either property. This guard does, for every
`aws_cloudfront_distribution` and every ALB listener under `infra/terraform`:

1. CDN. The behaviour CloudFront would pick for each sample portal path — the
   first `ordered_cache_behavior` whose `path_pattern` matches (CloudFront path
   patterns are case-sensitive, `*` and `?` are the only wildcards, and a
   pattern written without a leading `/` is treated as if it had one), else
   `default_cache_behavior` — must:
     a. use a cache policy that resolves to the AWS-managed CachingDisabled ID,
        and carry no legacy `forwarded_values` or `*_ttl` cache settings;
     b. target an origin whose `domain_name` is the ALB;
     c. allow GET;
     d. attach no response-headers policy that overrides or removes
        `Cache-Control`, and no CloudFront Function or Lambda@Edge, which this
        text reader cannot prove leave the no-store answer and the path alone.
2. ALB. No listener rule and no listener default action forwards a portal path
   to a target group other than the web service's.

Anything this reader cannot resolve — a `dynamic` behaviour or origin block, a
`path_pattern` that is not a literal, a cache-policy reference it cannot follow
— is reported as CANNOT VERIFY, never passed.

Not covered: what is deployed. This reads the repository, so it says nothing
about a distribution edited out of band, and nothing about access logs. The
token sits in the URL path and therefore reaches CloudFront standard logs when
`enable_edge_logging` is on; redacting, shortening retention or accepting that
is a decision recorded on #167, not something this guard can make.

Standard library only; no Terraform, no cloud.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"

#: AWS-managed "CachingDisabled". The managed-policy guard
#: (test_cloudfront_managed_policies.py) pins that this ID is the published
#: one; this guard pins that the portal path is served under it.
CACHING_DISABLED_ID = "4135ea2d-6df8-44a3-9df3-4b5a84be39ad"
CACHING_DISABLED_NAME = "Managed-CachingDisabled"
WEB_ORIGIN_DOMAIN = "var.alb_dns_name"
WEB_TARGET_GROUP = "aws_lb_target_group.web.arn"

#: One sample of each portal route. The token and file names are synthetic.
PORTAL_PATHS = (
    "/api/portal/SyntheticToken0",
    "/api/portal/SyntheticToken0/d/report.pdf",
)


def _resource_header(kind, type_name):
    return re.compile(
        rf'(?m)^[ \t]*{kind}[ \t]+"{type_name}"[ \t]+"(?P<name>[^"]+)"[ \t]*\{{'
    )


def _nested_header(name):
    return re.compile(rf"(?m)^[ \t]*{name}[ \t]*\{{")


DISTRIBUTION = _resource_header("resource", "aws_cloudfront_distribution")
CACHE_POLICY_DATA = _resource_header("data", "aws_cloudfront_cache_policy")
HEADERS_POLICY = _resource_header("resource", "aws_cloudfront_response_headers_policy")
LISTENER = _resource_header("resource", "aws_lb_listener")
LISTENER_RULE = _resource_header("resource", "aws_lb_listener_rule")
LOCALS = re.compile(r"(?m)^[ \t]*locals[ \t]*\{")
ORIGIN = _nested_header("origin")
DEFAULT_BEHAVIOUR = _nested_header("default_cache_behavior")
ORDERED_BEHAVIOUR = _nested_header("ordered_cache_behavior")
CUSTOM_ORIGIN_CONFIG = _nested_header("custom_origin_config")
ACTION = _nested_header("action")
DEFAULT_ACTION = _nested_header("default_action")
CONDITION = _nested_header("condition")
PATH_PATTERN = _nested_header("path_pattern")
DYNAMIC = re.compile(
    r'(?m)^[ \t]*dynamic[ \t]+"(?P<name>origin|default_cache_behavior|'
    r'ordered_cache_behavior|action|default_action|condition)"[ \t]*\{'
)
EDGE_CODE = re.compile(
    r"(?m)^[ \t]*(?:function_association|lambda_function_association)[ \t]*\{"
)
LEGACY_CACHE_SETTINGS = re.compile(
    r"(?m)^[ \t]*(?:forwarded_values[ \t]*\{|(?:min|default|max)_ttl[ \t]*=)"
)
STRING = re.compile(r'"((?:[^"\\\n]|\\.)*)"')


# ─── reading ─────────────────────────────────────────────────────────────────


def top_level(body):
    """`body` with every nested block's contents blanked.

    An attribute is read only at the depth it belongs to, so a `origin_id`
    inside an `origin_group { member {} }` or an `arn` inside a weighted
    `forward {}` is never mistaken for the enclosing block's own."""
    mask = tf_source.code_mask(body)
    out = []
    depth = 0
    for character, is_code in zip(body, mask):
        if is_code and character == "}":
            depth -= 1
        out.append(character if depth == 0 or character == "\n" else " ")
        if is_code and character == "{":
            depth += 1
    return "".join(out)


def attribute(body, name):
    """The right-hand side of a top-level `name = ...`, or None."""
    match = re.search(
        rf"(?m)^[ \t]*{re.escape(name)}[ \t]*=[ \t]*(?P<value>.+?)[ \t]*$",
        top_level(body),
    )
    return match.group("value") if match else None


def string_literal(expression):
    """The value of a plain `"..."` literal with no interpolation, or None."""
    if expression is None:
        return None
    match = re.fullmatch(r'"((?:[^"\\$%]|\\.)*)"', expression.strip())
    return match.group(1) if match else None


def string_list(expression):
    """The values of a `["a", "b"]` literal list, or None for anything else."""
    if expression is None:
        return None
    text = expression.strip()
    if not (text.startswith("[") and text.endswith("]")):
        return None
    inner = text[1:-1].strip().rstrip(",")
    if not inner:
        return []
    values = []
    for item in inner.split(","):
        literal = string_literal(item)
        if literal is None:
            return None
        values.append(literal)
    return values


def wildcard_matches(pattern, path):
    """CloudFront and ALB path-pattern semantics: case-sensitive, `*` matches
    any run of characters including `/`, `?` matches exactly one. A pattern
    without a leading `/` matches as if it had one."""
    if not pattern.startswith("/"):
        pattern = "/" + pattern
    regex = "".join(
        ".*" if c == "*" else "." if c == "?" else re.escape(c) for c in pattern
    )
    return re.fullmatch(regex, path) is not None


def directories(terraform_dir=TERRAFORM_DIR):
    """{directory label: comment-stripped text of every `.tf` in it}.

    Terraform resolves `local.*` and `data.*` within one module directory, so
    that is the unit this guard reads."""
    grouped = {}
    for relative, text in tf_source.terraform_sources(terraform_dir).items():
        parent = relative.rsplit("/", 1)[0] if "/" in relative else "."
        grouped.setdefault(parent, []).append(tf_source.strip_comments(text))
    return {label: "\n".join(texts) for label, texts in grouped.items()}


# ─── CDN half ────────────────────────────────────────────────────────────────


def _local_value(text, name):
    for _, body in tf_source.blocks(text, LOCALS):
        value = attribute(body, name)
        if value is not None:
            return value
    return None


def resolves_to_caching_disabled(expression, text):
    """True, False, or None when the reference cannot be followed."""
    if expression is None:
        return False
    literal = string_literal(expression)
    if literal is not None:
        return literal == CACHING_DISABLED_ID
    local = re.fullmatch(r"local\.(\w+)", expression)
    if local:
        value = _local_value(text, local.group(1))
        if value is None:
            return None
        return resolves_to_caching_disabled(value, text)
    data = re.fullmatch(
        r"data\.aws_cloudfront_cache_policy\.(\w+)(?:\[[^\]]*\])?\.id", expression
    )
    if data:
        for match, body in tf_source.blocks(text, CACHE_POLICY_DATA):
            if match.group("name") != data.group(1):
                continue
            by_id = attribute(body, "id")
            if by_id is not None:
                return resolves_to_caching_disabled(by_id, text)
            return string_literal(attribute(body, "name")) == CACHING_DISABLED_NAME
        return None
    return None


def _headers_policy_findings(expression, text, where):
    reference = re.fullmatch(
        r"aws_cloudfront_response_headers_policy\.(\w+)(?:\[[^\]]*\])?\.id", expression
    )
    if not reference:
        return [
            f"{where}: CANNOT VERIFY response_headers_policy_id = {expression}; "
            "only a policy declared in this module can be checked for a "
            "Cache-Control override."
        ]
    for match, body in tf_source.blocks(text, HEADERS_POLICY):
        if match.group("name") != reference.group(1):
            continue
        findings = []
        for _, item in tf_source.blocks(body, _nested_header("items")):
            header = string_literal(attribute(item, "header")) or ""
            if header.lower() != "cache-control":
                continue
            if attribute(item, "override") == "true" or attribute(item, "value") is None:
                findings.append(
                    f"{where}: response headers policy "
                    f"{reference.group(1)} overrides or removes Cache-Control on "
                    "the portal route, so a browser or proxy may cache the "
                    "presigned-URL redirect the web tier marked no-store."
                )
        return findings
    return [
        f"{where}: CANNOT VERIFY response headers policy {reference.group(1)}: "
        "it is not declared in this module."
    ]


def _behaviour_findings(behaviour, text, origins, where):
    findings = []
    verdict = resolves_to_caching_disabled(attribute(behaviour, "cache_policy_id"), text)
    if verdict is None:
        findings.append(
            f"{where}: CANNOT VERIFY that cache_policy_id "
            f"({attribute(behaviour, 'cache_policy_id')}) is CachingDisabled."
        )
    elif not verdict:
        findings.append(
            f"{where}: the portal route is served under a cache policy that is "
            "not CachingDisabled. A cached 302 hands one client another "
            "client's presigned URL and outlives revocation (AWS #167)."
        )
    if LEGACY_CACHE_SETTINGS.search(top_level(behaviour)) or _nested_header(
        "forwarded_values"
    ).search(behaviour):
        findings.append(
            f"{where}: legacy forwarded_values/*_ttl cache settings on the portal "
            "route; caching there must come only from CachingDisabled."
        )
    target = attribute(behaviour, "target_origin_id")
    if origins.get(target) != WEB_ORIGIN_DOMAIN:
        findings.append(
            f"{where}: target_origin_id {target} is not the ALB origin "
            f"(domain_name = {WEB_ORIGIN_DOMAIN}); the portal route lives in "
            "the web tier and nowhere else."
        )
    methods = string_list(attribute(behaviour, "allowed_methods"))
    if methods is None or "GET" not in methods:
        findings.append(f"{where}: allowed_methods does not provably include GET.")
    headers_policy = attribute(behaviour, "response_headers_policy_id")
    if headers_policy is not None:
        findings.extend(_headers_policy_findings(headers_policy, text, where))
    if EDGE_CODE.search(behaviour):
        findings.append(
            f"{where}: a CloudFront Function or Lambda@Edge runs on the portal "
            "route; this guard cannot prove it preserves the path and the "
            "no-store answer. Review it, then teach this guard about it."
        )
    return findings


def distribution_findings(text, label):
    """(findings, number of distributions seen) for one module directory."""
    findings = []
    seen = 0
    for match, body in tf_source.blocks(text, DISTRIBUTION):
        seen += 1
        name = f"{label}: aws_cloudfront_distribution.{match.group('name')}"
        dynamic = DYNAMIC.search(body)
        if dynamic and dynamic.group("name") in (
            "origin",
            "default_cache_behavior",
            "ordered_cache_behavior",
        ):
            findings.append(
                f"{name}: CANNOT VERIFY the portal route: a dynamic "
                f'"{dynamic.group("name")}" block hides behaviours or origins '
                "from this reader."
            )
            continue
        origins = {}
        for _, origin in tf_source.blocks(body, ORIGIN):
            if CUSTOM_ORIGIN_CONFIG.search(origin):
                origins[attribute(origin, "origin_id")] = attribute(origin, "domain_name")
        ordered = [
            behaviour for _, behaviour in tf_source.blocks(body, ORDERED_BEHAVIOUR)
        ]
        defaults = [
            behaviour for _, behaviour in tf_source.blocks(body, DEFAULT_BEHAVIOUR)
        ]
        for path in PORTAL_PATHS:
            serving = None
            where = None
            for index, behaviour in enumerate(ordered):
                pattern = string_literal(attribute(behaviour, "path_pattern"))
                if pattern is None:
                    findings.append(
                        f"{name}: CANNOT VERIFY ordered_cache_behavior #{index}: "
                        "its path_pattern is not a literal, so whether it "
                        f"captures {path} is unknown."
                    )
                    serving = False
                    break
                if wildcard_matches(pattern, path):
                    serving = behaviour
                    where = f'{name} ordered_cache_behavior "{pattern}" for {path}'
                    break
            if serving is False:
                continue
            if serving is None:
                if len(defaults) != 1:
                    findings.append(f"{name}: expected one default_cache_behavior.")
                    continue
                serving = defaults[0]
                where = f"{name} default_cache_behavior for {path}"
            findings.extend(_behaviour_findings(serving, text, origins, where))
    return sorted(set(findings)), seen


# ─── ALB half ────────────────────────────────────────────────────────────────


def _forward_targets(action):
    """Every target group an `action`/`default_action` forwards to, or None
    when it forwards somewhere this reader cannot name."""
    if string_literal(attribute(action, "type")) != "forward":
        return []
    single = attribute(action, "target_group_arn")
    if single is not None:
        return [single]
    targets = []
    for _, forward in tf_source.blocks(action, _nested_header("forward")):
        for _, group in tf_source.blocks(forward, _nested_header("target_group")):
            targets.append(attribute(group, "arn"))
    return targets or None


def listener_findings(text, label):
    findings = []
    for match, body in tf_source.blocks(text, LISTENER):
        where = f"{label}: aws_lb_listener.{match.group('name')}"
        if DYNAMIC.search(body):
            findings.append(f"{where}: CANNOT VERIFY: a dynamic action block.")
            continue
        for _, action in tf_source.blocks(body, DEFAULT_ACTION):
            targets = _forward_targets(action)
            if targets is None or any(t != WEB_TARGET_GROUP for t in targets):
                findings.append(
                    f"{where}: the default action forwards to {targets}, not "
                    "only the web target group, so the portal route can land "
                    "outside the web tier."
                )
    for match, body in tf_source.blocks(text, LISTENER_RULE):
        where = f"{label}: aws_lb_listener_rule.{match.group('name')}"
        if DYNAMIC.search(body):
            findings.append(f"{where}: CANNOT VERIFY: a dynamic action or condition.")
            continue
        targets = []
        for _, action in tf_source.blocks(body, ACTION):
            found = _forward_targets(action)
            targets.extend(found if found is not None else [None])
        elsewhere = [t for t in targets if t != WEB_TARGET_GROUP]
        if not elsewhere:
            continue
        patterns = []
        unreadable = False
        for _, condition in tf_source.blocks(body, CONDITION):
            for _, path_pattern in tf_source.blocks(condition, PATH_PATTERN):
                values = string_list(attribute(path_pattern, "values"))
                if values is None:
                    unreadable = True
                else:
                    patterns.extend(values)
        if unreadable:
            findings.append(
                f"{where}: CANNOT VERIFY: it forwards to {elsewhere} on a "
                "path_pattern that is not a literal list."
            )
        elif not patterns:
            findings.append(
                f"{where}: forwards to {elsewhere} with no path_pattern "
                "condition, so it can capture the portal route."
            )
        else:
            captured = [
                (p, path) for p in patterns for path in PORTAL_PATHS if wildcard_matches(p, path)
            ]
            if captured:
                findings.append(
                    f"{where}: path_pattern {captured[0][0]!r} sends "
                    f"{captured[0][1]} to {elsewhere}, not the web tier."
                )
    return sorted(set(findings))


def tree_findings(terraform_dir=TERRAFORM_DIR):
    findings = []
    distributions = 0
    for label, text in sorted(directories(terraform_dir).items()):
        cdn, seen = distribution_findings(text, label)
        findings.extend(cdn)
        distributions += seen
        findings.extend(listener_findings(text, label))
    return findings, distributions


# ─── tests ───────────────────────────────────────────────────────────────────


class RealTreeTests(unittest.TestCase):
    def test_the_portal_route_reaches_the_web_tier_uncached(self):
        findings, distributions = tree_findings()
        self.assertGreaterEqual(
            distributions, 1, "no aws_cloudfront_distribution found; is the reader blind?"
        )
        self.assertEqual(findings, [], "\n".join(findings))


SECURITY = TERRAFORM_DIR / "modules" / "security"
COMPUTE = TERRAFORM_DIR / "modules" / "compute"
DEFAULT_ANCHOR = "  default_cache_behavior {\n"
DEFAULT_POLICY = (
    "    cache_policy_id          = data.aws_cloudfront_cache_policy.caching_disabled[0].id\n"
)


def _module_text(directory):
    return "\n".join(
        tf_source.strip_comments(tf_source.read(path))
        for path in tf_source.terraform_files(directory)
    )


def _ordered(pattern, policy="aws_cloudfront_cache_policy.cached.id", origin="local.alb_origin_id"):
    return (
        "  ordered_cache_behavior {\n"
        f'    path_pattern           = "{pattern}"\n'
        '    allowed_methods        = ["GET", "HEAD"]\n'
        '    cached_methods         = ["GET", "HEAD"]\n'
        f"    target_origin_id       = {origin}\n"
        '    viewer_protocol_policy = "redirect-to-https"\n'
        f"    cache_policy_id        = {policy}\n"
        "  }\n\n"
    )


class CdnMutationTests(unittest.TestCase):
    """Each case mutates the real security module text in memory."""

    def setUp(self):
        self.text = _module_text(SECURITY)
        self.assertEqual(self.text.count(DEFAULT_ANCHOR), 1)
        self.assertEqual(self.text.count(DEFAULT_POLICY), 1)
        self.assertEqual(distribution_findings(self.text, "security"), ([], 1))

    def findings(self, text):
        return distribution_findings(text, "security")[0]

    def insert(self, block):
        return self.text.replace(DEFAULT_ANCHOR, block + DEFAULT_ANCHOR)

    def test_a_cached_default_behaviour_is_red(self):
        text = self.text.replace(
            DEFAULT_POLICY,
            "    cache_policy_id          = aws_cloudfront_cache_policy.cached.id\n",
        )
        self.assertTrue(any("not CachingDisabled" in f or "CANNOT VERIFY" in f for f in self.findings(text)))

    def test_the_caching_optimized_managed_id_is_red(self):
        text = self.text.replace(
            DEFAULT_POLICY,
            '    cache_policy_id          = "658327ea-f89d-4fab-a63d-7e88639e58f6"\n',
        )
        self.assertTrue(any("not CachingDisabled" in f for f in self.findings(text)))

    def test_a_cached_api_behaviour_is_red(self):
        for pattern in ("/api/*", "/api/portal/*", "api/portal/*", "/api/portal/*/d/*", "*"):
            with self.subTest(pattern=pattern):
                self.assertNotEqual(self.findings(self.insert(_ordered(pattern))), [])

    def test_a_cached_static_behaviour_is_green(self):
        # The benign control: caching elsewhere is not this guard's business.
        for pattern in ("/_next/static/*", "/API/*", "/api/portals"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self.findings(self.insert(_ordered(pattern))), [])

    def test_an_uncached_portal_behaviour_on_the_web_origin_is_green(self):
        block = _ordered(
            "/api/portal/*",
            policy="data.aws_cloudfront_cache_policy.caching_disabled[0].id",
        )
        self.assertEqual(self.findings(self.insert(block)), [])

    def test_a_portal_behaviour_on_another_origin_is_red(self):
        block = _ordered(
            "/api/portal/*",
            policy="data.aws_cloudfront_cache_policy.caching_disabled[0].id",
            origin='"artifacts-s3"',
        )
        self.assertTrue(any("not the ALB origin" in f for f in self.findings(self.insert(block))))

    def test_a_dynamic_or_unreadable_behaviour_cannot_be_verified(self):
        dynamic = '  dynamic "ordered_cache_behavior" {\n    for_each = []\n    content {}\n  }\n\n'
        self.assertTrue(any("CANNOT VERIFY" in f for f in self.findings(self.insert(dynamic))))
        unreadable = _ordered("x").replace('"/x"', "var.pattern").replace('"x"', "var.pattern")
        self.assertTrue(any("CANNOT VERIFY" in f for f in self.findings(self.insert(unreadable))))

    def test_legacy_ttls_are_red(self):
        text = self.text.replace(DEFAULT_POLICY, DEFAULT_POLICY + "    default_ttl = 86400\n")
        self.assertTrue(any("legacy" in f for f in self.findings(text)))

    def test_edge_code_on_the_portal_route_is_red(self):
        text = self.text.replace(
            DEFAULT_POLICY,
            DEFAULT_POLICY
            + "    function_association {\n      event_type   = \"viewer-request\"\n"
            "      function_arn = aws_cloudfront_function.rewrite.arn\n    }\n",
        )
        self.assertTrue(any("CloudFront Function" in f for f in self.findings(text)))

    def _headers_policy(self, override):
        policy = (
            'resource "aws_cloudfront_response_headers_policy" "portal" {\n'
            '  name = "portal"\n'
            "  custom_headers_config {\n"
            "    items {\n"
            f'      header   = "{"Cache-Control" if override else "X-Portal"}"\n'
            f"      override = {'true' if override else 'false'}\n"
            '      value    = "public, max-age=3600"\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
        return policy + self.text.replace(
            DEFAULT_POLICY,
            DEFAULT_POLICY
            + "    response_headers_policy_id = aws_cloudfront_response_headers_policy.portal.id\n",
        )

    def test_a_headers_policy_overriding_cache_control_is_red(self):
        self.assertTrue(any("Cache-Control" in f for f in self.findings(self._headers_policy(True))))

    def test_a_headers_policy_leaving_cache_control_alone_is_green(self):
        self.assertEqual(self.findings(self._headers_policy(False)), [])


RULE = (
    'resource "aws_lb_listener_rule" "split" {\n'
    "  listener_arn = aws_lb_listener.https[0].arn\n"
    "  priority     = 5\n"
    "  action {\n"
    '    type             = "forward"\n'
    "    target_group_arn = {target}\n"
    "  }\n"
    "{condition}"
    "}\n"
)


def _rule(target, values=None):
    condition = ""
    if values is not None:
        condition = (
            "  condition {\n    path_pattern {\n"
            f"      values = {values}\n    }}\n  }}\n"
        )
    return RULE.replace("{target}", target).replace("{condition}", condition)


class AlbMutationTests(unittest.TestCase):
    def setUp(self):
        self.text = _module_text(COMPUTE)
        self.assertEqual(listener_findings(self.text, "compute"), [])

    def findings(self, extra):
        return listener_findings(self.text + "\n" + extra, "compute")

    def test_an_api_split_that_captures_the_portal_is_red(self):
        for values in ('["/api/*"]', '["/health", "/api/portal/*"]', '["/*"]'):
            with self.subTest(values=values):
                self.assertNotEqual(self.findings(_rule("aws_lb_target_group.api.arn", values)), [])

    def test_a_rule_elsewhere_with_no_path_condition_is_red(self):
        self.assertNotEqual(self.findings(_rule("aws_lb_target_group.api.arn")), [])

    def test_a_split_that_misses_the_portal_is_green(self):
        for values in ('["/healthz-api"]', '["/API/portal/*"]'):
            with self.subTest(values=values):
                self.assertEqual(self.findings(_rule("aws_lb_target_group.api.arn", values)), [])

    def test_another_rule_to_the_web_tier_is_green(self):
        self.assertEqual(self.findings(_rule(WEB_TARGET_GROUP, '["/*"]')), [])

    def test_an_unreadable_path_list_cannot_be_verified(self):
        found = self.findings(_rule("aws_lb_target_group.api.arn", "var.paths"))
        self.assertTrue(any("CANNOT VERIFY" in f for f in found))


class WildcardTests(unittest.TestCase):
    def test_cloudfront_and_alb_wildcard_semantics(self):
        self.assertTrue(wildcard_matches("/api/*", "/api/portal/t/d/x.pdf"))
        self.assertTrue(wildcard_matches("api/*", "/api/portal/t"))
        self.assertTrue(wildcard_matches("/api/portal/Synthetic?oken/*", "/api/portal/SyntheticToken/d"))
        self.assertTrue(wildcard_matches("*", "/api/portal/t"))
        self.assertFalse(wildcard_matches("/API/*", "/api/portal/t"))
        self.assertFalse(wildcard_matches("/api/portal", "/api/portal/t"))
        self.assertFalse(wildcard_matches("/api/[p]ortal/*", "/api/portal/t"))


if __name__ == "__main__":
    unittest.main()
