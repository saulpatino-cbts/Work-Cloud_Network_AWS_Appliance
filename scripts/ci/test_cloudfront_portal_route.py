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
`aws_cloudfront_distribution` and every `aws_lb_*`/`aws_alb_*` listener and
listener rule under `infra/terraform`. Patterns are judged against the whole
family of portal paths (`/api/portal/<token>` and `.../d/<name>`), not a
sample: a pattern whose literal prefix leaves room for a portal path counts as
capturing, so `*.png` and `/api/portal/a*` do, and `/_next/*` does not. That
over-approximates on purpose.

1. CDN. Every `ordered_cache_behavior` that can capture a portal path, in
   order, until one captures them all (`<prefix of /api/portal/>*`), and then
   `default_cache_behavior` unless such a behaviour shielded it, must:
     a. use a cache policy that resolves to the AWS-managed CachingDisabled ID,
        and carry no legacy `forwarded_values` or `*_ttl` cache settings;
     b. target an origin (compared by resolved ID) whose `domain_name` is the
        ALB;
     c. allow GET;
     d. attach no response-headers policy that overrides or removes
        `Cache-Control`, and no CloudFront Function or Lambda@Edge, which this
        text reader cannot prove leave the no-store answer and the path alone.
   CloudFront path patterns are case-sensitive, `*` and `?` are the only
   wildcards, and a leading `/` is optional.
2. ALB. No listener rule that can capture a portal path, and no forwarding
   listener default action, does anything but forward to the web target group
   — a forward elsewhere, a `fixed-response`, a `redirect` or an
   `authenticate-*` step are all findings. A rule with no `path_pattern`
   condition counts as capturing even when a host or header condition scopes
   it, because this reader cannot prove that scope excludes the portal. And at
   least one rule or default action must forward every portal path to web; a
   rule scoped by `host_header` or `source_ip` does not count as that route,
   since it may not serve the portal's hostname.

Anything this reader cannot resolve — a `dynamic` behaviour, origin or action
block, a `path_pattern` that is not a literal, a cache-policy reference it
cannot follow — is reported as CANNOT VERIFY, never passed.

Not covered: what is deployed, listener rule priority (any capturing rule is a
finding wherever it sits), and access logs. This reads the repository, so it
says nothing about a distribution edited out of band. The
token sits in the URL path and therefore reaches CloudFront standard logs when
`enable_edge_logging` is on; the #167 decision (WAF records of portal requests
dropped by a label filter, a short separate edge-log retention, no ALB access
logs) is pinned by `test_portal_token_log_protection.py`, not by this guard.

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
#: The provider still accepts the `aws_alb_*` aliases, so both spellings count.
WEB_TARGET_GROUPS = frozenset(
    {"aws_lb_target_group.web.arn", "aws_alb_target_group.web.arn"}
)

#: Every portal URL starts here. The token is opaque and the file name is the
#: client's, so a pattern is judged against the whole family of portal paths,
#: never against a sample: `*.png` captures `/api/portal/<token>/d/x.png`, and
#: `/api/portal/a*` captures one token in sixty-four.
PORTAL_PREFIX = "/api/portal/"
#: `/api/portal/<token>` and `/api/portal/<token>/d/<name>`.
PORTAL_PATH = re.compile(r"/api/portal/[^/]+(?:/d/.+)?")


def _resource_header(kind, type_name):
    return re.compile(
        rf'(?m)^[ \t]*{kind}[ \t]+"{type_name}"[ \t]+"(?P<name>[^"]+)"[ \t]*\{{'
    )


def _nested_header(name):
    return re.compile(rf"(?m)^[ \t]*{name}[ \t]*\{{")


DISTRIBUTION = _resource_header("resource", "aws_cloudfront_distribution")
CACHE_POLICY_DATA = _resource_header("data", "aws_cloudfront_cache_policy")
HEADERS_POLICY = _resource_header("resource", "aws_cloudfront_response_headers_policy")
LISTENER = _resource_header("resource", r"aws_(?:lb|alb)_listener")
LISTENER_RULE = _resource_header("resource", r"aws_(?:lb|alb)_listener_rule")
LOCALS = re.compile(r"(?m)^[ \t]*locals[ \t]*\{")
ORIGIN = _nested_header("origin")
DEFAULT_BEHAVIOUR = _nested_header("default_cache_behavior")
ORDERED_BEHAVIOUR = _nested_header("ordered_cache_behavior")
ACTION = _nested_header("action")
DEFAULT_ACTION = _nested_header("default_action")
CONDITION = _nested_header("condition")
PATH_PATTERN = _nested_header("path_pattern")
SCOPING_CONDITION = re.compile(r"(?m)^[ \t]*(?:host_header|source_ip)[ \t]*\{")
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


def _rooted(pattern):
    return pattern if pattern.startswith("/") else "/" + pattern


def could_capture(pattern):
    """True when the pattern can match SOME portal path.

    Without a wildcard the pattern is one path, tested exactly. With one, its
    literal prefix decides: a prefix that is a prefix of `/api/portal/`, or
    that extends it, leaves room for a portal path (`*.png`, `/api/*`,
    `/api/portal/a*`, `/api/portal/*.xlsx`); any other prefix (`/_next/*`,
    `/API/*`, `/api/portals*`) cannot. Over-approximating is the safe side:
    a pattern that only looks as if it could match is reported, not passed."""
    pattern = _rooted(pattern)
    first = min((i for i, c in enumerate(pattern) if c in "*?"), default=None)
    if first is None:
        return PORTAL_PATH.fullmatch(pattern) is not None
    prefix = pattern[:first]
    return PORTAL_PREFIX.startswith(prefix) or prefix.startswith(PORTAL_PREFIX)


def covers_every_portal_path(pattern):
    """True when the pattern matches EVERY portal path: `<prefix>*` with a
    prefix of `/api/portal/` and no other wildcard (`*`, `/api/*`,
    `/api/portal/*`). Behind such a behaviour nothing later is reached."""
    pattern = _rooted(pattern)
    return (
        pattern.endswith("*")
        and "*" not in pattern[:-1]
        and "?" not in pattern
        and PORTAL_PREFIX.startswith(pattern[:-1])
    )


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


def _origin_key(expression, text):
    """An origin ID compared by value: `"alb"` and a `local.alb_origin_id`
    that resolves to `"alb"` are the same origin."""
    if expression is None:
        return None
    local = re.fullmatch(r"local\.(\w+)", expression)
    if local:
        value = string_literal(_local_value(text, local.group(1)))
        if value is not None:
            return value
    literal = string_literal(expression)
    return literal if literal is not None else expression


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
    if origins.get(_origin_key(target, text)) != WEB_ORIGIN_DOMAIN:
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
        origins = {
            _origin_key(attribute(origin, "origin_id"), text): attribute(origin, "domain_name")
            for _, origin in tf_source.blocks(body, ORIGIN)
        }
        ordered = [
            behaviour for _, behaviour in tf_source.blocks(body, ORDERED_BEHAVIOUR)
        ]
        defaults = [
            behaviour for _, behaviour in tf_source.blocks(body, DEFAULT_BEHAVIOUR)
        ]
        # CloudFront takes the first ordered behaviour that matches, so every
        # one that can match some portal path must itself be safe, until one
        # matches them all; only then is the default unreachable for them.
        reaches_default = True
        for index, behaviour in enumerate(ordered):
            pattern = string_literal(attribute(behaviour, "path_pattern"))
            if pattern is None:
                findings.append(
                    f"{name}: CANNOT VERIFY ordered_cache_behavior #{index}: its "
                    "path_pattern is not a literal, so whether it captures "
                    "portal paths is unknown."
                )
                continue
            if not could_capture(pattern):
                continue
            where = f'{name} ordered_cache_behavior "{pattern}" (portal paths)'
            findings.extend(_behaviour_findings(behaviour, text, origins, where))
            if covers_every_portal_path(pattern):
                reaches_default = False
                break
        if reaches_default:
            if len(defaults) != 1:
                findings.append(f"{name}: expected one default_cache_behavior.")
            else:
                where = f"{name} default_cache_behavior (portal paths)"
                findings.extend(_behaviour_findings(defaults[0], text, origins, where))
    return sorted(set(findings)), seen


# ─── ALB half ────────────────────────────────────────────────────────────────


def _forward_targets(action):
    """Every target group a `forward` action names, or None when it forwards
    somewhere this reader cannot name."""
    single = attribute(action, "target_group_arn")
    if single is not None:
        return [single]
    targets = []
    for _, forward in tf_source.blocks(action, _nested_header("forward")):
        for _, group in tf_source.blocks(forward, _nested_header("target_group")):
            targets.append(attribute(group, "arn"))
    return targets or None


def _off_web(actions):
    """What, in this list of actions, is not a forward to the web service.

    A `fixed-response` or `redirect` on the portal path breaks every link in
    the field at once; an `authenticate-*` step puts a sign-in in front of a
    link the client opens without one. Both are as wrong as a forward to
    another target group. An empty result means "forwards only to web"."""
    found = []
    for action in actions:
        kind = string_literal(attribute(action, "type"))
        if kind is None:
            found.append("an action whose type is not a literal")
        elif kind == "forward":
            targets = _forward_targets(action)
            if targets is None:
                found.append("a forward this reader cannot name")
            else:
                found.extend(t for t in targets if t not in WEB_TARGET_GROUPS)
        else:
            found.append(f"a {kind} action")
    if not actions:
        found.append("no action")
    return found


def listener_findings(text, label):
    """(findings, routes) for one module directory.

    `routes` counts the listener rules and default actions that forward every
    portal path to the web service and nowhere else; the tree must have one,
    or the portal is reachable through no listener at all."""
    findings = []
    routes = 0
    for match, body in tf_source.blocks(text, LISTENER):
        where = f"{label}: listener {match.group('name')}"
        if DYNAMIC.search(body):
            findings.append(f"{where}: CANNOT VERIFY: a dynamic action block.")
            continue
        actions = [action for _, action in tf_source.blocks(body, DEFAULT_ACTION)]
        kinds = [string_literal(attribute(a, "type")) for a in actions]
        if None in kinds:
            findings.append(
                f"{where}: CANNOT VERIFY: a default action whose type is not a literal."
            )
            continue
        # A 403 or a redirect default is the origin-verify design (ARCH-13);
        # only a default that forwards can carry the portal anywhere.
        if "forward" not in kinds:
            continue
        elsewhere = _off_web(actions)
        if elsewhere:
            findings.append(
                f"{where}: the default action sends portal paths to "
                f"{elsewhere}, not only the web target group."
            )
        else:
            routes += 1
    for match, body in tf_source.blocks(text, LISTENER_RULE):
        where = f"{label}: listener rule {match.group('name')}"
        if DYNAMIC.search(body):
            findings.append(f"{where}: CANNOT VERIFY: a dynamic action or condition.")
            continue
        elsewhere = _off_web([action for _, action in tf_source.blocks(body, ACTION)])
        patterns = []
        unreadable = False
        for _, condition in tf_source.blocks(body, CONDITION):
            for _, path_pattern in tf_source.blocks(condition, PATH_PATTERN):
                values = string_list(attribute(path_pattern, "values"))
                if values is None:
                    unreadable = True
                else:
                    patterns.extend(values)
        if not elsewhere:
            # A rule scoped to a host or a client address may not serve the
            # portal's hostname at all, so it does not count as the route.
            # A header condition does: that is the origin-verify secret.
            scoped = any(
                SCOPING_CONDITION.search(condition)
                for _, condition in tf_source.blocks(body, CONDITION)
            )
            if not unreadable and not scoped and (
                not patterns or any(covers_every_portal_path(p) for p in patterns)
            ):
                routes += 1
            continue
        if unreadable:
            findings.append(
                f"{where}: CANNOT VERIFY: it sends requests to {elsewhere} on a "
                "path_pattern that is not a literal list."
            )
        elif not patterns:
            # Deliberately red even when a host or header condition scopes it:
            # this reader cannot prove that scope excludes the portal's host.
            findings.append(
                f"{where}: sends requests to {elsewhere} with no path_pattern "
                "condition, so it can capture portal paths."
            )
        else:
            captured = [p for p in patterns if could_capture(p)]
            if captured:
                findings.append(
                    f"{where}: path_pattern {captured[0]!r} can match portal "
                    f"paths and sends them to {elsewhere}, not the web tier."
                )
    return sorted(set(findings)), routes


def tree_findings(terraform_dir=TERRAFORM_DIR):
    findings = []
    distributions = 0
    routes = 0
    for label, text in sorted(directories(terraform_dir).items()):
        cdn, seen = distribution_findings(text, label)
        findings.extend(cdn)
        distributions += seen
        alb, found = listener_findings(text, label)
        findings.extend(alb)
        routes += found
    if not routes:
        findings.append(
            "no listener rule or default action forwards every portal path to "
            "the web target group, so the portal route reaches no web task."
        )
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

    def test_a_pattern_matching_only_some_portal_paths_is_red(self):
        # Review of #167: these passed while only two sample paths were
        # tested. `*.png` caches `/api/portal/<token>/d/diagram.png`, and
        # `/api/portal/a*` caches one token in sixty-four.
        for pattern in ("*.png", "*.js", "/api/portal/a*", "/api/portal/*.xlsx", "/api/portal/?*"):
            with self.subTest(pattern=pattern):
                block = _ordered(pattern, policy='"658327ea-f89d-4fab-a63d-7e88639e58f6"')
                self.assertTrue(
                    any("not CachingDisabled" in f for f in self.findings(self.insert(block)))
                )

    def test_a_safe_partial_behaviour_does_not_hide_a_cached_default(self):
        # An uncached `/api/portal/a*` covers only some tokens: the rest still
        # reach the default, which must therefore be checked too.
        block = _ordered(
            "/api/portal/a*",
            policy="data.aws_cloudfront_cache_policy.caching_disabled[0].id",
        )
        text = self.insert(block).replace(
            DEFAULT_POLICY,
            "    cache_policy_id          = aws_cloudfront_cache_policy.cached.id\n",
        )
        self.assertTrue(any("default_cache_behavior" in f for f in self.findings(text)))

    def test_a_safe_covering_behaviour_shields_the_default(self):
        block = _ordered(
            "/api/portal/*",
            policy="data.aws_cloudfront_cache_policy.caching_disabled[0].id",
        )
        text = self.insert(block).replace(
            DEFAULT_POLICY,
            "    cache_policy_id          = aws_cloudfront_cache_policy.cached.id\n",
        )
        self.assertEqual(self.findings(text), [])

    def test_a_cached_static_behaviour_is_green(self):
        # The benign control: caching elsewhere is not this guard's business.
        for pattern in ("/_next/static/*", "/API/*", "/api/portals", "/api/portals*", "/favicon.ico"):
            with self.subTest(pattern=pattern):
                self.assertEqual(self.findings(self.insert(_ordered(pattern))), [])

    def test_an_origin_id_is_compared_by_value(self):
        # `"alb"` is what local.alb_origin_id resolves to: the same origin.
        block = _ordered(
            "/api/portal/*",
            policy="data.aws_cloudfront_cache_policy.caching_disabled[0].id",
            origin='"alb"',
        )
        self.assertEqual(_origin_key("local.alb_origin_id", self.text), "alb")
        self.assertEqual(self.findings(self.insert(block)), [])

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
    'resource "{kind}" "split" {\n'
    "  listener_arn = aws_lb_listener.https[0].arn\n"
    "  priority     = 5\n"
    "  action {\n"
    "{action}"
    "  }\n"
    "{condition}"
    "}\n"
)
API = "aws_lb_target_group.api.arn"
WEB = "aws_lb_target_group.web.arn"


def _rule(target=None, values=None, kind="aws_lb_listener_rule", action=None):
    condition = ""
    if values is not None:
        condition = (
            "  condition {\n    path_pattern {\n"
            f"      values = {values}\n    }}\n  }}\n"
        )
    if action is None:
        action = f'    type             = "forward"\n    target_group_arn = {target}\n'
    return (
        RULE.replace("{kind}", kind)
        .replace("{action}", action)
        .replace("{condition}", condition)
    )


FIXED_RESPONSE = (
    '    type = "fixed-response"\n'
    "    fixed_response {\n"
    '      content_type = "text/plain"\n'
    '      status_code  = "503"\n'
    "    }\n"
)


class AlbMutationTests(unittest.TestCase):
    def setUp(self):
        self.text = _module_text(COMPUTE)
        self.assertEqual(listener_findings(self.text, "compute"), ([], 1))

    def findings(self, extra, text=None):
        return listener_findings((text or self.text) + "\n" + extra, "compute")[0]

    def test_an_api_split_that_captures_the_portal_is_red(self):
        for values in ('["/api/*"]', '["/health", "/api/portal/*"]', '["/*"]', '["*.png"]'):
            with self.subTest(values=values):
                self.assertNotEqual(self.findings(_rule(API, values)), [])

    def test_a_rule_elsewhere_with_no_path_condition_is_red(self):
        self.assertNotEqual(self.findings(_rule(API)), [])

    def test_the_alb_alias_spelling_is_read(self):
        self.assertNotEqual(self.findings(_rule(API, '["/api/*"]', kind="aws_alb_listener_rule")), [])

    def test_a_fixed_response_or_sign_in_on_the_portal_is_red(self):
        authenticate = (
            '    type = "authenticate-oidc"\n'
            "  }\n  action {\n"
            f'    type             = "forward"\n    target_group_arn = {WEB}\n'
        )
        for label, action in (("fixed-response", FIXED_RESPONSE), ("authenticate", authenticate)):
            with self.subTest(action=label):
                found = self.findings(_rule(values='["/api/*"]', action=action))
                self.assertNotEqual(found, [])

    def test_a_split_that_misses_the_portal_is_green(self):
        for values in ('["/healthz-api"]', '["/API/portal/*"]', '["/api/portals*"]'):
            with self.subTest(values=values):
                self.assertEqual(self.findings(_rule(API, values)), [])
        self.assertEqual(self.findings(_rule(values='["/maintenance"]', action=FIXED_RESPONSE)), [])

    def test_another_rule_to_the_web_tier_is_green(self):
        self.assertEqual(self.findings(_rule(WEB, '["/*"]')), [])

    def test_an_unreadable_path_list_cannot_be_verified(self):
        found = self.findings(_rule(API, "var.paths"))
        self.assertTrue(any("CANNOT VERIFY" in f for f in found))

    def test_removing_the_only_web_route_is_red(self):
        rule = 'resource "aws_lb_listener_rule" "origin_verify" {'
        self.assertEqual(self.text.count(rule), 1)
        renamed = self.text.replace(
            "    target_group_arn = aws_lb_target_group.web.arn\n  }\n\n  condition",
            "    target_group_arn = aws_lb_target_group.api.arn\n  }\n\n  condition",
            1,
        )
        self.assertNotEqual(renamed, self.text, "mutation anchor missing in modules/compute")
        self.assertEqual(listener_findings(renamed, "compute")[1], 0)

    def test_a_host_scoped_web_rule_does_not_count_as_the_route(self):
        scoped = (
            'resource "aws_lb_listener_rule" "other_host" {\n'
            "  listener_arn = aws_lb_listener.https[0].arn\n"
            "  action {\n"
            f'    type             = "forward"\n    target_group_arn = {WEB}\n'
            "  }\n"
            "  condition {\n    host_header {\n"
            '      values = ["status.example.invalid"]\n    }\n  }\n'
            "}\n"
        )
        renamed = self.text.replace(
            "    target_group_arn = aws_lb_target_group.web.arn\n  }\n\n  condition",
            "    target_group_arn = aws_lb_target_group.api.arn\n  }\n\n  condition",
            1,
        )
        self.assertEqual(listener_findings(renamed + "\n" + scoped, "compute")[1], 0)

    def test_a_default_action_with_a_computed_type_cannot_be_verified(self):
        listener = (
            'resource "aws_lb_listener" "extra" {\n'
            "  load_balancer_arn = aws_lb.this.arn\n"
            "  default_action {\n"
            "    type             = var.default_type\n"
            f"    target_group_arn = {API}\n"
            "  }\n"
            "}\n"
        )
        self.assertTrue(any("CANNOT VERIFY" in f for f in self.findings(listener)))


class PatternFamilyTests(unittest.TestCase):
    def test_could_capture(self):
        for pattern in ("*", "/*", "/api/*", "api/*", "*.png", "/api/portal/a*",
                        "/api/portal/*.xlsx", "/api/p*", "/api/portal/tok", "/api/portal/tok/d/x.pdf"):
            with self.subTest(pattern=pattern):
                self.assertTrue(could_capture(pattern))
        for pattern in ("/API/*", "/_next/static/*", "/api/portals*", "/api/portal",
                        "/api/portal/", "/api/portals", "/favicon.ico", "/api/portal/t/e"):
            with self.subTest(pattern=pattern):
                self.assertFalse(could_capture(pattern))

    def test_covers_every_portal_path(self):
        for pattern in ("*", "/*", "/api/*", "api/*", "/api/portal/*", "/api/por*"):
            with self.subTest(pattern=pattern):
                self.assertTrue(covers_every_portal_path(pattern))
        for pattern in ("*.png", "/api/portal/a*", "/api/portal/?*", "/api/*/x", "/api/portal"):
            with self.subTest(pattern=pattern):
                self.assertFalse(covers_every_portal_path(pattern))


if __name__ == "__main__":
    unittest.main()
