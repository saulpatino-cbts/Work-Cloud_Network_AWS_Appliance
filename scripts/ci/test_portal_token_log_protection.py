"""Offline guard: the client portal token stays out of edge access logs (AWS #167).

Core #260 put the 30-day client portal link in the URL PATH:
`GET /api/portal/<token>` and `GET /api/portal/<token>/d/<name>`, where
`<token>` is an HMAC-signed bearer token. Anyone who reads a log line holding
it has read-only portal access until the token expires or is revoked (the web
tier checks revocation on every exchange). `test_cloudfront_portal_route.py`
pins the ROUTE; this guard pins what keeps the token out of the LOGS.

WHAT THIS GUARD ASSERTS, against every `.tf` file under `infra/terraform`:

1. WAF RULE. Every `aws_wafv2_web_acl` carries a rule that
     a. has `priority = 0`, strictly below every other literal rule priority
        and every `priority` in the security module's `waf_managed_rules`, so
        it is evaluated before any Allow or Block can terminate evaluation;
     b. has a `count {}` action, so it changes no allow/block outcome;
     c. carries `rule_label { name = local.portal_token_path_label }`;
     d. joins, in one `or_statement` (no `and_statement`/`not_statement`),
        two matches of `uri_path` whose text transformations, taken in
        PRIORITY order, are exactly
          byte_match CONTAINS "/api/portal/":
            URL_DECODE, NORMALIZE_PATH_WIN, LOWERCASE   (decoded, normalised)
          regex_match PORTAL_REGEX (HCL escapes decoded):
            URL_DECODE, LOWERCASE                       (decoded, NOT normalised)
        with distinct literal priorities. The regex branch is needed because
        NORMALIZE_PATH removes back-references, so
        `/api/portal/<token>/%2e%2e/%2e%2e/health` normalises to `/api/health`
        (review of #186), and a CONTAINS on the unnormalised path misses a
        noncanonical prefix such as `/api//portal/` or `/api/./portal/`
        (review of #195). The regex asks only for a segment `api` followed
        later by a segment `portal`, with `/` or `\\` as separators;
        normalisation only removes segments, so any path that resolves to
        /api/portal/... contains that shape. NORMALIZE_PATH_WIN (not
        NORMALIZE_PATH) folds backslashes in the normalised branch;
     e. labels every URI in PORTAL_URIS when the configured branches are run
        through a small offline model of the transformations (and Python's
        `re` for the regex), and labels none of OTHER_URIS. The model is an
        approximation of the documented behaviour, not AWS's implementation;
        it exists so that a reordered priority or a dropped branch fails on a
        concrete URI;
     f. has `sampled_requests_enabled = false`.
2. WAF LOGGING FILTER. Every `aws_wafv2_web_acl_logging_configuration` has
   `resource_arn = aws_wafv2_web_acl.<acl>.arn` and a static `logging_filter`
   with `default_behavior = "KEEP"` and exactly one `filter`, whose
   `behavior = "DROP"` and whose only condition is one
   `label_name_condition` (no `action_condition`), with a label name that
   is exactly
   `awswaf:${data.aws_caller_identity.<id>.account_id}:webacl:${aws_wafv2_web_acl.<acl>.name}:${local.portal_token_path_label}`
   — the fully qualified form of the label the rule adds — where `<acl>` is
   the same web ACL as in `resource_arn`, and
   `data "aws_caller_identity" "<id>"` and the web ACL `<acl>` both use
   `provider = aws.us_east_1`, and every workload root configures that alias
   with `region = "us-east-1"`. A label qualified with any other account
   matches nothing, so nothing is dropped. The configuration still redacts
   the `cookie` and `authorization` headers.
3. EDGE LOG RETENTION. The storage module's edge log bucket expires its objects
   after `var.edge_access_log_retention_days`, not `log_retention_days`, and
   its noncurrent versions after a literal `noncurrent_days` of 1 (the bucket
   is versioned, so an expired log stays readable by version ID until then);
   the variable defaults to 1..7 and is validated to at most 30 in the module;
   both workload roots declare it with a literal default of 1..7 and pass it
   to `module "storage"` by reference.
4. ALB. No `aws_lb`/`aws_alb` declares `access_logs` or `connection_logs`: an
   ALB access log records the request line, and nothing here keeps the token
   out of it. Adding ALB logs needs its own decision, recorded on #167.
5. STANDARD LOGGING V2. Every `aws_cloudwatch_log_delivery` sets
   `record_fields` to a non-empty literal list of string literals (read in
   full, across lines, HCL escapes such as `\\u0063` decoded) that names none
   of FORBIDDEN_RECORD_FIELDS: `cs-uri-stem` (the path, so the token),
   `cs-uri-query`, `cs(Referer)` (a browser can send the portal page's own
   URL) and `cs(Cookie)` (the session cookie), compared case-insensitively. A
   reference such as `local.x`, a function call, an undefined escape, or a
   list followed by more expression is refused: this guard cannot see what it
   resolves to. An omitted or empty list is refused too: AWS then delivers
   every default field, path included.
6. ACCESS LOG SOURCE. The tree declares at least one
   `aws_cloudwatch_log_delivery_source` with `log_type = "ACCESS_LOGS"` and a
   `resource_arn` on an `aws_cloudfront_distribution`; every such source uses
   `provider = aws.us_east_1` (CloudFront's v2 API is us-east-1 only), and an
   `aws_cloudwatch_log_delivery` in the same module, on the same provider and
   with the same `count` expression, names it through
   `delivery_source_name = aws_cloudwatch_log_delivery_source.<name>[0].name`
   (or without the index), so the field selection of item 5 is the one the
   distribution's logs go through.
7. NO LEGACY LOGS. No `aws_cloudfront_distribution` declares `logging_config`,
   static or dynamic: legacy standard logging has no field selection, and
   enabling v2 does not disable it. No `aws_cloudfront_realtime_log_config`
   is declared: its fields include the path, and it needs its own decision.

The label local is read from `modules/security/locals.tf` and must match the
documented label rules: characters `[0-9A-Za-z_\\-:]`, no reserved namespace.

WHAT IT DOES NOT PROVE: anything live. It does not show that WAF accepted the
filter, that a dropped record is really dropped, or the web ACL's WCU total
(no CheckCapacity call). It does not show that AWS accepts the v2 field names,
that the delivery writes to the bucket, or that an edge log line really lacks
the path. It says nothing about the web ACL's own request
samples (up to 3 hours, readable with wafv2:GetSampledRequests), the Referer
header the browser sends to the core, or the web container's own request
logging, which is the core's.

Standard library only; no Terraform, no cloud.
"""

import functools
import re
import sys
import unittest
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
SECURITY_LOCALS = "modules/security/locals.tf"
STORAGE_MAIN = "modules/storage/main.tf"
STORAGE_VARIABLES = "modules/storage/variables.tf"
WORKLOAD_ROOTS = ("environments/dev/workload", "environments/prod/workload")

PORTAL_SEARCH_STRING = "/api/portal/"
#: The regex branch's pattern, as WAF receives it (HCL escapes decoded): a
#: path segment `api` followed, anywhere later, by a path segment `portal`,
#: with `/` or `\` as separators. Non-capturing groups only (WAF supports no
#: capturing subexpressions).
PORTAL_REGEX = r"(?:^|[/\\])api(?:[/\\].*)?[/\\]portal(?:[/\\]|$)"
#: Every branch the portal rule must OR together: (statement kind,
#: transformation types in priority order). The regex branch is not
#: normalised on purpose (see the docstring).
REQUIRED_BRANCHES = (
    ("byte", ("URL_DECODE", "NORMALIZE_PATH_WIN", "LOWERCASE")),
    ("regex", ("URL_DECODE", "LOWERCASE")),
)
#: Paths that carry a portal token and must be labelled (their records dropped).
PORTAL_URIS = (
    "/api/portal/TOKEN",
    "/api/portal/TOKEN/d/report.pdf",
    "/API/Portal/TOKEN",
    "/%41pi/portal/TOKEN",
    "//api/portal/TOKEN",
    "/api%2Fportal%2FTOKEN",
    "/api//portal/TOKEN",
    "/api/./portal/TOKEN",
    "/api/x/../portal/TOKEN",
    "/api/x/%2e%2e/portal/TOKEN",
    "/api/portal/TOKEN/../../health",
    "/api/portal/TOKEN/%2e%2e/%2e%2e/health",
    "/api/portal/TOKEN/%2E%2E/%2E%2E/api/health",
    # A noncanonical prefix AND suffix back-references (review of #195):
    # neither the plain nor the normalised CONTAINS sees /api/portal/.
    "/api//portal/TOKEN/%2e%2e/%2e%2e/health",
    "/api/./portal/TOKEN/../../../health",
    "/api/x/../portal/TOKEN/%2e%2e/%2e%2e/health",
    "//api//portal//TOKEN/..//..//health",
    # Backslashes, literal and encoded (security review of #195).
    "\\api\\portal\\TOKEN",
    "/api%5cportal%5cTOKEN",
    "/api\\portal\\TOKEN\\..\\..\\health",
    "/api%5C%5Cportal/TOKEN/../../health",
)
#: Paths that carry no portal token; their records must still be logged.
OTHER_URIS = (
    "/",
    "/api/health",
    "/api/portals",
    "/api/portals/x",
    "/portal/api/x",
    "/myapi/portal/x",
    "/apix/portal/x",
    "/api/auth/callback/x",
)
LABEL_LOCAL = "local.portal_token_path_label"
EDGE_PROVIDER = "aws.us_east_1"
EDGE_REGION = "us-east-1"
RESERVED_LABEL_PARTS = frozenset(
    {"awswaf", "aws", "waf", "rulegroup", "webacl", "regexpatternset", "ipset", "managed"}
)
RETENTION_VARIABLE = "edge_access_log_retention_days"
MAX_EDGE_RETENTION_DAYS = 30
#: A noncurrent (expired) edge log version must go within this many days.
MAX_NONCURRENT_DAYS = 1


def _header(kind, type_pattern):
    return re.compile(
        rf'(?m)^[ \t]*{kind}[ \t]+"(?P<first>{type_pattern})"[ \t]+"(?P<second>[^"]+)"[ \t]*\{{'
    )


WEB_ACL = _header("resource", "aws_wafv2_web_acl")
LOGGING_CONFIGURATION = _header("resource", "aws_wafv2_web_acl_logging_configuration")
LOAD_BALANCER = _header("resource", r"aws_(?:lb|alb)")
LOG_DELIVERY = _header("resource", "aws_cloudwatch_log_delivery")
LOG_DELIVERY_SOURCE = _header("resource", "aws_cloudwatch_log_delivery_source")
DISTRIBUTION = _header("resource", "aws_cloudfront_distribution")
REALTIME_LOG_CONFIG = _header("resource", "aws_cloudfront_realtime_log_config")
#: v2 record fields that must never be delivered, lower-cased.
FORBIDDEN_RECORD_FIELDS = ("cs-uri-stem", "cs-uri-query", "cs(referer)", "cs(cookie)")
DELIVERY_SOURCE_REFERENCE = re.compile(
    r"^aws_cloudwatch_log_delivery_source\.(?P<name>[A-Za-z0-9_-]+)(?:\[0\])?\.name$"
)
LIFECYCLE = _header("resource", "aws_s3_bucket_lifecycle_configuration")
MODULE = re.compile(r'(?m)^[ \t]*module[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
VARIABLE = re.compile(r'(?m)^[ \t]*variable[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
LOCALS = re.compile(r"(?m)^[ \t]*locals[ \t]*\{")
CALLER_IDENTITY = _header("data", "aws_caller_identity")
AWS_PROVIDER = re.compile(r'(?m)^[ \t]*provider[ \t]+"aws"[ \t]*\{')
LABEL_NAME = re.compile(
    r'^"awswaf:\$\{data\.aws_caller_identity\.(?P<identity>[A-Za-z0-9_-]+)\.account_id\}'
    r":webacl:\$\{aws_wafv2_web_acl\.(?P<acl>[A-Za-z0-9_-]+)\.name\}"
    r':\$\{local\.portal_token_path_label\}"$'
)


def nested(name):
    return re.compile(rf"(?m)^[ \t]*{name}[ \t]*\{{")


@functools.lru_cache(maxsize=None)
def _blocks(text, pattern):
    return tuple(tf_source.blocks(tf_source.strip_comments(text), pattern))


def blocks(text, pattern):
    """(match, body) for every block `pattern` opens, comments stripped.

    Cached: the self-tests and the guard mutation suite re-read the same
    sources thousands of times, and the lexer is the whole runtime.
    """
    return list(_blocks(text, pattern))


def top_level(body):
    """`body` with the contents of every nested block blanked to spaces."""
    mask = tf_source.code_mask(body)
    out = list(body)
    depth = 0
    for i, character in enumerate(body):
        if not mask[i]:
            if depth:
                out[i] = " " if character != "\n" else "\n"
            continue
        if character == "{":
            depth += 1
            if depth > 1:
                out[i] = " "
            continue
        if character == "}":
            depth -= 1
            if depth >= 1:
                out[i] = " "
            continue
        if depth >= 1 and character != "\n":
            out[i] = " "
    return "".join(out)


def attribute(body, name):
    """The raw right-hand side of `name = ...` at the top level of `body`."""
    match = re.search(rf"(?m)^[ \t]*{name}[ \t]*=[ \t]*(?P<value>.+?)[ \t]*$", top_level(body))
    return match.group("value") if match else None


def string_value(body, name):
    value = attribute(body, name)
    if value is None:
        return None
    match = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', value)
    return match.group(1) if match else None


_STRING_LITERAL = re.compile(r'"((?:[^"\\]|\\.)*)"')
_HCL_ESCAPE = re.compile(r"\\(?:u(?P<u4>[0-9A-Fa-f]{4})|U(?P<u8>[0-9A-Fa-f]{8})|(?P<c>.))", re.S)
_HCL_SIMPLE_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", '"': '"', "\\": "\\"}


def hcl_string(raw):
    """The value of a quoted HCL string's contents `raw`, escapes decoded.

    Returns (value, None), or (None, reason) for a template (`${`/`%{`) or an
    escape HCL does not define. `\\u0063s-uri-stem` decodes to `cs-uri-stem`,
    so an escape cannot hide a field name from the check (review of #195).
    """
    if re.search(r"(?<![$%])[$%]\{", raw.replace("$${", "").replace("%%{", "")):
        return None, "is a template with an interpolation or directive"
    problems = []

    def decode(match):
        if match.group("u4"):
            return chr(int(match.group("u4"), 16))
        if match.group("u8"):
            code = int(match.group("u8"), 16)
            if code > 0x10FFFF:
                problems.append(match.group(0))
                return ""
            return chr(code)
        character = match.group("c")
        if character in _HCL_SIMPLE_ESCAPES:
            return _HCL_SIMPLE_ESCAPES[character]
        problems.append(match.group(0))
        return ""

    value = _HCL_ESCAPE.sub(decode, raw).replace("$${", "${").replace("%%{", "%{")
    if problems:
        return None, f"uses escapes HCL does not define: {problems}"
    return value, None


def list_literal(body, name):
    """`name = [ ... ]` at the top level of `body`, read across lines.

    Returns (strings, None) when the whole value is one list whose every
    element is a plain string literal (escapes decoded), otherwise
    (None, reason). A reference (`local.x`, `var.x`), a function call, a `for`
    expression, an interpolated string, or a list followed by more expression
    (`["date"] == ["time"] ? [...] : ["cs-uri-stem"]`) cannot be checked
    offline, so it is a reason, not a pass.
    """
    level = tf_source.strip_comments(top_level(body))
    match = re.search(rf"(?m)^[ \t]*{name}[ \t]*=[ \t]*", level)
    if not match:
        return None, "is not set"
    start = match.end()
    if level[start : start + 1] != "[":
        rest = level[start:].split("\n", 1)[0].strip()
        return None, f"is {rest!r}, not a literal list"
    mask = tf_source.code_mask(level)
    depth = 0
    end = None
    for index in range(start, len(level)):
        if not mask[index]:
            continue
        if level[index] == "[":
            depth += 1
        elif level[index] == "]":
            depth -= 1
            if depth == 0:
                end = index
                break
    if end is None:
        return None, "is an unterminated list"
    trailing = level[end + 1 :].split("\n", 1)[0].strip()
    if trailing:
        return None, f"continues past the list with {trailing!r}, so it is an expression, not a literal list"
    inner = level[start + 1 : end]
    strings = []
    position = 0
    for element in re.finditer(r'\s*(?P<item>(?:"(?:[^"\\]|\\.)*"|[^,"\s])(?:[^,"]|"(?:[^"\\]|\\.)*")*?)\s*(?:,|$)', inner):
        item = element.group("item")
        position = element.end()
        literal = _STRING_LITERAL.fullmatch(item)
        if not literal:
            return None, f"has the element {item!r}, which is not a plain string literal"
        value, reason = hcl_string(literal.group(1))
        if value is None:
            return None, f"has the element {item!r}, which {reason}"
        strings.append(value)
    if inner[position:].strip():
        return None, "could not be read as a list of string literals"
    return strings, None


# ─── an offline model of the three transformations ──────────────────────────
# Documented at https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html
# (read 2026-12-21). An approximation for checking coverage, not AWS's code.


def _url_decode(value):
    return urllib.parse.unquote(value)


def _lowercase(value):
    return "".join(c.lower() if "A" <= c <= "Z" else c for c in value)


def _normalize_path(value):
    """Remove multiple slashes, `.` segments, and `..` back-references that are
    not at the beginning of the input. Leading slashes are left as they are."""
    leading = len(value) - len(value.lstrip("/"))
    head, rest = value[:leading], value[leading:]
    out = []
    for segment in re.split(r"/+", rest):
        if segment == ".":
            continue
        if segment == ".." and out and out[-1] != "..":
            out.pop()
            continue
        out.append(segment)
    return head + "/".join(out)


def _normalize_path_win(value):
    """Backslashes to forward slashes, then NORMALIZE_PATH."""
    return _normalize_path(value.replace("\\", "/"))


TRANSFORMATIONS = {
    "URL_DECODE": _url_decode,
    "LOWERCASE": _lowercase,
    "NORMALIZE_PATH": _normalize_path,
    "NORMALIZE_PATH_WIN": _normalize_path_win,
}


def labelled(branches, uri):
    """True when any (kind, needle, constraint, transformation types) branch
    matches. kind is "byte" (needle is the search string) or "regex" (needle
    is the decoded pattern)."""
    for kind, needle, constraint, types in branches:
        if needle is None:
            continue
        value = uri
        for transformation in types:
            transform = TRANSFORMATIONS.get(transformation)
            if transform is None:
                break
            value = transform(value)
        else:
            if kind == "regex":
                try:
                    if re.search(needle, value):
                        return True
                except re.error:
                    continue
            elif constraint == "CONTAINS" and needle in value:
                return True
            elif constraint == "STARTS_WITH" and value.startswith(needle):
                return True
            elif constraint == "EXACTLY" and value == needle:
                return True
    return False


def sources():
    return tf_source.terraform_sources(TERRAFORM_DIR)


def label_value(files):
    text = files.get(SECURITY_LOCALS, "")
    for _, body in blocks(text, LOCALS):
        value = string_value(body, "portal_token_path_label")
        if value is not None:
            return value
    return None


def managed_rule_priorities(files):
    text = tf_source.strip_comments(files.get(SECURITY_LOCALS, ""))
    match = re.search(r"waf_managed_rules[ \t]*=[ \t]*\[(?P<body>.*?)\n[ \t]*\]", text, re.S)
    if not match:
        return []
    return [int(p) for p in re.findall(r"(?m)^[ \t]*priority[ \t]*=[ \t]*(\d+)", match.group("body"))]


# ─── findings ────────────────────────────────────────────────────────────────


def label_findings(files):
    label = label_value(files)
    if label is None:
        return [f"{SECURITY_LOCALS}: local portal_token_path_label is not a string literal."]
    findings = []
    if not re.fullmatch(r"[0-9A-Za-z_\-:]+", label):
        findings.append(f"portal_token_path_label {label!r} uses characters a WAF label cannot hold.")
    reserved = sorted(set(label.lower().split(":")) & RESERVED_LABEL_PARTS)
    if reserved:
        findings.append(f"portal_token_path_label {label!r} uses reserved WAF label strings {reserved}.")
    return findings


def _rule_is_portal_label(rule):
    byte = "".join(body for _, body in tf_source.blocks(rule, nested("byte_match_statement")))
    regex = "".join(body for _, body in tf_source.blocks(rule, nested("regex_match_statement")))
    return PORTAL_SEARCH_STRING in byte or "portal" in regex


def portal_rule_findings(path, body, managed_priorities):
    stripped_rules = [b for _, b in tf_source.blocks(body, nested("rule"))]
    portal = [rule for rule in stripped_rules if _rule_is_portal_label(rule)]
    if len(portal) != 1:
        return [
            f"{path}: expected exactly one rule byte-matching {PORTAL_SEARCH_STRING!r}, found "
            f"{len(portal)}. Without it no WAF log record is labelled, so the logging filter "
            "drops nothing and every portal token is logged."
        ]
    rule = portal[0]
    findings = []
    priority = attribute(rule, "priority")
    if priority != "0":
        findings.append(f"{path}: the portal label rule has priority {priority!r}, not 0.")
    others = [
        int(attribute(r, "priority"))
        for r in stripped_rules
        if r is not rule and (attribute(r, "priority") or "").isdigit()
    ] + list(managed_priorities)
    if priority and priority.isdigit() and any(int(priority) >= other for other in others):
        findings.append(
            f"{path}: another rule is evaluated at or before the portal label rule; an Allow "
            "or Block there terminates evaluation before the label is attached."
        )
    actions = [b for _, b in tf_source.blocks(rule, nested("action"))]
    if len(actions) != 1 or not nested("count").search(actions[0]) or re.search(
        r"(?m)^[ \t]*(allow|block|captcha|challenge)[ \t]*\{", actions[0]
    ):
        findings.append(f"{path}: the portal label rule's action must be exactly count {{}}.")
    labels = [b for _, b in tf_source.blocks(rule, nested("rule_label"))]
    if len(labels) != 1 or attribute(labels[0], "name") != LABEL_LOCAL:
        findings.append(f"{path}: the portal label rule must carry rule_label {{ name = {LABEL_LOCAL} }}.")
    branches = []
    statements = [("byte", b) for _, b in tf_source.blocks(rule, nested("byte_match_statement"))]
    statements += [("regex", b) for _, b in tf_source.blocks(rule, nested("regex_match_statement"))]
    for kind, match_body in statements:
        where = f"{path}: a portal rule {kind} match"
        if kind == "byte":
            needle = string_value(match_body, "search_string")
            constraint = string_value(match_body, "positional_constraint")
            if needle != PORTAL_SEARCH_STRING:
                findings.append(f"{where} must search for exactly {PORTAL_SEARCH_STRING!r}, not {needle!r}.")
            if constraint != "CONTAINS":
                findings.append(
                    f"{where} must use CONTAINS, not {constraint!r}; STARTS_WITH misses "
                    "`//api/portal/`, which NORMALIZE_PATH does not collapse at the start of the path."
                )
        else:
            constraint = "REGEX"
            raw = attribute(match_body, "regex_string") or ""
            quoted = re.fullmatch(r'"((?:[^"\\]|\\.)*)"', raw)
            needle, reason = hcl_string(quoted.group(1)) if quoted else (None, "is not a string literal")
            if needle != PORTAL_REGEX:
                findings.append(
                    f"{where}: regex_string must be exactly {PORTAL_REGEX!r} once HCL escapes are "
                    f"decoded, not {needle if needle is not None else raw!r}"
                    + (f" ({reason})" if reason else "")
                    + ". It is what labels a noncanonical prefix with back-references after it."
                )
            if needle is not None:
                try:
                    re.compile(needle)
                except re.error as error:
                    findings.append(f"{where}: regex_string does not compile ({error}).")
                    needle = None
        if not re.search(r"(?m)^[ \t]*uri_path[ \t]*\{", match_body):
            findings.append(f"{where} must match uri_path.")
        pairs = []
        for _, item in tf_source.blocks(match_body, nested("text_transformation")):
            priority = attribute(item, "priority")
            transformation = string_value(item, "type")
            if priority is None or not priority.isdigit() or transformation is None:
                findings.append(
                    f"{where} has a text_transformation whose priority or type is not a literal "
                    f"(priority={priority!r}, type={transformation!r}); the order cannot be checked."
                )
                continue
            pairs.append((int(priority), transformation))
        priorities = [priority for priority, _ in pairs]
        if len(set(priorities)) != len(priorities):
            findings.append(f"{where} repeats a text_transformation priority {sorted(priorities)}.")
        types = tuple(transformation for _, transformation in sorted(pairs))
        branches.append((kind, needle, constraint, types))
    sequences = sorted((kind, types) for kind, _, _, types in branches)
    if sequences != sorted(REQUIRED_BRANCHES):
        findings.append(
            f"{path}: the portal rule's statements apply, in priority order, {sequences}; "
            f"expected exactly {sorted(REQUIRED_BRANCHES)}. URL_DECODE must come first and "
            "LOWERCASE last, and the regex branch must not be normalised: NORMALIZE_PATH removes "
            "back-references, so /api/portal/<token>/%2e%2e/%2e%2e/health becomes /api/health "
            "and its token would be logged."
        )
    statement = "".join(b for _, b in tf_source.blocks(rule, nested("statement")))
    if len(branches) > 1 and (
        not nested("or_statement").search(statement)
        or re.search(r"(?m)^[ \t]*(?:and|not)_statement[ \t]*\{", statement)
    ):
        findings.append(
            f"{path}: the portal rule's byte matches must be joined by one or_statement, "
            "with no and_statement or not_statement; otherwise one form alone no longer labels."
        )
    else:
        unlabelled = [uri for uri in PORTAL_URIS if not labelled(branches, uri)]
        if unlabelled:
            findings.append(
                f"{path}: the portal rule would not label {unlabelled}; WAF would log those "
                "URIs with the token in them."
            )
        overmatched = [uri for uri in OTHER_URIS if labelled(branches, uri)]
        if overmatched:
            findings.append(
                f"{path}: the portal rule labels {overmatched}, which carry no portal token; "
                "their WAF records would be dropped."
            )
    visibility = "".join(b for _, b in tf_source.blocks(rule, nested("visibility_config")))
    if attribute(visibility, "sampled_requests_enabled") != "false":
        findings.append(
            f"{path}: the portal label rule must set sampled_requests_enabled = false; "
            "logging filters do not apply to samples."
        )
    return findings


def logging_filter_findings(path, name, body, acl_providers, identity_providers):
    findings = []
    if re.search(r'(?m)^[ \t]*dynamic[ \t]+"logging_filter"', body):
        findings.append(f"{path}: {name}: logging_filter must be a static block.")
    filters = [b for _, b in tf_source.blocks(body, nested("logging_filter"))]
    if len(filters) != 1:
        return findings + [
            f"{path}: {name} has no logging_filter, so WAF logs every portal request's "
            "URI, token included."
        ]
    logging_filter = filters[0]
    if string_value(logging_filter, "default_behavior") != "KEEP":
        findings.append(f"{path}: {name}: logging_filter default_behavior must stay KEEP.")
    resource = attribute(body, "resource_arn") or ""
    resource_match = re.fullmatch(r"aws_wafv2_web_acl\.(?P<acl>[A-Za-z0-9_-]+)\.arn", resource)
    if not resource_match:
        findings.append(
            f"{path}: {name}: resource_arn must be aws_wafv2_web_acl.<acl>.arn, not {resource!r}; "
            "otherwise this filter may not govern the web ACL that labels the portal path."
        )
    items = [b for _, b in tf_source.blocks(logging_filter, nested("filter"))]
    if re.search(r'(?m)^[ \t]*dynamic[ \t]+"(?:filter|condition)"', logging_filter):
        findings.append(f"{path}: {name}: the logging filter's filter and condition must be static.")
    if len(items) != 1:
        return findings + [
            f"{path}: {name}: logging_filter must hold exactly one filter (the portal DROP), "
            f"found {len(items)}; another filter can drop or keep records this guard cannot reason about."
        ]
    item = items[0]
    if string_value(item, "behavior") != "DROP":
        findings.append(f"{path}: {name}: the logging filter's only filter must have behavior = \"DROP\".")
    conditions = [b for _, b in tf_source.blocks(item, nested("condition"))]
    labels = [b for _, b in tf_source.blocks(item, nested("label_name_condition"))]
    if (
        len(conditions) != 1
        or len(labels) != 1
        or re.search(r"(?m)^[ \t]*action_condition[ \t]*\{", item)
    ):
        return findings + [
            f"{path}: {name}: the DROP filter must hold exactly one condition, a "
            "label_name_condition, and no action_condition; with MEETS_ANY another condition "
            "drops records that carry no portal token, and with MEETS_ALL it stops portal "
            "records being dropped."
        ]
    label_name = attribute(labels[0], "label_name") or ""
    match = LABEL_NAME.match(label_name)
    dropping = False
    if not match:
        findings.append(
            f"{path}: {name}: the DROP label must be exactly "
            '"awswaf:${data.aws_caller_identity.<id>.account_id}:webacl:'
            '${aws_wafv2_web_acl.<acl>.name}:${local.portal_token_path_label}", '
            f"not {label_name}. A label qualified with any other account or "
            "expression matches nothing, so nothing is dropped."
        )
    else:
        identity, acl = match.group("identity"), match.group("acl")
        if acl not in acl_providers:
            findings.append(f"{path}: {name}: the DROP label names an unknown web ACL {acl!r}.")
        elif identity not in identity_providers:
            findings.append(
                f"{path}: {name}: the DROP label's account comes from "
                f"data.aws_caller_identity.{identity}, which is not declared."
            )
        elif identity_providers[identity] != EDGE_PROVIDER or acl_providers[acl] != EDGE_PROVIDER:
            findings.append(
                f"{path}: {name}: the DROP label's account must come from the caller identity "
                f"of the web ACL's own {EDGE_PROVIDER} provider; data.aws_caller_identity."
                f"{identity} uses {identity_providers[identity]!r} and the web ACL "
                f"{acl_providers[acl]!r}."
            )
        elif resource_match and resource_match.group("acl") != acl:
            findings.append(
                f"{path}: {name}: resource_arn names web ACL {resource_match.group('acl')!r} but the "
                f"DROP label names {acl!r}; the label never appears in that ACL's logs."
            )
        else:
            dropping = True
    if not dropping:
        findings.append(
            f"{path}: {name}: no DROP filter names the fully qualified portal label "
            "awswaf:<account>:webacl:${aws_wafv2_web_acl.<acl>.name}:${local.portal_token_path_label}."
        )
    redacted = " ".join(b for _, b in tf_source.blocks(body, nested("redacted_fields")))
    for header in ("cookie", "authorization"):
        if f'"{header}"' not in redacted:
            findings.append(f"{path}: {name} no longer redacts the {header} header.")
    return findings


def retention_findings(files):
    findings = []
    lifecycle = [
        body
        for match, body in blocks(files.get(STORAGE_MAIN, ""), LIFECYCLE)
        if match.group("second") == "logs"
    ]
    expirations = [
        b for body in lifecycle for _, b in tf_source.blocks(body, nested("expiration"))
    ]
    if not expirations or any(
        attribute(b, "days") != f"var.{RETENTION_VARIABLE}" for b in expirations
    ):
        findings.append(
            f"{STORAGE_MAIN}: the edge log bucket lifecycle must expire objects after "
            f"var.{RETENTION_VARIABLE}."
        )
    noncurrent = [
        b
        for body in lifecycle
        for _, b in tf_source.blocks(body, nested("noncurrent_version_expiration"))
    ]
    noncurrent_days = [attribute(b, "noncurrent_days") for b in noncurrent]
    if not noncurrent_days or any(
        days is None or not days.isdigit() or not 1 <= int(days) <= MAX_NONCURRENT_DAYS
        for days in noncurrent_days
    ):
        findings.append(
            f"{STORAGE_MAIN}: the edge log bucket lifecycle must expire noncurrent versions with "
            f"a literal noncurrent_days of 1..{MAX_NONCURRENT_DAYS}, not {noncurrent_days}. The "
            "bucket is versioned: an expired log becomes a noncurrent version that is still "
            "readable by version ID until this runs."
        )
    variables = [
        body
        for match, body in blocks(files.get(STORAGE_VARIABLES, ""), VARIABLE)
        if match.group("second") == RETENTION_VARIABLE
    ]
    if len(variables) != 1:
        findings.append(f"{STORAGE_VARIABLES}: variable {RETENTION_VARIABLE} is not declared once.")
    else:
        default = attribute(variables[0], "default")
        if default is None or not default.isdigit() or not 1 <= int(default) <= 7:
            findings.append(f"{STORAGE_VARIABLES}: {RETENTION_VARIABLE} must default to 1..7 days.")
        validation = "".join(b for _, b in tf_source.blocks(variables[0], nested("validation")))
        if f"<= {MAX_EDGE_RETENTION_DAYS}" not in validation:
            findings.append(
                f"{STORAGE_VARIABLES}: {RETENTION_VARIABLE} must be validated to at most "
                f"{MAX_EDGE_RETENTION_DAYS} days."
            )
    for root in WORKLOAD_ROOTS:
        root_files = {k: v for k, v in files.items() if k.startswith(root + "/")}
        root_variables = [
            body
            for text in root_files.values()
            for match, body in blocks(text, VARIABLE)
            if match.group("second") == RETENTION_VARIABLE
        ]
        if len(root_variables) != 1:
            findings.append(f"{root}: variable {RETENTION_VARIABLE} is not declared once.")
        else:
            default = attribute(root_variables[0], "default")
            if default is None or not default.isdigit() or not 1 <= int(default) <= 7:
                findings.append(
                    f"{root}: {RETENTION_VARIABLE} must default to a literal 1..7 days, not "
                    f"{default!r}; a root default overrides the module's."
                )
        passed = any(
            match.group("second") == "storage"
            and attribute(body, RETENTION_VARIABLE) == f"var.{RETENTION_VARIABLE}"
            for text in root_files.values()
            for match, body in blocks(text, MODULE)
        )
        if not passed:
            findings.append(
                f"{root}: module \"storage\" must take {RETENTION_VARIABLE} = var.{RETENTION_VARIABLE}."
            )
    return findings


def alb_and_delivery_findings(files):
    findings = []
    for path, text in files.items():
        for match, body in blocks(text, LOAD_BALANCER):
            if re.search(r'(?m)^[ \t]*(?:dynamic[ \t]+")?(?:access_logs|connection_logs)"?[ \t]*\{', body):
                findings.append(
                    f"{path}: {match.group('first')}.{match.group('second')} enables ALB logs, "
                    "which record the portal token in the request path; decide on #167 first."
                )
        for match, body in blocks(text, LOG_DELIVERY):
            where = f"{path}: aws_cloudwatch_log_delivery.{match.group('second')}"
            findings.extend(record_field_findings(where, body))
    return findings


def record_field_findings(where, body):
    """Item 5: a delivery's record_fields is a non-empty literal list without
    any field that can carry the portal token or the session cookie."""
    fields, reason = list_literal(body, "record_fields")
    if fields is None:
        return [
            f"{where}: record_fields {reason}. It must be a literal list of field "
            "names without cs-uri-stem, cs-uri-query, cs(Referer) or cs(Cookie), so "
            "this guard can see the token is left out."
        ]
    if not fields:
        return [
            f"{where}: record_fields is empty; AWS then delivers every default "
            "field, cs-uri-stem included."
        ]
    return [
        f"{where}: record_fields includes {field}, which can hold the "
        "portal token or the session cookie."
        for field in fields
        if field.lower() in FORBIDDEN_RECORD_FIELDS
    ]


def edge_access_log_findings(files):
    """Items 6 and 7: the distribution's access logs go through a v2 delivery
    (and its field selection), and never through legacy or real-time logs.

    Resource names are module-local, so sources and deliveries are keyed by
    module directory as well as name."""
    findings = []
    sources = {}
    deliveries = []
    for path, text in files.items():
        findings.extend(legacy_edge_log_findings(path, text))
        sources.update(edge_access_sources(path, text))
        deliveries.extend(edge_deliveries(path, text))
    if not sources:
        findings.append(
            "no aws_cloudwatch_log_delivery_source with log_type = \"ACCESS_LOGS\" on an "
            "aws_cloudfront_distribution found under infra/terraform: CloudFront access "
            "logs must go through standard logging v2 and its field selection."
        )
    for key, source in sorted(sources.items()):
        findings.extend(edge_source_findings(key, source, deliveries))
    return findings


def _module_of(path):
    return path.rsplit("/", 1)[0] if "/" in path else ""


def _count_of(body):
    count = attribute(body, "count")
    return " ".join(count.split()) if count else None


def legacy_edge_log_findings(path, text):
    """Item 7: no legacy logging_config and no real-time log config."""
    findings = [
        f"{path}: aws_cloudfront_distribution.{match.group('second')} declares "
        "logging_config. Legacy standard logs have no field selection, so they "
        "record the portal token in cs-uri-stem; use standard logging v2."
        for match, body in blocks(text, DISTRIBUTION)
        if re.search(r'(?m)^[ \t]*(?:dynamic[ \t]+")?logging_config"?[ \t]*\{', body)
    ]
    findings.extend(
        f"{path}: aws_cloudfront_realtime_log_config.{match.group('second')} is "
        "declared; real-time log fields include the path. Decide on #167 first."
        for match, _ in blocks(text, REALTIME_LOG_CONFIG)
    )
    return findings


def edge_access_sources(path, text):
    """The ACCESS_LOGS delivery sources on a distribution, keyed by
    (module directory, name)."""
    return {
        (_module_of(path), match.group("second")): (path, _provider_of(body), _count_of(body))
        for match, body in blocks(text, LOG_DELIVERY_SOURCE)
        if string_value(body, "log_type") == "ACCESS_LOGS"
        and re.match(r"^aws_cloudfront_distribution\.", attribute(body, "resource_arn") or "")
    }


def edge_deliveries(path, text):
    """(module, referenced source name, provider, count) per delivery."""
    found = []
    for _, body in blocks(text, LOG_DELIVERY):
        reference = DELIVERY_SOURCE_REFERENCE.match(attribute(body, "delivery_source_name") or "")
        if reference:
            found.append((_module_of(path), reference.group("name"), _provider_of(body), _count_of(body)))
    return found


def edge_source_findings(key, source, deliveries):
    """Item 6: the source is in us-east-1, and a delivery in the same module
    and region, enabled by the same count, consumes it."""
    module, name = key
    path, provider, count = source
    where = f"{path}: aws_cloudwatch_log_delivery_source.{name}"
    findings = []
    if provider != EDGE_PROVIDER:
        findings.append(
            f"{where} must use provider = {EDGE_PROVIDER}; CloudFront's standard "
            f"logging v2 API is {EDGE_REGION} only."
        )
    if (module, name, EDGE_PROVIDER, count) not in deliveries:
        findings.append(
            f"{where} has no aws_cloudwatch_log_delivery in the same module on provider = "
            f"{EDGE_PROVIDER}, with the same count ({count}), whose delivery_source_name "
            "references it, so its field selection is unseen or disabled."
        )
    return findings


def edge_provider_findings(files):
    """Every workload root configures the edge alias in us-east-1."""
    findings = []
    alias = EDGE_PROVIDER.split(".", 1)[1]
    for root in WORKLOAD_ROOTS:
        regions = [
            string_value(body, "region")
            for path, text in files.items()
            if path.startswith(root + "/")
            for _, body in blocks(text, AWS_PROVIDER)
            if string_value(body, "alias") == alias
        ]
        if regions != [EDGE_REGION]:
            findings.append(
                f"{root}: provider \"aws\" alias {alias!r} must be declared once with region "
                f"{EDGE_REGION!r}, found {regions}; the WAF label's account is read through it."
            )
    return findings


def _provider_of(body):
    return attribute(body, "provider") or "aws"


def all_findings(files):
    findings = list(label_findings(files))
    managed = managed_rule_priorities(files)
    if not managed:
        findings.append(f"{SECURITY_LOCALS}: waf_managed_rules priorities could not be read.")
    acl_providers = {}
    identity_providers = {}
    for path, text in files.items():
        for match, body in blocks(text, WEB_ACL):
            acl_providers[match.group("second")] = _provider_of(body)
            findings.extend(portal_rule_findings(path, body, managed))
        for match, body in blocks(text, CALLER_IDENTITY):
            identity_providers[match.group("second")] = _provider_of(body)
    if not acl_providers:
        findings.append("no aws_wafv2_web_acl found under infra/terraform.")
    configurations = 0
    for path, text in files.items():
        for match, body in blocks(text, LOGGING_CONFIGURATION):
            configurations += 1
            findings.extend(
                logging_filter_findings(
                    path, match.group("second"), body, acl_providers, identity_providers
                )
            )
    if not configurations:
        findings.append("no aws_wafv2_web_acl_logging_configuration found under infra/terraform.")
    findings.extend(edge_provider_findings(files))
    findings.extend(retention_findings(files))
    findings.extend(alb_and_delivery_findings(files))
    findings.extend(edge_access_log_findings(files))
    return findings


class PortalTokenLogProtectionTests(unittest.TestCase):
    def test_the_tree_keeps_the_portal_token_out_of_edge_logs(self):
        findings = all_findings(sources())
        self.assertEqual(findings, [], "\n" + "\n".join(findings))


class SelfTests(unittest.TestCase):
    """The guard must fail on the shapes it exists to catch."""

    def setUp(self):
        self.files = sources()

    def mutated(self, relative, old, new):
        files = dict(self.files)
        self.assertIn(old, files[relative], "mutation anchor missing")
        files[relative] = files[relative].replace(old, new, 1)
        return all_findings(files)

    def test_dropping_the_logging_filter_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf", '      behavior    = "DROP"', '      behavior    = "KEEP"'
        )
        self.assertTrue(
            any("no DROP filter" in f or 'must have behavior = "DROP"' in f for f in findings), findings
        )

    def test_a_terminating_portal_rule_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            "    action {\n      count {}\n    }\n\n    rule_label",
            "    action {\n      block {}\n    }\n\n    rule_label",
        )
        self.assertTrue(any("exactly count" in f for f in findings), findings)

    def test_a_later_priority_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            '    name     = "portal-token-path-label"\n    priority = 0\n',
            '    name     = "portal-token-path-label"\n    priority = 5\n',
        )
        self.assertTrue(any("evaluated at or before" in f for f in findings), findings)

    def test_starts_with_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            '        positional_constraint = "CONTAINS"',
            '        positional_constraint = "STARTS_WITH"',
        )
        self.assertTrue(any("CONTAINS" in f for f in findings), findings)

    def test_long_edge_retention_is_caught(self):
        findings = self.mutated(
            STORAGE_MAIN,
            "      days = var.edge_access_log_retention_days",
            "      days = var.log_retention_days",
        )
        self.assertTrue(any("lifecycle" in f for f in findings), findings)

    def test_alb_access_logs_are_caught(self):
        findings = self.mutated(
            "modules/compute/main.tf",
            "  drop_invalid_header_fields = true\n",
            "  drop_invalid_header_fields = true\n\n  access_logs {\n    bucket  = \"x\"\n    enabled = true\n  }\n",
        )
        self.assertTrue(any("ALB logs" in f for f in findings), findings)

    def test_a_reserved_label_is_caught(self):
        findings = self.mutated(
            SECURITY_LOCALS,
            'portal_token_path_label = "cna:portal-token-path"',
            'portal_token_path_label = "aws:portal-token-path"',
        )
        self.assertTrue(any("reserved" in f for f in findings), findings)

    # ─── review of #186 ──────────────────────────────────────────────────────

    UNNORMALISED_BRANCH = (
        "            text_transformation {\n"
        "              priority = 0\n"
        '              type     = "URL_DECODE"\n'
        "            }\n"
        "            text_transformation {\n"
        "              priority = 1\n"
        '              type     = "LOWERCASE"\n'
        "            }\n"
        "          }\n"
        "        }\n"
        "        statement {\n"
    )

    def test_normalising_every_branch_loses_dot_segment_back_references(self):
        """`/api/portal/<token>/%2e%2e/%2e%2e/health` normalises to `/api/health`."""
        findings = self.mutated(
            "modules/security/main.tf",
            self.UNNORMALISED_BRANCH,
            self.UNNORMALISED_BRANCH.replace(
                '              priority = 1\n              type     = "LOWERCASE"\n',
                '              priority = 1\n              type     = "NORMALIZE_PATH"\n'
                "            }\n            text_transformation {\n"
                '              priority = 2\n              type     = "LOWERCASE"\n',
            ),
        )
        self.assertTrue(
            any("/api/portal/TOKEN/%2e%2e/%2e%2e/health" in f for f in findings), findings
        )
        self.assertTrue(any("regex branch must not be normalised" in f for f in findings), findings)

    def test_dropping_the_unnormalised_branch_is_caught(self):
        files = dict(self.files)
        text = files["modules/security/main.tf"]
        start = text.index("        statement {\n          regex_match_statement {\n")
        end = text.index("        statement {\n", start + 1)
        files["modules/security/main.tf"] = text[:start] + text[end:]
        findings = all_findings(files)
        self.assertTrue(any("%2e%2e/%2e%2e/health" in f for f in findings), findings)

    def test_a_reordered_transformation_priority_is_caught(self):
        """Presence is not enough: LOWERCASE before URL_DECODE leaves `%41pi` as `Api`."""
        findings = self.mutated(
            "modules/security/main.tf",
            self.UNNORMALISED_BRANCH,
            self.UNNORMALISED_BRANCH.replace("priority = 0\n", "priority = 9\n", 1),
        )
        self.assertTrue(any("in priority order" in f for f in findings), findings)
        reordered = [("byte", PORTAL_SEARCH_STRING, "CONTAINS", ("LOWERCASE", "URL_DECODE"))]
        self.assertFalse(labelled(reordered, "/%41pi/portal/TOKEN"))
        self.assertTrue(labelled(reordered, "/api/portal/TOKEN"))

    def test_a_repeated_priority_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            self.UNNORMALISED_BRANCH,
            self.UNNORMALISED_BRANCH.replace("priority = 1\n", "priority = 0\n", 1),
        )
        self.assertTrue(any("repeats a text_transformation priority" in f for f in findings), findings)

    def test_an_and_statement_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf", "      or_statement {\n", "      and_statement {\n"
        )
        self.assertTrue(any("one or_statement" in f for f in findings), findings)

    def test_the_model_matches_the_documented_shapes(self):
        self.assertEqual(_normalize_path("/api/portal/t/../../health"), "/api/health")
        self.assertEqual(_normalize_path("/api//portal/./t"), "/api/portal/t")
        self.assertEqual(_normalize_path("//api/portal/t"), "//api/portal/t")
        self.assertEqual(_normalize_path("../api/portal"), "../api/portal")
        self.assertEqual(_normalize_path_win("\\api\\portal\\t\\..\\x"), "/api/portal/x")
        for uri in PORTAL_URIS:
            with self.subTest(uri=uri):
                self.assertTrue(labelled(self.configured_branches(), uri))
        for uri in OTHER_URIS:
            with self.subTest(uri=uri):
                self.assertFalse(labelled(self.configured_branches(), uri))

    @staticmethod
    def configured_branches(byte_types=None, regex_types=None):
        required = dict(REQUIRED_BRANCHES)
        return [
            ("byte", PORTAL_SEARCH_STRING, "CONTAINS", byte_types or required["byte"]),
            ("regex", PORTAL_REGEX, "REGEX", regex_types or required["regex"]),
        ]

    # ─── review of #195 ──────────────────────────────────────────────────────

    def test_a_noncanonical_prefix_with_back_references_needs_the_regex(self):
        """`/api//portal/T/%2e%2e/%2e%2e/health`: the plain CONTAINS has no
        `/api/portal/`, and normalising collapses the path to `/api/health`."""
        uri = "/api//portal/TOKEN/%2e%2e/%2e%2e/health"
        previous = [
            ("byte", PORTAL_SEARCH_STRING, "CONTAINS", ("URL_DECODE", "LOWERCASE")),
            ("byte", PORTAL_SEARCH_STRING, "CONTAINS", ("URL_DECODE", "NORMALIZE_PATH", "LOWERCASE")),
        ]
        self.assertFalse(labelled(previous, uri))
        self.assertTrue(labelled(self.configured_branches(), uri))

    def test_a_changed_regex_is_caught(self):
        for new in (
            '"/api/portal/"',
            '"^/api/portal/"',
            '"(?:^|/)api(?:/.*)?/portal(?:/|$)"',
            "local.portal_regex",
        ):
            with self.subTest(new=new):
                findings = self.mutated(
                    "modules/security/main.tf",
                    '"(?:^|[/\\\\\\\\])api(?:[/\\\\\\\\].*)?[/\\\\\\\\]portal(?:[/\\\\\\\\]|$)"',
                    new,
                )
                self.assertTrue(any("regex_string must be exactly" in f for f in findings), findings)

    def test_the_regex_shape_catches_backslashes_and_no_other_prefix(self):
        self.assertTrue(re.search(PORTAL_REGEX, "\\api\\portal\\t"))
        self.assertTrue(re.search(PORTAL_REGEX, "/api//portal"))
        self.assertFalse(re.search(PORTAL_REGEX, "/myapi/portal/t"))
        self.assertFalse(re.search(PORTAL_REGEX, "/api/portals/t"))

    def test_normalize_path_instead_of_win_is_caught(self):
        """A backslash path is not folded by NORMALIZE_PATH."""
        findings = self.mutated(
            "modules/security/main.tf",
            '              type     = "NORMALIZE_PATH_WIN"\n',
            '              type     = "NORMALIZE_PATH"\n',
        )
        self.assertTrue(any("in priority order" in f for f in findings), findings)
        self.assertFalse(
            labelled(
                [("byte", PORTAL_SEARCH_STRING, "CONTAINS", ("URL_DECODE", "NORMALIZE_PATH", "LOWERCASE"))],
                "/api%5cportal%5cTOKEN",
            )
        )

    def test_hcl_escapes_in_record_fields_are_decoded(self):
        findings = self.delivery_findings('["date", "\\u0063s-uri-stem"]')
        self.assertTrue(any("includes cs-uri-stem" in f for f in findings), findings)
        findings = self.delivery_findings('["date", "\\U00000063s-uri-stem"]')
        self.assertTrue(any("includes cs-uri-stem" in f for f in findings), findings)
        findings = self.delivery_findings('["date", "\\qs-uri-stem"]')
        self.assertTrue(any("escapes HCL does not define" in f for f in findings), findings)
        self.assertEqual(hcl_string("a\\tb\\\\c\\\"d"), ("a\tb\\c\"d", None))

    def test_a_list_followed_by_more_expression_is_refused(self):
        value = '["date"] == ["time"] ? ["date"] : ["cs-uri-stem"]'
        findings = self.delivery_findings(value)
        self.assertTrue(any("continues past the list" in f for f in findings), findings)
        self.assertIsNone(list_literal(f"  x = {value}\n", "x")[0])
        self.assertEqual(list_literal('  x = ["a"] # note\n', "x"), (["a"], None))

    def test_a_long_lived_noncurrent_version_is_caught(self):
        for new in ("noncurrent_days = 30", "noncurrent_days = var.log_retention_days"):
            with self.subTest(new=new):
                findings = self.mutated(STORAGE_MAIN, "noncurrent_days = 1", new)
                self.assertTrue(any("noncurrent versions" in f for f in findings), findings)
        files = dict(self.files)
        text = files[STORAGE_MAIN]
        start = text.index("    noncurrent_version_expiration {")
        end = text.index("}\n", start) + 2
        files[STORAGE_MAIN] = text[:start] + text[end:]
        self.assertTrue(any("noncurrent versions" in f for f in all_findings(files)))

    def test_a_second_logging_filter_is_caught(self):
        text = self.files["modules/security/main.tf"]
        start = text.index("    filter {\n", text.index("logging_filter {"))
        end = text.index("\n    }\n", start) + len("\n    }\n")
        block = text[start:end]
        files = dict(self.files)
        files["modules/security/main.tf"] = text[:end] + block.replace('"DROP"', '"KEEP"') + text[end:]
        findings = all_findings(files)
        self.assertTrue(any("exactly one filter" in f for f in findings), findings)

    def test_an_action_condition_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            "        label_name_condition {",
            '        action_condition {\n          action = "ALLOW"\n        }\n'
            "        label_name_condition {",
        )
        self.assertTrue(any("no action_condition" in f for f in findings), findings)

    def test_a_wrong_resource_arn_is_caught(self):
        for new in (
            "resource_arn = var.web_acl_arn",
            "resource_arn = aws_wafv2_web_acl.other.arn",
        ):
            with self.subTest(new=new):
                files = dict(self.files)
                text = files["modules/security/main.tf"]
                pattern = r"resource_arn[ \t]*=[ \t]*aws_wafv2_web_acl\.platform\.arn"
                self.assertRegex(text, pattern)
                files["modules/security/main.tf"] = re.sub(pattern, new, text, count=1)
                findings = all_findings(files)
                self.assertTrue(any("resource_arn" in f for f in findings), findings)

    def test_a_label_qualified_with_another_account_is_caught(self):
        for replacement in (
            "awswaf:${data.aws_caller_identity.current.account_id}:webacl:",
            "awswaf:${var.account_id}:webacl:",
            "awswaf:123456789012:webacl:",
        ):
            with self.subTest(replacement=replacement):
                files = dict(self.files)
                files["modules/security/zz_identity.tf"] = 'data "aws_caller_identity" "current" {}\n'
                text = files["modules/security/main.tf"]
                anchor = "awswaf:${data.aws_caller_identity.edge.account_id}:webacl:"
                self.assertIn(anchor, text)
                files["modules/security/main.tf"] = text.replace(anchor, replacement, 1)
                findings = all_findings(files)
                self.assertTrue(
                    any("must come from the caller identity" in f or "must be exactly" in f for f in findings),
                    findings,
                )

    def test_a_caller_identity_on_another_provider_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            'data "aws_caller_identity" "edge" {\n  provider = aws.us_east_1\n',
            'data "aws_caller_identity" "edge" {\n  provider = aws\n',
        )
        self.assertTrue(any("must come from the caller identity" in f for f in findings), findings)

    def test_an_edge_alias_in_another_region_is_caught(self):
        relative = "environments/dev/workload/providers.tf"
        findings = self.mutated(
            relative,
            '  alias  = "us_east_1"\n  region = "us-east-1"',
            '  alias  = "us_east_1"\n  region = "eu-west-1"',
        )
        self.assertTrue(any("must be declared once with region" in f for f in findings), findings)

    def test_a_long_root_default_is_caught_in_each_root(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root):
                relative = f"{root}/variables.tf"
                text = self.files[relative]
                start = text.index(f'variable "{RETENTION_VARIABLE}"')
                anchor = "  default     = 7\n"
                position = text.index(anchor, start)
                files = dict(self.files)
                files[relative] = text[:position] + "  default     = 30\n" + text[position + len(anchor):]
                findings = all_findings(files)
                self.assertTrue(
                    any(f.startswith(f"{root}: {RETENTION_VARIABLE} must default") for f in findings),
                    findings,
                )

    DELIVERY = (
        'resource "aws_cloudwatch_log_delivery" "edge" {{\n'
        "  delivery_source_name     = \"edge\"\n"
        "  delivery_destination_arn = \"arn\"\n"
        "  record_fields = {fields}\n"
        "}}\n"
    )

    def delivery_findings(self, fields):
        files = dict(self.files)
        files["modules/security/zz_delivery.tf"] = self.DELIVERY.format(fields=fields)
        return [f for f in all_findings(files) if "aws_cloudwatch_log_delivery" in f]

    def test_a_multi_line_record_fields_list_is_read_in_full(self):
        good = '[\n    "date",\n    "time",\n    "sc-status",\n  ]'
        self.assertEqual(self.delivery_findings(good), [])
        bad = '[\n    "date",\n    "time",\n    "cs-uri-stem",\n    "sc-status",\n  ]'
        findings = self.delivery_findings(bad)
        self.assertTrue(any("includes cs-uri-stem" in f for f in findings), findings)

    def test_an_unresolved_record_fields_value_is_refused(self):
        for value in (
            "local.edge_fields",
            'concat(["date"], local.more)',
            '[\n    "date",\n    local.path_field,\n  ]',
            '["date", "${local.path}"]',
            '[for f in local.fields : f]',
        ):
            with self.subTest(value=value):
                findings = self.delivery_findings(value)
                self.assertTrue(any("record_fields" in f for f in findings), findings)

    def test_list_literal_reads_strings_and_reasons(self):
        self.assertEqual(
            list_literal('  x = [\n  "a",\n  "b"\n]\n', "x"), (["a", "b"], None)
        )
        self.assertEqual(list_literal("  x = []\n", "x"), ([], None))
        self.assertIsNone(list_literal("  y = 1\n", "x")[0])
        self.assertIsNone(list_literal('  x = ["a" "b"]\n', "x")[0])

    # ─── standard logging v2 (AWS #167) ──────────────────────────────────────

    def test_every_token_bearing_field_is_refused(self):
        for field in ("cs-uri-stem", "cs-uri-query", "cs(Referer)", "cs(Cookie)", "CS(REFERER)"):
            with self.subTest(field=field):
                findings = self.delivery_findings(f'["date", "{field}"]')
                self.assertTrue(any(f"includes {field}" in f for f in findings), findings)

    def test_an_empty_or_missing_field_list_is_refused(self):
        self.assertTrue(any("is empty" in f for f in self.delivery_findings("[]")), "empty")
        files = dict(self.files)
        files["modules/security/zz_delivery.tf"] = (
            'resource "aws_cloudwatch_log_delivery" "edge" {\n'
            '  delivery_source_name     = "edge"\n'
            '  delivery_destination_arn = "arn"\n'
            "}\n"
        )
        findings = all_findings(files)
        self.assertTrue(any("record_fields is not set" in f for f in findings), findings)

    def test_the_tree_selects_cs_uri_query_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            '    "cs(Host)",\n',
            '    "cs(Host)",\n    "cs-uri-query",\n',
        )
        self.assertTrue(any("includes cs-uri-query" in f for f in findings), findings)

    def test_legacy_logging_config_is_caught(self):
        for block in ("logging_config {", 'dynamic "logging_config" {'):
            with self.subTest(block=block):
                findings = self.mutated(
                    "modules/security/main.tf",
                    "  restrictions {\n    geo_restriction {",
                    f"  {block}\n    bucket = \"x\"\n  }}\n\n"
                    "  restrictions {\n    geo_restriction {",
                )
                self.assertTrue(any("declares logging_config" in f for f in findings), findings)

    def test_a_realtime_log_config_is_caught(self):
        files = dict(self.files)
        files["modules/security/zz_realtime.tf"] = (
            'resource "aws_cloudfront_realtime_log_config" "edge" {\n'
            '  name   = "x"\n'
            '  fields = ["cs-uri-stem"]\n'
            "}\n"
        )
        findings = all_findings(files)
        self.assertTrue(any("aws_cloudfront_realtime_log_config.edge" in f for f in findings), findings)

    def test_a_delivery_source_in_the_default_region_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            'resource "aws_cloudwatch_log_delivery_source" "edge_access" {\n'
            "  count    = local.edge_access_logging ? 1 : 0\n"
            "  provider = aws.us_east_1\n",
            'resource "aws_cloudwatch_log_delivery_source" "edge_access" {\n'
            "  count    = local.edge_access_logging ? 1 : 0\n"
            "  provider = aws\n",
        )
        self.assertTrue(any("must use provider = aws.us_east_1" in f for f in findings), findings)

    def test_a_source_no_delivery_reads_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            "  delivery_source_name     = aws_cloudwatch_log_delivery_source.edge_access[0].name\n",
            '  delivery_source_name     = "${var.name_prefix}-cf-access"\n',
        )
        self.assertTrue(any("whose delivery_source_name" in f for f in findings), findings)

    def test_a_disabled_delivery_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            'resource "aws_cloudwatch_log_delivery" "edge_access" {\n'
            "  count    = local.edge_access_logging ? 1 : 0\n",
            'resource "aws_cloudwatch_log_delivery" "edge_access" {\n'
            "  count    = 0\n",
        )
        self.assertTrue(any("with the same count" in f for f in findings), findings)

    def test_a_delivery_in_another_module_does_not_count(self):
        files = dict(self.files)
        files["modules/other/main.tf"] = (
            'resource "aws_cloudwatch_log_delivery_source" "edge_access" {\n'
            "  count        = local.edge_access_logging ? 1 : 0\n"
            "  provider     = aws.us_east_1\n"
            '  log_type     = "ACCESS_LOGS"\n'
            "  resource_arn = aws_cloudfront_distribution.platform[0].arn\n"
            "}\n"
        )
        findings = all_findings(files)
        self.assertTrue(
            any(f.startswith("modules/other/main.tf") and "whose delivery_source_name" in f for f in findings),
            findings,
        )

    def test_a_missing_access_log_source_is_caught(self):
        findings = self.mutated(
            "modules/security/main.tf",
            '  log_type     = "ACCESS_LOGS"\n',
            '  log_type     = "CONNECTION_LOGS"\n',
        )
        self.assertTrue(any('log_type = "ACCESS_LOGS"' in f for f in findings), findings)


if __name__ == "__main__":
    unittest.main(verbosity=2)
