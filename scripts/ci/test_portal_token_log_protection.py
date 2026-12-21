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
     d. byte-matches `uri_path` with `CONTAINS "/api/portal/"`, after
        `URL_DECODE`, `NORMALIZE_PATH` and `LOWERCASE`;
     e. has `sampled_requests_enabled = false`.
2. WAF LOGGING FILTER. Every `aws_wafv2_web_acl_logging_configuration` has a
   static `logging_filter` with `default_behavior = "KEEP"` and a
   `filter` whose `behavior = "DROP"` and whose `label_name_condition`
   names `awswaf:<account>:webacl:${aws_wafv2_web_acl.<acl>.name}:` followed by
   `${local.portal_token_path_label}` — the fully qualified form of the label
   the rule adds. It still redacts the `cookie` and `authorization` headers.
3. EDGE LOG RETENTION. The storage module's edge log bucket expires its objects
   after `var.edge_access_log_retention_days`, not `log_retention_days`; that
   variable defaults to 7 and is validated to at most 30; both workload roots
   declare it and pass it to `module "storage"` by reference.
4. ALB. No `aws_lb`/`aws_alb` declares `access_logs` or `connection_logs`: an
   ALB access log records the request line, and nothing here keeps the token
   out of it. Adding ALB logs needs its own decision, recorded on #167.
5. STANDARD LOGGING V2. Any `aws_cloudwatch_log_delivery` sets
   `record_fields` and that list does not name `cs-uri-stem`.

The label local is read from `modules/security/locals.tf` and must match the
documented label rules: characters `[0-9A-Za-z_\\-:]`, no reserved namespace.

WHAT IT DOES NOT PROVE: anything live. It does not show that WAF accepted the
filter, that a dropped record is really dropped, or the web ACL's WCU total
(no CheckCapacity call). It says nothing about the web ACL's own request
samples (up to 3 hours, readable with wafv2:GetSampledRequests), the Referer
header of the request that follows the redirect, or the web container's own request
logging, which is the core's.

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
SECURITY_LOCALS = "modules/security/locals.tf"
STORAGE_MAIN = "modules/storage/main.tf"
STORAGE_VARIABLES = "modules/storage/variables.tf"
WORKLOAD_ROOTS = ("environments/dev/workload", "environments/prod/workload")

PORTAL_SEARCH_STRING = "/api/portal/"
REQUIRED_TRANSFORMATIONS = ("URL_DECODE", "NORMALIZE_PATH", "LOWERCASE")
LABEL_LOCAL = "local.portal_token_path_label"
RESERVED_LABEL_PARTS = frozenset(
    {"awswaf", "aws", "waf", "rulegroup", "webacl", "regexpatternset", "ipset", "managed"}
)
RETENTION_VARIABLE = "edge_access_log_retention_days"
MAX_EDGE_RETENTION_DAYS = 30


def _header(kind, type_pattern):
    return re.compile(
        rf'(?m)^[ \t]*{kind}[ \t]+"(?P<first>{type_pattern})"[ \t]+"(?P<second>[^"]+)"[ \t]*\{{'
    )


WEB_ACL = _header("resource", "aws_wafv2_web_acl")
LOGGING_CONFIGURATION = _header("resource", "aws_wafv2_web_acl_logging_configuration")
LOAD_BALANCER = _header("resource", r"aws_(?:lb|alb)")
LOG_DELIVERY = _header("resource", "aws_cloudwatch_log_delivery")
LIFECYCLE = _header("resource", "aws_s3_bucket_lifecycle_configuration")
MODULE = re.compile(r'(?m)^[ \t]*module[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
VARIABLE = re.compile(r'(?m)^[ \t]*variable[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
LOCALS = re.compile(r"(?m)^[ \t]*locals[ \t]*\{")


def nested(name):
    return re.compile(rf"(?m)^[ \t]*{name}[ \t]*\{{")


def blocks(text, pattern):
    """(match, body) for every block `pattern` opens, comments stripped."""
    return list(tf_source.blocks(tf_source.strip_comments(text), pattern))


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
    statement = "".join(body for _, body in tf_source.blocks(rule, nested("byte_match_statement")))
    return PORTAL_SEARCH_STRING in statement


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
    byte_match = "".join(b for _, b in tf_source.blocks(rule, nested("byte_match_statement")))
    if string_value(byte_match, "search_string") != PORTAL_SEARCH_STRING:
        findings.append(f"{path}: the portal rule must search for exactly {PORTAL_SEARCH_STRING!r}.")
    if string_value(byte_match, "positional_constraint") != "CONTAINS":
        findings.append(
            f"{path}: the portal rule must use CONTAINS; STARTS_WITH misses `//api/portal/`, "
            "which NORMALIZE_PATH does not collapse at the start of the path."
        )
    if not re.search(r"(?m)^[ \t]*uri_path[ \t]*\{", byte_match):
        findings.append(f"{path}: the portal rule must match uri_path.")
    transformations = [
        string_value(b, "type") for _, b in tf_source.blocks(byte_match, nested("text_transformation"))
    ]
    missing = [t for t in REQUIRED_TRANSFORMATIONS if t not in transformations]
    if missing:
        findings.append(f"{path}: the portal rule lacks text transformations {missing}.")
    visibility = "".join(b for _, b in tf_source.blocks(rule, nested("visibility_config")))
    if attribute(visibility, "sampled_requests_enabled") != "false":
        findings.append(
            f"{path}: the portal label rule must set sampled_requests_enabled = false; "
            "logging filters do not apply to samples."
        )
    return findings


def logging_filter_findings(path, name, body, acl_names):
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
    qualified = re.compile(
        r'^"awswaf:\$\{[^}]+\}:webacl:\$\{aws_wafv2_web_acl\.(?P<acl>[A-Za-z0-9_-]+)\.name\}:'
        r"\$\{local\.portal_token_path_label\}\"$"
    )
    dropping = False
    for _, item in tf_source.blocks(logging_filter, nested("filter")):
        if string_value(item, "behavior") != "DROP":
            continue
        for _, condition in tf_source.blocks(item, nested("label_name_condition")):
            match = qualified.match(attribute(condition, "label_name") or "")
            if match and match.group("acl") in acl_names:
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
        declared = any(
            match.group("second") == RETENTION_VARIABLE
            for text in root_files.values()
            for match, _ in blocks(text, VARIABLE)
        )
        if not declared:
            findings.append(f"{root}: variable {RETENTION_VARIABLE} is not declared.")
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
            fields = attribute(body, "record_fields")
            if fields is None or "cs-uri-stem" in fields:
                findings.append(
                    f"{path}: aws_cloudwatch_log_delivery.{match.group('second')} must set "
                    "record_fields without cs-uri-stem."
                )
    return findings


def all_findings(files):
    findings = list(label_findings(files))
    managed = managed_rule_priorities(files)
    if not managed:
        findings.append(f"{SECURITY_LOCALS}: waf_managed_rules priorities could not be read.")
    acl_names = set()
    for path, text in files.items():
        for match, body in blocks(text, WEB_ACL):
            acl_names.add(match.group("second"))
            findings.extend(portal_rule_findings(path, body, managed))
    if not acl_names:
        findings.append("no aws_wafv2_web_acl found under infra/terraform.")
    configurations = 0
    for path, text in files.items():
        for match, body in blocks(text, LOGGING_CONFIGURATION):
            configurations += 1
            findings.extend(logging_filter_findings(path, match.group("second"), body, acl_names))
    if not configurations:
        findings.append("no aws_wafv2_web_acl_logging_configuration found under infra/terraform.")
    findings.extend(retention_findings(files))
    findings.extend(alb_and_delivery_findings(files))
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
        self.assertTrue(any("no DROP filter" in f for f in findings), findings)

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
