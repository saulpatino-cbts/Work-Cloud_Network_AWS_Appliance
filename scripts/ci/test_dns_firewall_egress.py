"""The app tier's name-based egress goes through a DNS Firewall allowlist (AWS #59).

REVIEW.md R-006: the ECS tasks reach the internet through the NAT gateway with
an allow-all security-group egress rule, so nothing narrowed where a
compromised task, or a BYO AI key pasted into the AI Engine page, could talk
to. The decision (2026-12-21) is Route 53 Resolver DNS Firewall in both
platform roots, not AWS Network Firewall: no routing change, cents a month
instead of an hourly per-AZ endpoint charge, proportionate for a
customer-cloned non-production deployment.

This guard pins the decision:

1. dns_firewall.tf is byte-identical in the dev and prod platform roots, and
   both declare the same `dns_firewall_mode` (default "alert", one of
   off/alert/block) and `dns_firewall_additional_domains`.
2. The rule group is an ALLOW rule for the derived allowlist ahead of a
   catch-all "*" rule whose action is BLOCK only in block mode, ALERT
   otherwise; the VPC fails closed only in block mode.
3. The allowlist carries the hosts the appliance resolves (AWS APIs, Docker
   Hub, Entra ID, the two CNA_BYO_AI_PROVIDERS hosts) and no entry that would
   make it meaningless ("*", a bare TLD wildcard, a generic CDN or object
   store wildcard).
4. Every decision lands in a Resolver query log associated with the VPC.
5. The deploy role holds the resolver actions as suffix patterns, never
   `route53resolver:*` and never a *Policy action (RAM sharing).

Static only: whether alert mode logs what the README says it does is the live
step after the first apply.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
SCRIPT = ROOT / "scripts" / "Initialize-CnaAwsGitHubSecrets.ps1"
PLATFORM_ROOTS = ("environments/dev/platform", "environments/prod/platform")
FIREWALL_FILE = "dns_firewall.tf"
IDENTITY_MAIN = "modules/identity/main.tf"

SOURCES = {}
RAW = {}

RESOURCE_HEADER = re.compile(r'(?m)^resource[ \t]+"(?P<first>[^"]+)"[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
VARIABLE_HEADER = re.compile(r'(?m)^variable[ \t]+"(?P<first>[^"]+)"[ \t]*\{')
LOCALS_HEADER = re.compile(r"(?m)^locals[ \t]*\{")

#: Hosts the appliance is known to resolve; README "Egress DNS allowlist".
REQUIRED_DOMAINS = {
    "amazonaws.com",
    "*.amazonaws.com",
    "docker.io",
    "*.docker.io",
    "login.microsoftonline.com",
    "api.anthropic.com",
    "api.openai.com",
}

#: Entries that would turn the allowlist into decoration. `*.internal` is the
#: VPC-private namespace (EC2 hostnames, ECS Service Connect), not internet DNS.
FORBIDDEN_DOMAINS = re.compile(
    r"^(\*|\*\.(?!internal$)[A-Za-z0-9-]+|\*\.cloudfront\.net|\*\.r2\.cloudflarestorage\.com"
    r"|\*\.amazonaws\.com\.cn|\*\.blob\.core\.windows\.net|\*\.azurewebsites\.net)$"
)


def setUpModule():
    for relative, text in tf_source.terraform_sources(TERRAFORM_DIR).items():
        RAW[relative] = tf_source.normalise_newlines(text)
        SOURCES[relative] = tf_source.strip_comments(text)


def only(text, header, first, second=None):
    found = [
        body
        for match, body in tf_source.blocks(text, header)
        if match.group("first") == first and (second is None or match.group("second") == second)
    ]
    if len(found) != 1:
        raise AssertionError("expected exactly one %s %s block, found %d" % (first, second or "", len(found)))
    return found[0]


def attribute(body, name):
    match = re.search(r"(?m)^[ \t]*%s[ \t]*=[ \t]*(.+?)[ \t]*$" % re.escape(name), body)
    return match.group(1) if match else None


def firewall(root):
    key = "%s/%s" % (root, FIREWALL_FILE)
    if key not in SOURCES:
        raise AssertionError("%s is missing: the DNS Firewall must exist in both platform roots" % key)
    return SOURCES[key]


def allowlist(root):
    for _, b in tf_source.blocks(firewall(root), LOCALS_HEADER):
        at = b.find("dns_firewall_allowed_domains")
        if at >= 0:
            start = b.find("[", at)
            stop = b.find("]", start)
            return re.findall(r'"([^"]+)"', b[start:stop])
    raise AssertionError("%s no longer declares local.dns_firewall_allowed_domains" % root)


class DnsFirewallEgressTests(unittest.TestCase):
    def test_both_roots_carry_the_same_firewall(self):
        dev, prod = ("%s/%s" % (r, FIREWALL_FILE) for r in PLATFORM_ROOTS)
        for key in (dev, prod):
            self.assertIn(key, RAW, "%s is missing" % key)
        self.assertEqual(
            RAW[dev],
            RAW[prod],
            "dns_firewall.tf differs between the dev and prod platform roots; "
            "the egress control must be the same in both environments.",
        )

    def test_mode_variable_is_declared_identically_with_alert_default(self):
        bodies = []
        for root in PLATFORM_ROOTS:
            text = SOURCES["%s/variables.tf" % root]
            body = only(text, VARIABLE_HEADER, "dns_firewall_mode")
            self.assertEqual(attribute(body, "default"), '"alert"', root)
            self.assertEqual(attribute(body, "nullable"), "false", root)
            self.assertRegex(body, r'contains\(\["off", "alert", "block"\], var\.dns_firewall_mode\)', root)
            extra = only(text, VARIABLE_HEADER, "dns_firewall_additional_domains")
            self.assertEqual(attribute(extra, "default"), "[]", root)
            self.assertIn("validation", extra, root)
            bodies.append((body, extra))
        self.assertEqual(bodies[0], bodies[1], "the two platform roots declare the DNS Firewall variables differently")

    def test_allow_rule_precedes_the_catch_all(self):
        for root in PLATFORM_ROOTS:
            text = firewall(root)
            allow = only(text, RESOURCE_HEADER, "aws_route53_resolver_firewall_rule", "allow_listed")
            rest = only(text, RESOURCE_HEADER, "aws_route53_resolver_firewall_rule", "everything_else")
            self.assertEqual(attribute(allow, "action"), '"ALLOW"', root)
            self.assertIn("domain_list.allowed[0].id", attribute(allow, "firewall_domain_list_id"), root)
            self.assertLess(int(attribute(allow, "priority")), int(attribute(rest, "priority")), root)
            self.assertEqual(
                attribute(rest, "action"), 'var.dns_firewall_mode == "block" ? "BLOCK" : "ALERT"', root
            )
            catch_all = only(text, RESOURCE_HEADER, "aws_route53_resolver_firewall_domain_list", "everything_else")
            self.assertEqual(attribute(catch_all, "domains"), '["*"]', root)

    def test_vpc_fails_closed_only_in_block_mode(self):
        for root in PLATFORM_ROOTS:
            body = only(firewall(root), RESOURCE_HEADER, "aws_route53_resolver_firewall_config", "this")
            self.assertEqual(attribute(body, "resource_id"), "aws_vpc.this.id", root)
            self.assertEqual(
                attribute(body, "firewall_fail_open"),
                'var.dns_firewall_mode == "block" ? "DISABLED" : "ENABLED"',
                root,
            )

    def test_rule_group_is_associated_with_the_vpc(self):
        for root in PLATFORM_ROOTS:
            body = only(
                firewall(root), RESOURCE_HEADER, "aws_route53_resolver_firewall_rule_group_association", "egress"
            )
            self.assertEqual(attribute(body, "vpc_id"), "aws_vpc.this.id", root)
            self.assertEqual(attribute(body, "mutation_protection"), '"DISABLED"', root)

    def test_allowlist_is_derived_and_not_hollow(self):
        for root in PLATFORM_ROOTS:
            domains = allowlist(root)
            missing = REQUIRED_DOMAINS - set(domains)
            self.assertFalse(missing, "%s allowlist lost %s" % (root, sorted(missing)))
            hollow = [d for d in domains if FORBIDDEN_DOMAINS.match(d)]
            self.assertFalse(hollow, "%s allowlist carries %s, which defeats it" % (root, hollow))
            self.assertIn("var.dns_firewall_additional_domains", firewall(root), root)

    def test_every_decision_is_logged(self):
        for root in PLATFORM_ROOTS:
            text = firewall(root)
            config = only(text, RESOURCE_HEADER, "aws_route53_resolver_query_log_config", "this")
            self.assertEqual(attribute(config, "destination_arn"), "aws_cloudwatch_log_group.dns_query[0].arn", root)
            assoc = only(text, RESOURCE_HEADER, "aws_route53_resolver_query_log_config_association", "this")
            self.assertEqual(attribute(assoc, "resource_id"), "aws_vpc.this.id", root)
            group = only(text, RESOURCE_HEADER, "aws_cloudwatch_log_group", "dns_query")
            self.assertIsNotNone(attribute(group, "retention_in_days"), root)

    def test_every_resource_is_gated_on_the_mode(self):
        for root in PLATFORM_ROOTS:
            for match, body in tf_source.blocks(firewall(root), RESOURCE_HEADER):
                self.assertEqual(
                    attribute(body, "count"),
                    "local.dns_firewall_enabled ? 1 : 0",
                    "%s %s.%s is not gated on dns_firewall_mode" % (root, match.group("first"), match.group("second")),
                )

    def test_deploy_role_grant_excludes_sharing_actions(self):
        sources = {
            IDENTITY_MAIN: SOURCES[IDENTITY_MAIN],
            SCRIPT.name: tf_source.normalise_newlines(SCRIPT.read_text(encoding="utf-8")),
        }
        for label, text in sources.items():
            actions = set(re.findall(r'"(route53resolver:[^"]+)"', text))
            self.assertTrue(actions, "%s grants no route53resolver action; the DNS Firewall cannot be applied" % label)
            self.assertNotIn("route53resolver:*", actions, label)
            bad = sorted(a for a in actions if re.search(r"Policy|Endpoint|ResolverRule\b|ResolverConfig", a))
            self.assertFalse(bad, "%s grants %s" % (label, bad))
            for needed in ("*FirewallRuleGroupAssociation", "*ResolverQueryLogConfig", "*FirewallConfig*"):
                self.assertIn("route53resolver:" + needed, actions, label)


if __name__ == "__main__":
    unittest.main()
