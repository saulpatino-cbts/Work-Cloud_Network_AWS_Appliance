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
   Hub, Entra ID) and no entry that would make it meaningless ("*", a bare
   TLD wildcard, a generic CDN or object store wildcard). The two
   CNA_BYO_AI_PROVIDERS hosts and learn.microsoft.com are NOT in the static
   list (AWS #217): they are added per provider only when `enable_byo_api`
   (CNA_ENABLE_BYO_API, the R-021 gate) is true and `byo_ai_providers` is
   non-empty, and that case is refused unless `dns_firewall_mode` is block
   (Core #179). The behaviour is proven by the platform roots'
   `tests/byo_egress.tftest.hcl`, which 300-validate runs.
4. Every decision lands in a Resolver query log associated with the VPC.
5. The deploy role holds the resolver actions as suffix patterns, never
   `route53resolver:*`; expanded against a snapshot of the Service
   Authorization Reference, the patterns grant exactly the 30 actions the
   provider needs and never a *Policy action (RAM sharing).
6. `dns_firewall_additional_domains` rejects "*" and a TLD wildcard such as
   "*.com".
7. Those grants are account-wide, so two Deny statements (deploy_iam in
   Terraform, the inline bootstrap policy in the script, never the boundary)
   keep them to this project's resources. The first refuses the destructive,
   rule-changing and untagging calls on any resource not tagged
   Project = <project>, an absent tag included. The second refuses
   TagResource/AddTagsToCertificate only on a resource that already carries
   a different Project tag: the creates authorize those two actions against
   a resource with no tags yet, so an absent-tag match would break the first
   apply (review F-11).
8. The Deny is only as good as the tag value, so the script's default
   -ProjectName, every root's project_name default and the Project=cna
   filter in 330 must agree (review F-12).

Static only: whether alert mode logs what the README says it does is the live
step after the first apply.
"""

import fnmatch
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
    # Docker's layer-blob hosts (https://docs.docker.com/desktop/setup/allow-list/,
    # read 2026-12-21): CloudFront on the current page, Cloudflare for paid
    # plans, the R2 bucket for Personal and anonymous pulls. Without them a
    # block-mode pull fetches the manifest and then fails on the first layer.
    "production.cloudfront.docker.com",
    "production.cloudflare.docker.com",
    "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com",
    "public.ecr.aws",
    "login.microsoftonline.com",
}

#: AWS #217: allowed only under the BYO gate, never unconditionally.
BYO_DOMAINS = ("api.anthropic.com", "api.openai.com", "learn.microsoft.com")

#: Entries that would turn the allowlist into decoration. `*.internal` is the
#: VPC-private namespace (EC2 hostnames, ECS Service Connect), not internet DNS.
FORBIDDEN_DOMAINS = re.compile(
    r"^(\*|\*\.(?!internal$)[A-Za-z0-9-]+|\*\.cloudfront\.net|\*\.r2\.cloudflarestorage\.com"
    r"|\*\.amazonaws\.com\.cn|\*\.blob\.core\.windows\.net|\*\.azurewebsites\.net)$"
)


#: Every route53resolver action in the Service Authorization Reference, read
#: 2026-12-21 from
#: https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazonroute53resolver.html
#: Refresh it when AWS adds actions: a new action a pattern happens to match is
#: then a visible test failure instead of a silent grant.
RESOLVER_ACTIONS = frozenset(
    """
    AssociateFirewallRuleGroup AssociateFirewallRuleGroupWithService
    AssociateResolverEndpointIpAddress AssociateResolverQueryLogConfig
    AssociateResolverRule CreateFirewallDomainList CreateFirewallRule
    CreateFirewallRuleGroup CreateOutpostResolver CreateResolverEndpoint
    CreateResolverQueryLogConfig CreateResolverRule DeleteFirewallDomainList
    DeleteFirewallRule DeleteFirewallRuleGroup DeleteOutpostResolver
    DeleteResolverEndpoint DeleteResolverQueryLogConfig DeleteResolverRule
    DisassociateFirewallRuleGroup DisassociateResolverEndpointIpAddress
    DisassociateResolverQueryLogConfig DisassociateResolverRule
    GetFirewallConfig GetFirewallDomainList GetFirewallRuleGroup
    GetFirewallRuleGroupAssociation GetFirewallRuleGroupPolicy
    GetOutpostResolver GetResolverConfig GetResolverDnssecConfig
    GetResolverEndpoint GetResolverQueryLogConfig
    GetResolverQueryLogConfigAssociation GetResolverQueryLogConfigPolicy
    GetResolverRule GetResolverRuleAssociation GetResolverRulePolicy
    ImportFirewallDomains ListFirewallConfigs ListFirewallDomainLists
    ListFirewallDomains ListFirewallRuleDomains
    ListFirewallRuleGroupAssociations ListFirewallRuleGroups
    ListFirewallRuleTypes ListFirewallRules ListOutpostResolvers
    ListResolverConfigs ListResolverDnssecConfigs
    ListResolverEndpointIpAddresses ListResolverEndpoints
    ListResolverQueryLogConfigAssociations ListResolverQueryLogConfigs
    ListResolverRuleAssociations ListResolverRules ListTagsForResource
    PutFirewallRuleGroupPolicy PutResolverQueryLogConfigPolicy
    PutResolverRulePolicy TagResource UntagResource UpdateFirewallConfig
    UpdateFirewallDomains UpdateFirewallRule
    UpdateFirewallRuleGroupAssociation UpdateOutpostResolver
    UpdateResolverConfig UpdateResolverDnssecConfig UpdateResolverEndpoint
    UpdateResolverRule
    """.split()
)

#: What the patterns must expand to: the 27 calls the provider's DNS Firewall
#: and query-log resources make (hashicorp/terraform-provider-aws v5.100.0,
#: internal/service/route53resolver) plus GetFirewallConfig,
#: ListFirewallDomainLists and ImportFirewallDomains, which the same patterns
#: cover and which are read-only or limited to the domain lists the role owns.
EXPECTED_RESOLVER_GRANT = frozenset(
    """
    AssociateFirewallRuleGroup AssociateResolverQueryLogConfig
    CreateFirewallDomainList CreateFirewallRule CreateFirewallRuleGroup
    CreateResolverQueryLogConfig DeleteFirewallDomainList DeleteFirewallRule
    DeleteFirewallRuleGroup DeleteResolverQueryLogConfig
    DisassociateFirewallRuleGroup DisassociateResolverQueryLogConfig
    GetFirewallConfig GetFirewallDomainList GetFirewallRuleGroup
    GetFirewallRuleGroupAssociation GetResolverQueryLogConfig
    GetResolverQueryLogConfigAssociation ImportFirewallDomains
    ListFirewallConfigs ListFirewallDomainLists ListFirewallDomains
    ListFirewallRules ListTagsForResource TagResource UntagResource
    UpdateFirewallConfig UpdateFirewallDomains UpdateFirewallRule
    UpdateFirewallRuleGroupAssociation
    """.split()
)

#: The validation regex must turn these away (F-06) and keep these.
OWNED_SID = "DenyUnownedDnsFirewallAndCertificateChanges"
RETAG_SID = "DenyRetaggingOtherProjectsResources"
#: Every action supports aws:ResourceTag in the Service Authorization Reference
#: (route53resolver and ACM pages, read 2026-12-21). Each acts on a resource
#: that already exists, so a missing Project tag is a reason to refuse.
DENIED_UNLESS_OWNED = frozenset(
    {
        "route53resolver:DeleteFirewallDomainList",
        "route53resolver:DeleteFirewallRule",
        "route53resolver:DeleteFirewallRuleGroup",
        "route53resolver:DisassociateFirewallRuleGroup",
        "route53resolver:DeleteResolverQueryLogConfig",
        "route53resolver:DisassociateResolverQueryLogConfig",
        "route53resolver:UpdateFirewallDomains",
        "route53resolver:ImportFirewallDomains",
        "route53resolver:UpdateFirewallRule",
        "route53resolver:CreateFirewallRule",
        "route53resolver:UpdateFirewallRuleGroupAssociation",
        "route53resolver:AssociateResolverQueryLogConfig",
        "route53resolver:UntagResource",
        "acm:DeleteCertificate",
        "acm:RemoveTagsFromCertificate",
    }
)
#: Authorized by the create calls too (CreateFirewallDomainList,
#: CreateFirewallRuleGroup, AssociateFirewallRuleGroup,
#: CreateResolverQueryLogConfig, RequestCertificate), so never in the first.
DENIED_IF_FOREIGN_TAG = frozenset({"route53resolver:TagResource", "acm:AddTagsToCertificate"})
PROJECT_NAME_ROOTS = PLATFORM_ROOTS + ("environments/dev/workload", "environments/prod/workload")
TEARDOWN = ROOT / ".github" / "workflows" / "330-teardown.yml"

ADDITIONAL_DOMAIN_REJECTED = ("*", "*.com", "*.io", "*.", "https://x.example.com", "a..b", "*.*.com")
ADDITIONAL_DOMAIN_ACCEPTED = ("mcp.example.com", "*.example.com", "*.a.b.example.com")


def expand(patterns):
    """IAM matches action names case-insensitively; so does this."""
    patterns = list(patterns)
    return {a for a in RESOLVER_ACTIONS for p in patterns if fnmatch.fnmatchcase(a.lower(), p.lower())}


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

    def test_byo_hosts_are_gated_never_static(self):
        for root in PLATFORM_ROOTS:
            static = set(allowlist(root)) & set(BYO_DOMAINS)
            self.assertFalse(
                static,
                "%s allows %s unconditionally; BYO egress must wait for the R-021 gate (AWS #217)"
                % (root, sorted(static)),
            )
            text = " ".join(firewall(root).split())
            self.assertIn(
                "dns_firewall_byo_enabled = var.enable_byo_api && length(var.byo_ai_providers) > 0", text, root
            )
            self.assertIn("local.dns_firewall_byo_domains,", text, root)
            for host in BYO_DOMAINS:
                self.assertIn('"%s"' % host, text, "%s no longer admits %s under the gate" % (root, host))

    def test_byo_gate_variables_require_block_mode(self):
        bodies = []
        for root in PLATFORM_ROOTS:
            text = SOURCES["%s/variables.tf" % root]
            gate = only(text, VARIABLE_HEADER, "enable_byo_api")
            providers = only(text, VARIABLE_HEADER, "byo_ai_providers")
            self.assertEqual(attribute(gate, "default"), "false", root)
            self.assertEqual(attribute(providers, "default"), "[]", root)
            self.assertIn(
                '!(var.enable_byo_api && length(var.byo_ai_providers) > 0) || var.dns_firewall_mode == "block"',
                " ".join(providers.split()),
                "%s must refuse BYO egress unless dns_firewall_mode is block (Core #179)" % root,
            )
            bodies.append((gate, providers))
        self.assertEqual(bodies[0], bodies[1], "the two platform roots declare the BYO egress variables differently")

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
            granted = expand(a.split(":", 1)[1] for a in actions)
            self.assertEqual(
                granted,
                EXPECTED_RESOLVER_GRANT,
                "%s: the route53resolver patterns grant %s and miss %s against the "
                "Service Authorization Reference snapshot"
                % (label, sorted(granted - EXPECTED_RESOLVER_GRANT), sorted(EXPECTED_RESOLVER_GRANT - granted)),
            )
            self.assertEqual(len(granted), 30, label)
            self.assertFalse([a for a in granted if a.endswith("Policy")], label)

    def test_snapshot_catches_a_policy_grant(self):
        """The expansion is what the check above relies on; prove it bites."""
        self.assertIn("PutFirewallRuleGroupPolicy", expand(["*FirewallRuleGroup*"]))
        self.assertIn("UntagResource", expand(["*Tag*"]))

    def test_additional_domains_reject_hollow_wildcards(self):
        for root in PLATFORM_ROOTS:
            body = only(SOURCES["%s/variables.tf" % root], VARIABLE_HEADER, "dns_firewall_additional_domains")
            match = re.search(r'can\(regex\("((?:[^"\\]|\\.)*)", d\)\)', body)
            self.assertIsNotNone(match, "%s: the additional-domains validation regex moved" % root)
            pattern = re.compile(match.group(1).replace("\\\\", "\\"))
            for value in ADDITIONAL_DOMAIN_REJECTED:
                self.assertIsNone(pattern.match(value), "%s accepts %r" % (root, value))
            for value in ADDITIONAL_DOMAIN_ACCEPTED:
                self.assertIsNotNone(pattern.match(value), "%s rejects %r" % (root, value))


    def deny_bodies(self):
        deploy_iam = only(SOURCES[IDENTITY_MAIN], RESOURCE_HEADER, "aws_iam_policy", "deploy_iam")
        script = tf_source.normalise_newlines(SCRIPT.read_text(encoding="utf-8"))
        bootstrap = script[script.index("$bootstrapPolicy = [ordered]@{") :]
        bootstrap = bootstrap[: bootstrap.index("+ $iamScopedStatements")]
        return {"deploy_iam": deploy_iam, "bootstrap": bootstrap}

    @staticmethod
    def statement(text, sid):
        """The statement text from its Sid to the next Sid (or the end)."""
        at = text.index('"%s"' % sid)
        nxt = text.find("Sid", at + len(sid) + 2)
        return text[at : nxt if nxt > 0 else len(text)]

    def test_existing_resource_calls_need_the_project_tag(self):
        value = {"deploy_iam": r"var\.project_name", "bootstrap": r"\$ProjectName"}
        for label, text in self.deny_bodies().items():
            with self.subTest(policy=label):
                self.assertEqual(text.count('"%s"' % OWNED_SID), 1)
                body = self.statement(text, OWNED_SID)
                self.assertRegex(body, r'Effect\s*=\s*"Deny"')
                self.assertRegex(body, r'Resource\s*=\s*@?[\[(]"\*"[\])]')
                self.assertRegex(body, r'StringNotEquals = @?\{ "aws:ResourceTag/Project" = %s \}' % value[label])
                self.assertNotIn("Null", body, "an absent tag must be refused for existing resources")
                self.assertEqual(set(re.findall(r'"((?:route53resolver|acm):[A-Za-z]+)"', body)), DENIED_UNLESS_OWNED)

    def test_retagging_is_refused_only_for_another_projects_resource(self):
        value = {"deploy_iam": r"var\.project_name", "bootstrap": r"\$ProjectName"}
        for label, text in self.deny_bodies().items():
            with self.subTest(policy=label):
                self.assertEqual(text.count('"%s"' % RETAG_SID), 1)
                body = self.statement(text, RETAG_SID)
                self.assertRegex(body, r'Effect\s*=\s*"Deny"')
                self.assertRegex(body, r'Resource\s*=\s*@?[\[(]"\*"[\])]')
                self.assertRegex(body, r'Null\s*=\s*@?\{ "aws:ResourceTag/Project" = "false" \}')
                self.assertRegex(body, r'StringNotEquals\s*=\s*@?\{ "aws:ResourceTag/Project" = %s \}' % value[label])
                self.assertEqual(set(re.findall(r'"((?:route53resolver|acm):[A-Za-z]+)"', body)), DENIED_IF_FOREIGN_TAG)

    def test_the_denies_live_in_deploy_iam_and_the_bootstrap_only(self):
        script = tf_source.normalise_newlines(SCRIPT.read_text(encoding="utf-8"))
        for sid in (OWNED_SID, RETAG_SID):
            self.assertEqual(SOURCES[IDENTITY_MAIN].count('"%s"' % sid), 1, sid)
            self.assertEqual(script.count('"%s"' % sid), 1, "%s must not be spliced into the boundary" % sid)
        self.assertFalse(DENIED_UNLESS_OWNED & DENIED_IF_FOREIGN_TAG)
        # Every route53resolver action in either Deny is one the grant covers.
        self.assertLessEqual(
            {a.split(":", 1)[1] for a in DENIED_UNLESS_OWNED | DENIED_IF_FOREIGN_TAG if a.startswith("route53resolver:")},
            EXPECTED_RESOLVER_GRANT,
        )

    def test_the_project_tag_value_agrees_everywhere(self):
        script = tf_source.normalise_newlines(SCRIPT.read_text(encoding="utf-8"))
        match = re.search(r'\[string\]\$ProjectName = "([^"]+)"', script)
        self.assertIsNotNone(match, "the bootstrap script's -ProjectName default moved")
        expected = match.group(1)
        for root in PROJECT_NAME_ROOTS:
            body = only(SOURCES["%s/variables.tf" % root], VARIABLE_HEADER, "project_name")
            self.assertEqual(attribute(body, "default"), '"%s"' % expected, root)
        teardown = tf_source.normalise_newlines(TEARDOWN.read_text(encoding="utf-8"))
        filters = re.findall(r"Key=Project,Values=([^\s]+)", teardown)
        self.assertTrue(filters, "330 no longer filters on the Project tag")
        self.assertEqual(set(filters), {expected}, "330's Project filter disagrees with project_name")


if __name__ == "__main__":
    unittest.main()
