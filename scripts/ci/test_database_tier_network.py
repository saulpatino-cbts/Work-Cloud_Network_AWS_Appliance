"""Offline guard: the database tier stays a closed tier, and the VPC endpoint
set stays the set this repository means to have.

Two findings this guard would have caught:

AWS ARCH-07 (issue #76) — the database subnets shared the private route tables,
so they carried a default route to the NAT gateway, and the database security
group allowed all outbound traffic to 0.0.0.0/0. Neither is needed. A managed
Amazon RDS for PostgreSQL instance only needs outbound rules "if the DB
instance acts as a client" (Overview.RDSSecurityGroups.html), and nothing in
this repository makes it one. The fix gives the database subnets their own
route table with no routes, removes the egress rule, and drops the endpoint
group's 443 rule for the database group.

AWS ARCH-09 (issue #78) — a DynamoDB gateway endpoint existed with no consumer
inside the VPC; its only justification was Terraform state locking, which runs
on GitHub-hosted runners. A gateway endpoint also installs prefix-list routes
in every route table it is attached to, so it was not inert.

What this guard asserts:

1. No egress rule anywhere under infra/terraform opens the IPv4 or IPv6
   internet for a database-tier security group. "Opens the internet" includes a
   CIDR supplied by a variable whose default is open, and a set of rules that
   between them cover 0.0.0.0/0 (the 0.0.0.0/1 + 128.0.0.0/1 split).
2. No route table that a database subnet is associated with carries a default
   route (0.0.0.0/0 or ::/0) to a NAT gateway, an internet gateway or any other
   next hop; and in both platform roots the database subnets are associated
   with a dedicated aws_route_table.database rather than with the shared
   private tables.
3. The set of VPC endpoints in each platform root is exactly the pinned set
   below, so adding or removing one is a deliberate edit to this file and
   arrives with the reasoning for its consumer. DynamoDB is named separately so
   the specific regression reports itself clearly.
4. The VPC endpoint security group admits no ingress from the database tier.

Anything it cannot resolve offline — a CIDR that arrives through a variable
with no declared default, a route table reached through an expression it cannot
read — is reported as a finding, never passed over in silence.

No Terraform, no cloud, Python standard library only: it reads the tree as text.
It reuses the HCL lexer in test_alb_ingress_restricted.py rather than copying
it; that module runs nothing on import.
"""

import ipaddress
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

from test_alb_ingress_restricted import (  # noqa: E402
    _blocks,
    collect_variable_defaults,
    normalise,
)

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
PLATFORM_ROOTS = (
    TERRAFORM_DIR / "environments" / "dev" / "platform",
    TERRAFORM_DIR / "environments" / "prod" / "platform",
)

OPEN_V4 = ipaddress.ip_network("0.0.0.0/0")
OPEN_V6 = ipaddress.ip_network("::/0")

CIDR_ATTRS = ("cidr_ipv4", "cidr_blocks", "cidr_ipv6", "ipv6_cidr_blocks")

RESOURCE_HEADER = re.compile(r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{')
INLINE_EGRESS_HEADER = re.compile(r"(?m)^\s*egress\s*\{")
INLINE_ROUTE_HEADER = re.compile(r"(?m)^\s*route\s*\{")
QUOTED = re.compile(r'"([^"]*)"')
VAR_REFERENCE = re.compile(r"\bvar\.([A-Za-z_][A-Za-z0-9_-]*)")

# A reference names the database tier when one of its dot/underscore/dash
# separated words is "database" or "db": aws_security_group.database.id,
# var.database_security_group_id, local.db_sg_id, module.net.db_subnet_ids.
DATABASE_WORD = re.compile(r"(?:^|[._\-\[])(?:database|db)(?:$|[._\-\]])")

# The VPC endpoints this repository intends to have, as the suffix after
# "com.amazonaws.<region>.". Adding or removing one is a deliberate edit here.
# ecr.api and ecr.dkr are gated behind var.enable_ecr_endpoints but are still
# declared, so they belong in this set.
#
#   s3              gateway; ECS tasks read and write the artifacts bucket
#   secretsmanager  ECS task execution role fetches DATABASE_URL and friends
#   logs            the awslogs driver ships container logs
#   bedrock-runtime InvokeModel from the api task in saas mode
#   sts             ECS task role credential exchange
#   xray            the X-Ray daemon sidecar
#   ecr.api/dkr     only when images are mirrored into a private ECR registry
EXPECTED_ENDPOINT_SERVICES = {
    "s3",
    "secretsmanager",
    "logs",
    "bedrock-runtime",
    "sts",
    "xray",
    "ecr.api",
    "ecr.dkr",
}

# Endpoints removed on purpose, with the reason, so the guard can say why
# rather than only that the set changed.
FORBIDDEN_ENDPOINT_SERVICES = {
    "dynamodb": (
        "AWS ARCH-09: the only DynamoDB client is Terraform's state lock, which "
        "runs on GitHub-hosted runners outside the VPC. If one is ever placed "
        "inside the VPC, add it to EXPECTED_ENDPOINT_SERVICES with its consumer."
    ),
}


def references_database(reference):
    return DATABASE_WORD.search(reference.lower()) is not None


def _attribute(body, name):
    match = re.search(rf"(?m)^{name}\s*=\s*(.+)$", body)
    return match.group(1).strip() if match else None


# ── Egress rules ──────────────────────────────────────────────────────────────
class EgressRule:
    def __init__(self, kind, name, body, sg_reference):
        self.kind = kind
        self.name = name
        self.body = normalise(body)
        self.sg_reference = sg_reference

    @property
    def targets_database(self):
        return references_database(self.sg_reference)

    def source_networks(self, defaults):
        """(networks, unresolved) — every destination this rule allows, with a
        CIDR that arrives through a variable resolved to that variable's
        declared default. A value that resolves to no literal at all is
        unresolved and is reported, not ignored."""
        networks = []
        unresolved = []
        for line in self.body.splitlines():
            attribute = re.match(r"([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)$", line)
            if not attribute or attribute.group(1) not in CIDR_ATTRS:
                continue
            value = attribute.group(2)
            resolved = value
            for name in VAR_REFERENCE.findall(value):
                if name not in defaults:
                    unresolved.append(f"{attribute.group(1)} = {value}")
                resolved += " " + defaults.get(name, "")
            found = False
            for literal in QUOTED.findall(resolved):
                try:
                    networks.append(ipaddress.ip_network(literal.strip(), strict=False))
                    found = True
                except ValueError:
                    continue
            if not found and f"{attribute.group(1)} = {value}" not in unresolved:
                unresolved.append(f"{attribute.group(1)} = {value}")
        return networks, unresolved


def egress_rules(text):
    """Every egress rule in a .tf document, in all three forms."""
    rules = []
    for match, body in _blocks(text, RESOURCE_HEADER.pattern):
        kind, name = match.group("type"), match.group("name")
        normalised = normalise(body)
        if kind == "aws_vpc_security_group_egress_rule":
            target = _attribute(normalised, "security_group_id") or ""
            rules.append(EgressRule(kind, name, body, target))
        elif kind == "aws_security_group_rule":
            if not re.search(r'(?m)^type\s*=\s*"egress"', normalised):
                continue
            target = _attribute(normalised, "security_group_id") or ""
            rules.append(EgressRule(kind, name, body, target))
        elif kind == "aws_security_group":
            for _, inline in _blocks(body, INLINE_EGRESS_HEADER.pattern):
                rules.append(
                    EgressRule("egress", name, inline, f"aws_security_group.{name}")
                )
    return rules


def audit_edge_egress(text):
    """Check the dedicated ALB/endpoint groups without constraining ECS NAT."""
    rules = egress_rules(text)
    endpoint_rules = [
        rule.name for rule in rules
        if rule.sg_reference.startswith("aws_security_group.vpc_endpoints")
    ]
    alb_rules = [
        rule for rule in rules
        if rule.sg_reference.startswith("aws_security_group.alb")
    ]
    findings = []
    if endpoint_rules:
        findings.append(f"Interface endpoint egress is unnecessary: {endpoint_rules}")
    if len(alb_rules) != 1:
        return findings + [f"Expected one ALB egress rule, found {len(alb_rules)}"]
    rule = alb_rules[0]
    expected = {
        "referenced_security_group_id": "aws_security_group.app.id",
        "from_port": "local.web_target_port",
        "to_port": "local.web_target_port",
        "ip_protocol": '"tcp"',
    }
    for key, value in expected.items():
        if _attribute(rule.body, key) != value:
            findings.append(f"ALB egress {key} must be {value}")
    for key in (*CIDR_ATTRS, "prefix_list_id"):
        if _attribute(rule.body, key) is not None:
            findings.append(f"ALB egress must not use {key}")
    return findings


def audit_database_egress(text, defaults=None):
    """Findings for one .tf document. Empty list means the document is clean."""
    defaults = defaults or {}
    findings = []
    open_v4 = []
    for rule in egress_rules(text):
        if not rule.targets_database:
            continue
        networks, unresolved = rule.source_networks(defaults)
        for value in unresolved:
            findings.append(
                f"{rule.kind}.{rule.name} targets the database tier and its "
                f"destination cannot be resolved offline ({value}); declare a "
                "default for the variable or narrow the rule"
            )
        for network in networks:
            if network.version == 4:
                open_v4.append(network)
                if network == OPEN_V4:
                    findings.append(
                        f"{rule.kind}.{rule.name} lets the database tier reach the "
                        f"whole IPv4 internet ({network})"
                    )
            elif network == OPEN_V6:
                findings.append(
                    f"{rule.kind}.{rule.name} lets the database tier reach the "
                    "whole IPv6 internet (::/0)"
                )
    if open_v4:
        collapsed = list(ipaddress.collapse_addresses(open_v4))
        if OPEN_V4 in collapsed and not any(
            f"({OPEN_V4})" in finding for finding in findings
        ):
            findings.append(
                "database-tier egress rules together cover the whole IPv4 internet "
                f"({' + '.join(str(n) for n in sorted(open_v4, key=str))})"
            )
    return findings


# ── Route tables ──────────────────────────────────────────────────────────────
ROUTE_TABLE_REFERENCE = re.compile(r"aws_route_table\.([A-Za-z_][A-Za-z0-9_]*)")
SUBNET_REFERENCE = re.compile(r"aws_subnet\.([A-Za-z_][A-Za-z0-9_]*)")


def database_route_tables(text):
    """(table names a database subnet is associated with, unresolved findings)."""
    tables = set()
    unresolved = []
    for match, body in _blocks(text, RESOURCE_HEADER.pattern):
        if match.group("type") != "aws_route_table_association":
            continue
        normalised = normalise(body)
        subnet = _attribute(normalised, "subnet_id") or ""
        names = SUBNET_REFERENCE.findall(subnet)
        if not (references_database(subnet) or any(references_database(n) for n in names)):
            continue
        table = _attribute(normalised, "route_table_id") or ""
        referenced = ROUTE_TABLE_REFERENCE.findall(table)
        if not referenced:
            unresolved.append(
                f"aws_route_table_association.{match.group('name')} associates a "
                f"database subnet with a route table this guard cannot resolve "
                f"offline (route_table_id = {table})"
            )
            continue
        tables.update(referenced)
    return tables, unresolved


def default_routes(text):
    """(route table name, next-hop attribute, destination) for every default
    route, from aws_route resources and inline `route {}` blocks."""
    routes = []
    for match, body in _blocks(text, RESOURCE_HEADER.pattern):
        kind, name = match.group("type"), match.group("name")
        normalised = normalise(body)
        if kind == "aws_route":
            table = _attribute(normalised, "route_table_id") or ""
            for referenced in ROUTE_TABLE_REFERENCE.findall(table):
                routes.extend(_route_entries(referenced, name, normalised))
        elif kind == "aws_route_table":
            for _, inline in _blocks(body, INLINE_ROUTE_HEADER.pattern):
                routes.extend(
                    _route_entries(name, f"{name} (inline)", normalise(inline))
                )
    return routes


NEXT_HOP_ATTRS = (
    "nat_gateway_id",
    "gateway_id",
    "transit_gateway_id",
    "vpc_peering_connection_id",
    "network_interface_id",
    "egress_only_gateway_id",
    "vpc_endpoint_id",
    "carrier_gateway_id",
    "local_gateway_id",
    "core_network_arn",
)


def _route_entries(table, label, normalised):
    entries = []
    # aws_route uses destination_cidr_block; an inline `route {}` block inside
    # aws_route_table uses the shorter cidr_block. Both are read.
    for attribute in (
        "destination_cidr_block",
        "destination_ipv6_cidr_block",
        "cidr_block",
        "ipv6_cidr_block",
    ):
        value = _attribute(normalised, attribute)
        if value is None:
            continue
        for literal in QUOTED.findall(value):
            try:
                network = ipaddress.ip_network(literal.strip(), strict=False)
            except ValueError:
                continue
            if network not in (OPEN_V4, OPEN_V6):
                continue
            hops = [a for a in NEXT_HOP_ATTRS if _attribute(normalised, a) is not None]
            entries.append((table, label, str(network), hops or ["(unnamed next hop)"]))
    return entries


def audit_database_routes(text):
    findings = []
    tables, unresolved = database_route_tables(text)
    findings.extend(unresolved)
    if not tables:
        return findings
    for table, label, destination, hops in default_routes(text):
        if table in tables:
            findings.append(
                f"route {label} gives aws_route_table.{table} — a table a database "
                f"subnet is associated with — a default route {destination} via "
                f"{', '.join(hops)}; the database tier must have no default route"
            )
    return findings


def audit_dedicated_database_route_table(text):
    """The platform roots must use a dedicated table, not the shared private
    ones: sharing is how the NAT route arrived in the first place."""
    findings = []
    tables, unresolved = database_route_tables(text)
    findings.extend(unresolved)
    if tables != {"database"}:
        findings.append(
            "database subnets must be associated with aws_route_table.database "
            f"only; found {sorted(tables) or 'no association'}"
        )
    declared = {
        match.group("name")
        for match, _ in _blocks(text, RESOURCE_HEADER.pattern)
        if match.group("type") == "aws_route_table"
    }
    if "database" not in declared:
        findings.append('aws_route_table "database" is not declared')
    return findings


# ── VPC endpoints ─────────────────────────────────────────────────────────────
SERVICE_SUFFIX = re.compile(r'"com\.amazonaws\.\$\{[^}]*\}\.([A-Za-z0-9.\-]+)"')


def endpoint_services(text):
    """(service suffixes declared, unresolved service_name expressions)."""
    services = set()
    unresolved = []
    for match, body in _blocks(text, RESOURCE_HEADER.pattern):
        if match.group("type") != "aws_vpc_endpoint":
            continue
        value = _attribute(normalise(body), "service_name") or ""
        found = SERVICE_SUFFIX.findall(value)
        if found:
            services.update(found)
            continue
        literal = re.fullmatch(r'"com\.amazonaws\.[a-z0-9\-]+\.([A-Za-z0-9.\-]+)"', value)
        if literal:
            services.add(literal.group(1))
            continue
        unresolved.append(
            f"aws_vpc_endpoint.{match.group('name')} has a service_name this guard "
            f"cannot resolve offline ({value or 'absent'})"
        )
    return services, unresolved


def audit_endpoint_set(text):
    findings = []
    services, unresolved = endpoint_services(text)
    findings.extend(unresolved)
    for service, reason in FORBIDDEN_ENDPOINT_SERVICES.items():
        if service in services:
            findings.append(f"the {service} VPC endpoint was removed on purpose. {reason}")
    unexpected = services - EXPECTED_ENDPOINT_SERVICES - set(FORBIDDEN_ENDPOINT_SERVICES)
    if unexpected:
        findings.append(
            f"VPC endpoints not in the pinned set: {sorted(unexpected)}. Add each to "
            "EXPECTED_ENDPOINT_SERVICES in this guard, naming the consumer inside the "
            "VPC that uses it"
        )
    missing = EXPECTED_ENDPOINT_SERVICES - services
    if missing:
        findings.append(
            f"pinned VPC endpoints that are no longer declared: {sorted(missing)}. "
            "Remove each from EXPECTED_ENDPOINT_SERVICES if the removal is intended"
        )
    return findings


def audit_endpoint_group_ingress(text):
    """The endpoint security group must admit nothing from the database tier."""
    findings = []
    for match, body in _blocks(text, RESOURCE_HEADER.pattern):
        if match.group("type") != "aws_vpc_security_group_ingress_rule":
            continue
        normalised = normalise(body)
        target = _attribute(normalised, "security_group_id") or ""
        if "vpc_endpoint" not in target.lower():
            continue
        source = _attribute(normalised, "referenced_security_group_id") or ""
        if references_database(source):
            findings.append(
                f"aws_vpc_security_group_ingress_rule.{match.group('name')} admits the "
                "database tier to the VPC endpoints; the database tier has no egress "
                "and cannot be a client of them"
            )
    return findings


def terraform_files():
    return tf_source.terraform_files(TERRAFORM_DIR)


# ── Tests over the real tree ──────────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_edge_egress_only_reaches_the_web_target(self):
        compute_vars = TERRAFORM_DIR / "modules" / "compute" / "variables.tf"
        port = collect_variable_defaults([compute_vars])["web_target_port"]
        self.assertEqual(port, "3000")  # CNA web image listens on this port.
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                source = (root / "main.tf").read_text(encoding="utf-8")
                locals_source = (root / "locals.tf").read_text(encoding="utf-8")
                self.assertEqual(audit_edge_egress(source), [])
                self.assertRegex(locals_source, rf"(?m)^\s*web_target_port\s*=\s*{port}\s*$")
                _, ingress = next(
                    _blocks(source, r'resource\s+"aws_vpc_security_group_ingress_rule"\s+"app_from_alb"\s*\{')
                )
                ingress = normalise(ingress)
                self.assertEqual(_attribute(ingress, "security_group_id"), "aws_security_group.app.id")
                self.assertEqual(_attribute(ingress, "referenced_security_group_id"), "aws_security_group.alb.id")
                self.assertEqual(_attribute(ingress, "ip_protocol"), '"tcp"')
                for key in ("from_port", "to_port"):
                    self.assertEqual(_attribute(ingress, key), "local.web_target_port")
                workload = (root.parent / "workload" / "main.tf").read_text(encoding="utf-8")
                self.assertNotRegex(workload, r"(?m)^\s*web_target_port\s*=")

    def test_no_open_database_egress_anywhere(self):
        files = terraform_files()
        self.assertTrue(files, f"no .tf files found under {TERRAFORM_DIR}")
        for path in files:
            defaults = collect_variable_defaults(tf_source.terraform_files(path.parent))
            findings = audit_database_egress(path.read_text(encoding="utf-8"), defaults)
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_no_default_route_on_a_database_route_table(self):
        for path in terraform_files():
            findings = audit_database_routes(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_platform_roots_use_a_dedicated_database_route_table(self):
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                findings = audit_dedicated_database_route_table(
                    (root / "main.tf").read_text(encoding="utf-8")
                )
                self.assertEqual(findings, [], "\n".join(findings))

    def test_vpc_endpoint_set_is_the_pinned_set(self):
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                findings = audit_endpoint_set(
                    (root / "main.tf").read_text(encoding="utf-8")
                )
                self.assertEqual(findings, [], "\n".join(findings))

    def test_endpoint_group_admits_nothing_from_the_database_tier(self):
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                findings = audit_endpoint_group_ingress(
                    (root / "main.tf").read_text(encoding="utf-8")
                )
                self.assertEqual(findings, [], "\n".join(findings))

    def test_both_platform_roots_declare_the_same_endpoints(self):
        sets = {}
        for root in PLATFORM_ROOTS:
            services, unresolved = endpoint_services(
                (root / "main.tf").read_text(encoding="utf-8")
            )
            self.assertEqual(unresolved, [], "\n".join(unresolved))
            sets[root.parent.name] = services
        self.assertEqual(
            sets["dev"], sets["prod"], "the two platform roots must stay identical"
        )


# ── Negative self-tests: each one is a way past the guard ─────────────────────
def _egress(body, name="database_all"):
    return f'resource "aws_vpc_security_group_egress_rule" "{name}" {{\n{body}}}\n'


class GuardCatchesEvasionTests(unittest.TestCase):
    def test_edge_egress_catches_original_all_outbound_rules(self):
        broad_rule = '  cidr_ipv4 = "0.0.0.0/0"\n  ip_protocol = "-1"\n'
        source = _egress("  security_group_id = aws_security_group.alb.id\n" + broad_rule, "alb_all")
        source += _egress(
            "  security_group_id = aws_security_group.vpc_endpoints[0].id\n" + broad_rule,
            "vpce_all",
        )
        findings = audit_edge_egress(source)
        self.assertIn("ALB egress must not use cidr_ipv4", findings)
        self.assertTrue(any("Interface endpoint egress" in finding for finding in findings))

    def test_catches_the_original_egress_defect(self):
        defect = _egress(
            "  security_group_id = aws_security_group.database.id\n"
            '  description       = "All outbound"\n'
            '  cidr_ipv4         = "0.0.0.0/0"\n'
            '  ip_protocol       = "-1"\n'
        )
        self.assertTrue(audit_database_egress(defect))

    def test_catches_a_cidr_from_a_variable_whose_default_is_open(self):
        text = _egress(
            "  security_group_id = aws_security_group.database.id\n"
            "  cidr_ipv4         = var.db_egress_cidr\n"
        )
        self.assertTrue(audit_database_egress(text, {"db_egress_cidr": '"0.0.0.0/0"'}))
        self.assertEqual(
            audit_database_egress(text, {"db_egress_cidr": '"10.0.0.0/16"'}), []
        )

    def test_reports_a_variable_with_no_declared_default_rather_than_passing(self):
        text = _egress(
            "  security_group_id = aws_security_group.database.id\n"
            "  cidr_ipv4         = var.db_egress_cidr\n"
        )
        findings = audit_database_egress(text, {})
        self.assertTrue(findings)
        self.assertIn("cannot be resolved offline", findings[0])

    def test_catches_the_two_halves_split(self):
        text = _egress(
            "  security_group_id = aws_security_group.database.id\n"
            '  cidr_ipv4         = "0.0.0.0/1"\n',
            name="db_lower",
        ) + _egress(
            "  security_group_id = aws_security_group.database.id\n"
            '  cidr_ipv4         = "128.0.0.0/1"\n',
            name="db_upper",
        )
        self.assertTrue(audit_database_egress(text))

    def test_sees_a_rule_whose_attributes_are_aligned_differently(self):
        text = _egress(
            "security_group_id=aws_security_group.database.id\n"
            '      cidr_ipv4   =   "0.0.0.0/0"\n'
        )
        self.assertTrue(audit_database_egress(text))

    def test_sees_the_database_group_through_a_local_or_variable(self):
        for reference in (
            "local.db_sg_id",
            "var.database_security_group_id",
            "module.net.db_sg",
        ):
            with self.subTest(reference=reference):
                text = _egress(
                    f"  security_group_id = {reference}\n"
                    '  cidr_ipv4         = "0.0.0.0/0"\n'
                )
                self.assertTrue(audit_database_egress(text))

    def test_sees_the_legacy_aggregate_resource_and_inline_blocks(self):
        aggregate = (
            'resource "aws_security_group_rule" "db_open" {\n'
            '  type              = "egress"\n'
            "  security_group_id = aws_security_group.database.id\n"
            '  cidr_blocks       = ["0.0.0.0/0"]\n'
            "}\n"
        )
        inline = (
            'resource "aws_security_group" "database" {\n'
            '  name_prefix = "x-db-"\n'
            "  egress {\n"
            "    from_port   = 0\n"
            "    to_port     = 0\n"
            '    protocol    = "-1"\n'
            '    cidr_blocks = ["0.0.0.0/0"]\n'
            "  }\n"
            "}\n"
        )
        self.assertTrue(audit_database_egress(aggregate))
        self.assertTrue(audit_database_egress(inline))

    def test_the_open_ipv6_range_is_a_finding(self):
        text = _egress(
            "  security_group_id = aws_security_group.database.id\n"
            '  cidr_ipv6         = "::/0"\n'
        )
        self.assertTrue(audit_database_egress(text))

    def test_an_open_rule_on_another_group_is_not_a_database_finding(self):
        text = _egress(
            "  security_group_id = aws_security_group.app.id\n"
            '  cidr_ipv4         = "0.0.0.0/0"\n',
            name="app_all",
        )
        self.assertEqual(audit_database_egress(text), [])

    # ── Route tables ──────────────────────────────────────────────────────────
    SHARED_TABLES = (
        'resource "aws_route_table" "private" {\n  vpc_id = aws_vpc.this.id\n}\n'
        'resource "aws_route" "private_nat" {\n'
        "  route_table_id         = aws_route_table.private[count.index].id\n"
        '  destination_cidr_block = "0.0.0.0/0"\n'
        "  nat_gateway_id         = aws_nat_gateway.this[count.index].id\n"
        "}\n"
    )

    def test_catches_the_original_nat_route_defect(self):
        text = self.SHARED_TABLES + (
            'resource "aws_route_table_association" "database" {\n'
            "  subnet_id      = aws_subnet.database[count.index].id\n"
            "  route_table_id = aws_route_table.private[0].id\n"
            "}\n"
        )
        findings = audit_database_routes(text)
        self.assertTrue(findings)
        self.assertIn("nat_gateway_id", findings[0])

    def test_catches_an_internet_gateway_route_added_to_the_database_table(self):
        text = (
            'resource "aws_route_table" "database" {\n  vpc_id = aws_vpc.this.id\n}\n'
            'resource "aws_route_table_association" "database" {\n'
            "  subnet_id      = aws_subnet.database[count.index].id\n"
            "  route_table_id = aws_route_table.database.id\n"
            "}\n"
            'resource "aws_route" "db_igw" {\n'
            "  route_table_id         = aws_route_table.database.id\n"
            '  destination_cidr_block = "0.0.0.0/0"\n'
            "  gateway_id             = aws_internet_gateway.this.id\n"
            "}\n"
        )
        self.assertTrue(audit_database_routes(text))

    def test_catches_a_default_route_in_an_inline_route_block(self):
        text = (
            'resource "aws_route_table" "database" {\n'
            "  vpc_id = aws_vpc.this.id\n"
            "  route {\n"
            '    cidr_block     = "0.0.0.0/0"\n'
            "    nat_gateway_id = aws_nat_gateway.this[0].id\n"
            "  }\n"
            "}\n"
        )
        text += (
            'resource "aws_route_table_association" "database" {\n'
            "  subnet_id      = aws_subnet.database[count.index].id\n"
            "  route_table_id = aws_route_table.database.id\n"
            "}\n"
        )
        findings = audit_database_routes(text)
        self.assertTrue(findings)
        self.assertIn("inline", findings[0])

    def test_a_default_route_on_a_table_no_database_subnet_uses_is_fine(self):
        text = self.SHARED_TABLES + (
            'resource "aws_route_table_association" "app" {\n'
            "  subnet_id      = aws_subnet.app[count.index].id\n"
            "  route_table_id = aws_route_table.private[0].id\n"
            "}\n"
        )
        self.assertEqual(audit_database_routes(text), [])

    def test_an_unresolvable_route_table_reference_is_reported(self):
        text = (
            'resource "aws_route_table_association" "database" {\n'
            "  subnet_id      = aws_subnet.database[count.index].id\n"
            "  route_table_id = local.db_route_table_id\n"
            "}\n"
        )
        findings = audit_database_routes(text)
        self.assertTrue(findings)
        self.assertIn("cannot resolve offline", findings[0])

    def test_sharing_the_private_tables_again_is_a_finding(self):
        text = self.SHARED_TABLES + (
            'resource "aws_route_table_association" "database" {\n'
            "  subnet_id      = aws_subnet.database[count.index].id\n"
            "  route_table_id = aws_route_table.private[0].id\n"
            "}\n"
        )
        self.assertTrue(audit_dedicated_database_route_table(text))

    # ── VPC endpoints ─────────────────────────────────────────────────────────
    @staticmethod
    def _endpoints(*suffixes):
        return "".join(
            f'resource "aws_vpc_endpoint" "e{i}" {{\n'
            f'  service_name = "com.amazonaws.${{var.region}}.{suffix}"\n'
            "}\n"
            for i, suffix in enumerate(suffixes)
        )

    def test_the_pinned_set_passes(self):
        self.assertEqual(
            audit_endpoint_set(self._endpoints(*sorted(EXPECTED_ENDPOINT_SERVICES))), []
        )

    def test_catches_the_dynamodb_endpoint_coming_back(self):
        text = self._endpoints(*sorted(EXPECTED_ENDPOINT_SERVICES), "dynamodb")
        findings = audit_endpoint_set(text)
        self.assertTrue(findings)
        self.assertIn("AWS ARCH-09", findings[0])

    def test_catches_an_unpinned_endpoint(self):
        text = self._endpoints(*sorted(EXPECTED_ENDPOINT_SERVICES), "kms")
        findings = audit_endpoint_set(text)
        self.assertTrue(any("not in the pinned set" in f for f in findings))

    def test_catches_a_pinned_endpoint_quietly_disappearing(self):
        text = self._endpoints(*sorted(EXPECTED_ENDPOINT_SERVICES - {"sts"}))
        findings = audit_endpoint_set(text)
        self.assertTrue(any("no longer declared" in f for f in findings))

    def test_a_service_name_it_cannot_read_is_reported(self):
        text = (
            'resource "aws_vpc_endpoint" "mystery" {\n'
            "  service_name = local.endpoint_service\n"
            "}\n"
        )
        findings = audit_endpoint_set(text)
        self.assertTrue(any("cannot resolve offline" in f for f in findings))

    def test_a_literal_region_in_the_service_name_is_still_read(self):
        text = (
            'resource "aws_vpc_endpoint" "s3" {\n'
            '  service_name = "com.amazonaws.us-east-1.dynamodb"\n'
            "}\n"
        )
        findings = audit_endpoint_set(text)
        self.assertTrue(any("AWS ARCH-09" in f for f in findings))

    # ── Endpoint group ingress ────────────────────────────────────────────────
    def test_catches_the_endpoint_rule_for_the_database_group(self):
        text = (
            'resource "aws_vpc_security_group_ingress_rule" "vpce_https_from_db" {\n'
            "  security_group_id            = aws_security_group.vpc_endpoints[0].id\n"
            "  referenced_security_group_id = aws_security_group.database.id\n"
            "  from_port                    = 443\n"
            "}\n"
        )
        self.assertTrue(audit_endpoint_group_ingress(text))

    def test_the_app_rule_on_the_endpoint_group_is_fine(self):
        text = (
            'resource "aws_vpc_security_group_ingress_rule" "vpce_https_from_app" {\n'
            "  security_group_id            = aws_security_group.vpc_endpoints[0].id\n"
            "  referenced_security_group_id = aws_security_group.app.id\n"
            "}\n"
        )
        self.assertEqual(audit_endpoint_group_ingress(text), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
