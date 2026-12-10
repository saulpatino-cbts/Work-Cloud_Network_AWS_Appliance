"""Offline guard: the ALB security group must never grow an unconditional 0.0.0.0/0 ingress rule.

AWS ARCH-01: the ALB accepted 80 and 443 from the whole internet, so anyone who
learned its DNS name reached the app around CloudFront and the WAF web ACL
attached to the distribution. The fix admits 443 only from the AWS-managed
CloudFront origin-facing prefix list, and keeps the open pair behind
var.restrict_alb_ingress_to_cloudfront for a deployment that intentionally runs
without CloudFront. This test fails if an open rule ever loses that gate, if the
prefix-list rule disappears, or if the escape hatch stops defaulting to closed.

No Terraform, no cloud: it reads the two platform roots as text.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
PLATFORM_ROOTS = (
    ROOT / "infra" / "terraform" / "environments" / "dev" / "platform",
    ROOT / "infra" / "terraform" / "environments" / "prod" / "platform",
)
TOGGLE = "restrict_alb_ingress_to_cloudfront"
OPEN_WORLD = ('cidr_ipv4         = "0.0.0.0/0"', 'cidr_ipv6')
BLOCK = re.compile(
    r'^resource "(?P<type>[^"]+)" "(?P<name>[^"]+)" \{\n(?P<body>.*?)^\}$',
    re.MULTILINE | re.DOTALL,
)


def alb_ingress_blocks(text):
    """Every aws_vpc_security_group_ingress_rule attached to the ALB security group."""
    return [
        (match.group("name"), match.group("body"))
        for match in BLOCK.finditer(text)
        if match.group("type") == "aws_vpc_security_group_ingress_rule"
        and "security_group_id = aws_security_group.alb.id" in match.group("body")
    ]


def open_to_the_world(body):
    return any(marker in body for marker in OPEN_WORLD)


def gated_off_by_default(body):
    # count = var.restrict_alb_ingress_to_cloudfront ? 0 : 1 — created only when
    # the operator deliberately turns the restriction off.
    return re.search(rf"count\s*=\s*var\.{TOGGLE}\s*\?\s*0\s*:\s*1", body) is not None


class AlbIngressRestrictionTests(unittest.TestCase):
    def test_every_open_alb_ingress_rule_is_gated(self):
        for root in PLATFORM_ROOTS:
            text = (root / "main.tf").read_text(encoding="utf-8")
            blocks = alb_ingress_blocks(text)
            self.assertTrue(blocks, f"no ALB ingress rules found in {root}")
            for name, body in blocks:
                if open_to_the_world(body):
                    with self.subTest(root=root.parent.name, rule=name):
                        self.assertTrue(
                            gated_off_by_default(body),
                            f"{name} opens the ALB to 0.0.0.0/0 unconditionally; "
                            f"gate it on var.{TOGGLE} (ARCH-01)",
                        )

    def test_cloudfront_prefix_list_rule_is_present_and_default_on(self):
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                text = (root / "main.tf").read_text(encoding="utf-8")
                self.assertIn("com.amazonaws.global.cloudfront.origin-facing", text)
                prefix_rules = [
                    name
                    for name, body in alb_ingress_blocks(text)
                    if "prefix_list_id" in body
                    and re.search(rf"count\s*=\s*var\.{TOGGLE}\s*\?\s*1\s*:\s*0", body)
                ]
                self.assertEqual(len(prefix_rules), 1, "expected exactly one gated prefix-list rule")

    def test_toggle_is_declared_and_defaults_to_restricted(self):
        for root in PLATFORM_ROOTS:
            with self.subTest(root=root.parent.name):
                text = (root / "variables.tf").read_text(encoding="utf-8")
                match = re.search(
                    rf'variable "{TOGGLE}" \{{(.*?)^\}}$', text, re.MULTILINE | re.DOTALL
                )
                self.assertIsNotNone(match, f"var.{TOGGLE} is not declared")
                self.assertRegex(match.group(1), r"default\s*=\s*true")

    def test_guard_catches_the_original_defect(self):
        # The pre-fix configuration, verbatim, must fail the check above.
        defect = (
            'resource "aws_vpc_security_group_ingress_rule" "alb_https" {\n'
            "  security_group_id = aws_security_group.alb.id\n"
            '  description       = "HTTPS from the internet"\n'
            '  cidr_ipv4         = "0.0.0.0/0"\n'
            '  from_port         = 443\n'
            '  to_port           = 443\n'
            '  ip_protocol       = "tcp"\n'
            "}\n"
        )
        blocks = alb_ingress_blocks(defect)
        self.assertEqual(len(blocks), 1)
        _, body = blocks[0]
        self.assertTrue(open_to_the_world(body))
        self.assertFalse(gated_off_by_default(body))


if __name__ == "__main__":
    unittest.main(verbosity=2)
