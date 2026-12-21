"""The optional Route 53-validated CloudFront certificate stays optional and narrow (AWS #51).

TODO.md T-109 asked for a Route 53 + ACM validation flow, default off. The
customer owns DNS and certificates in their own account, so the existing path
(a us-east-1 certificate ARN they issue themselves) stays the default. This
guard pins the shape of the second path:

1. `route53_zone_id` defaults to null in the security module and in both
   workload roots, and both roots pass it to the module.
2. It is mutually exclusive with `acm_certificate_arn`, requires CloudFront,
   and must be a bare zone ID.
3. The certificate and its validation waiter use the `aws.us_east_1` provider,
   because CloudFront accepts ACM certificates only from us-east-1; the
   certificate is DNS-validated; every resource is gated on the zone ID.
4. CloudFront is given the VALIDATION resource's ARN, so it is never pointed at
   a certificate that is still pending.
5. The only record written is ACM's validation record. No other
   `aws_route53_record` exists in the tree (no alias for the custom domain:
   that stays with the DNS owner), and the deploy role may change only CNAME
   records whose name starts with "_", in Terraform and in both PowerShell
   copies.

Static only. That ACM issues the certificate and CloudFront accepts it is the
live step after a customer supplies a zone.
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
SECURITY = "modules/security"
WORKLOAD_ROOTS = ("environments/dev/workload", "environments/prod/workload")

SOURCES = {}

RESOURCE_HEADER = re.compile(r'(?m)^resource[ \t]+"(?P<first>[^"]+)"[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
VARIABLE_HEADER = re.compile(r'(?m)^variable[ \t]+"(?P<first>[^"]+)"[ \t]*\{')
MODULE_HEADER = re.compile(r'(?m)^module[ \t]+"(?P<first>[^"]+)"[ \t]*\{')
LOCALS_HEADER = re.compile(r"(?m)^locals[ \t]*\{")
GATE = "local.managed_certificate ? 1 : 0"


def setUpModule():
    for relative, text in tf_source.terraform_sources(TERRAFORM_DIR).items():
        SOURCES[relative] = tf_source.strip_comments(text)


def code(directory):
    return "\n".join(text for relative, text in sorted(SOURCES.items()) if relative.startswith(directory + "/"))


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


def conditions(body):
    return [re.sub(r"\s+", " ", c) for c in re.findall(r"(?m)^[ \t]*condition[ \t]*=[ \t]*(.+?)[ \t]*$", body)]


class CloudFrontCertificateValidationTests(unittest.TestCase):
    def test_zone_id_is_off_by_default_everywhere(self):
        for directory in (SECURITY,) + WORKLOAD_ROOTS:
            body = only(code(directory), VARIABLE_HEADER, "route53_zone_id")
            self.assertEqual(attribute(body, "default"), "null", directory)
        for root in WORKLOAD_ROOTS:
            module = only(code(root), MODULE_HEADER, "security")
            self.assertEqual(attribute(module, "route53_zone_id"), "var.route53_zone_id", root)

    def test_inputs_are_mutually_exclusive_and_shaped(self):
        found = conditions(only(code(SECURITY), VARIABLE_HEADER, "route53_zone_id"))
        self.assertIn("var.route53_zone_id == null || var.acm_certificate_arn == null", found)
        self.assertIn("var.route53_zone_id == null || var.enable_cloudfront", found)
        self.assertIn('var.route53_zone_id == null || can(regex("^[A-Z0-9]{1,32}$", var.route53_zone_id))', found)
        pairing = conditions(only(code(SECURITY), VARIABLE_HEADER, "custom_domain_name"))
        self.assertIn(
            '!var.enable_cloudfront || (var.custom_domain_name == "") '
            "== (var.acm_certificate_arn == null && var.route53_zone_id == null)",
            pairing,
        )

    def test_certificate_is_us_east_1_dns_validated_and_gated(self):
        text = code(SECURITY)
        certificate = only(text, RESOURCE_HEADER, "aws_acm_certificate", "cloudfront")
        self.assertEqual(attribute(certificate, "provider"), "aws.us_east_1")
        self.assertEqual(attribute(certificate, "validation_method"), '"DNS"')
        self.assertEqual(attribute(certificate, "domain_name"), "lower(var.custom_domain_name)")
        self.assertIsNone(attribute(certificate, "subject_alternative_names"), "one name, one validation record")
        validation = only(text, RESOURCE_HEADER, "aws_acm_certificate_validation", "cloudfront")
        self.assertEqual(attribute(validation, "provider"), "aws.us_east_1")
        record = only(text, RESOURCE_HEADER, "aws_route53_record", "cloudfront_certificate_validation")
        self.assertEqual(attribute(record, "zone_id"), "var.route53_zone_id")
        for label, body in (("certificate", certificate), ("validation", validation), ("record", record)):
            self.assertEqual(attribute(body, "count"), GATE, label)
        gate = [b for _, b in tf_source.blocks(text, LOCALS_HEADER) if "managed_certificate" in b]
        self.assertEqual(len(gate), 1)
        self.assertEqual(
            attribute(gate[0], "managed_certificate"), "var.enable_cloudfront && var.route53_zone_id != null"
        )

    def test_cloudfront_waits_for_the_validated_certificate(self):
        bodies = [b for _, b in tf_source.blocks(code(SECURITY), LOCALS_HEADER) if "viewer_certificate_arn" in b]
        self.assertEqual(len(bodies), 1)
        self.assertEqual(
            attribute(bodies[0], "viewer_certificate_arn"),
            "local.managed_certificate ? aws_acm_certificate_validation.cloudfront[0].certificate_arn "
            ": var.acm_certificate_arn",
        )

    def test_no_other_route53_record_is_written(self):
        records = []
        for relative, text in SOURCES.items():
            for match, _ in tf_source.blocks(text, RESOURCE_HEADER):
                if match.group("first") == "aws_route53_record":
                    records.append("%s:%s" % (relative, match.group("second")))
        self.assertEqual(records, ["%s/main.tf:cloudfront_certificate_validation" % SECURITY])

    def test_deploy_role_may_only_write_underscore_cnames(self):
        identity = SOURCES["modules/identity/main.tf"]
        self.assertRegex(
            identity,
            r'Sid\s*=\s*"Route53CertificateValidationRecords"[\s\S]*?"route53:ChangeResourceRecordSets"'
            r'[\s\S]*?"ForAllValues:StringEquals"[\s\S]*?"route53:ChangeResourceRecordSetsRecordTypes"'
            r'[\s\S]*?\["CNAME"\][\s\S]*?"ForAllValues:StringLike"'
            r'[\s\S]*?"route53:ChangeResourceRecordSetsNormalizedRecordNames"[\s\S]*?\["_\*"\]',
        )
        script = tf_source.normalise_newlines(SCRIPT.read_text(encoding="utf-8"))
        self.assertRegex(
            script,
            r'Sid\s*=\s*"Route53CertificateValidationRecords"[\s\S]*?"route53:ChangeResourceRecordSets"'
            r'[\s\S]*?"ForAllValues:StringEquals"[\s\S]*?"route53:ChangeResourceRecordSetsRecordTypes"'
            r'[\s\S]*?"CNAME"[\s\S]*?"ForAllValues:StringLike"'
            r'[\s\S]*?"route53:ChangeResourceRecordSetsNormalizedRecordNames"[\s\S]*?"_\*"',
        )
        for label, text in (("identity", identity), ("script", script)):
            self.assertNotIn('"route53:*"', text, label)
            unconditioned = re.findall(r'"route53:ChangeResourceRecordSets"', text)
            # Once in the conditioned bootstrap/deploy statement; the script
            # also lists it once in the boundary ceiling.
            self.assertLessEqual(len(unconditioned), 2 if label == "script" else 1, label)


if __name__ == "__main__":
    unittest.main()
