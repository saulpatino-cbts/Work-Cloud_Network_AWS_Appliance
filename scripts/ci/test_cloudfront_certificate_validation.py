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
   that stays with the DNS owner).
6. The deploy role's only Route 53 write exists only when a zone is named, in
   Terraform and in the bootstrap script alike, and is scoped to that one
   hosted zone and to `_*.<custom_domain_name>` CNAMEs; the script splices the
   same statement into the inline policy and the boundary.
7. The workflows reach the zone path: every domain/certificate preflight
   (100, 210, 350, 360) accepts the domain with exactly one of
   CNA_CLOUDFRONT_CERTIFICATE_ARN or CNA_ROUTE53_ZONE_ID, and every workload
   plan step exports TF_VAR_route53_zone_id only when the variable is set,
   never as a -var on the command line.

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
WORKFLOWS = ROOT / ".github" / "workflows"
# Workflow -> (env-var prefix in its preflight, number of workload plan steps).
PREFLIGHTS = {
    "100-validate-prereqs.yml": ("CNA_", 0),
    "210-deploy.yml": ("", 3),
    "350-drift-dev.yml": ("", 1),
    "360-drift-prod.yml": ("", 1),
}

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

    def test_deploy_role_route53_write_is_conditional_and_zone_scoped(self):
        identity = SOURCES["modules/identity/main.tf"]
        self.assertEqual(len(re.findall(r'"route53:ChangeResourceRecordSets"', identity)), 1)
        self.assertNotIn('"route53:*"', identity)
        branch = re.search(
            r"var\.route53_zone_id == null \? \[\] : \[\s*\{([\s\S]*?)\n      \},\s*\]\)",
            identity,
        )
        self.assertIsNotNone(branch, "the Route 53 write is no longer emitted only when route53_zone_id is set")
        body = branch.group(1)
        self.assertRegex(body, r'Sid\s*=\s*"Route53CertificateValidationRecords"')
        self.assertIn('"route53:ChangeResourceRecordSets"', body)
        self.assertEqual(
            attribute(body, "Resource"),
            '["arn:${data.aws_partition.current.partition}:route53:::hostedzone/${var.route53_zone_id}"]',
        )
        self.assertRegex(body, r'"route53:ChangeResourceRecordSetsRecordTypes"\s*=\s*\["CNAME"\]')
        self.assertRegex(
            body,
            r'"route53:ChangeResourceRecordSetsNormalizedRecordNames"\s*=\s*'
            r'\["_\*\.\$\{lower\(var\.custom_domain_name\)\}"\]',
        )
        for root in WORKLOAD_ROOTS:
            module = only(code(root), MODULE_HEADER, "identity")
            self.assertEqual(attribute(module, "route53_zone_id"), "var.route53_zone_id", root)
            self.assertEqual(attribute(module, "custom_domain_name"), "var.custom_domain_name", root)

    def test_bootstrap_route53_write_is_conditional_and_zone_scoped(self):
        script = tf_source.normalise_newlines(SCRIPT.read_text(encoding="utf-8"))
        self.assertEqual(len(re.findall(r'"route53:ChangeResourceRecordSets"', script)), 1)
        self.assertNotIn('"route53:*"', script)
        block = re.search(r"(?m)^\$certificateValidationStatements = @\(\n([\s\S]*?)\n\)$", script)
        self.assertIsNotNone(block, "$certificateValidationStatements is gone")
        body = block.group(1)
        self.assertRegex(body, r"^\s*if \(\$Route53ZoneId\) \{")
        self.assertIn('"route53:ChangeResourceRecordSets"', body)
        self.assertIn('@("arn:${partition}:route53:::hostedzone/${Route53ZoneId}")', body)
        self.assertRegex(body, r'"route53:ChangeResourceRecordSetsRecordTypes"\s*=\s*@\("CNAME"\)')
        self.assertIn('"route53:ChangeResourceRecordSetsNormalizedRecordNames" = @("_*.$CustomDomainName")', body)
        # Spliced into the inline bootstrap policy AND the boundary: a grant
        # the boundary does not also allow is denied. The boundary copy drops
        # statement Sids to stay under IAM's size limit (AWS #200).
        self.assertEqual(script.count(") + $iamScopedStatements + $certificateValidationStatements\n"), 1)
        self.assertEqual(
            script.count(
                ") + @(Remove-StatementSid -Statements ($iamScopedStatements + $certificateValidationStatements))\n"
            ),
            1,
        )
        self.assertRegex(script, r"\$CustomDomainName = \$CustomDomainName\.Trim\(\)\.ToLowerInvariant\(\)")
        self.assertRegex(script, r"(?m)^\s*\[string\]\$Route53ZoneId = \"\",?$")



def workflow_steps(text):
    """(name, body) for every `- name:` step in a workflow."""
    starts = [m.start() for m in re.finditer(r"(?m)^ {6}- name: ", text)]
    for k, start in enumerate(starts):
        end = starts[k + 1] if k + 1 < len(starts) else len(text)
        body = text[start:end]
        yield body.split("\n", 1)[0].split("- name: ", 1)[1].strip(), body


class WorkflowsReachTheZonePath(unittest.TestCase):
    def test_preflights_take_the_zone_instead_of_the_certificate(self):
        for name, (prefix, plans) in PREFLIGHTS.items():
            text = tf_source.normalise_newlines((WORKFLOWS / name).read_text(encoding="utf-8"))
            zone, domain, arn = ("$" + prefix + v for v in ("ROUTE53_ZONE_ID", "CUSTOM_DOMAIN_NAME", "CLOUDFRONT_CERTIFICATE_ARN"))
            with self.subTest(workflow=name):
                self.assertIn("%sROUTE53_ZONE_ID: ${{ vars.CNA_ROUTE53_ZONE_ID }}" % prefix, text)
                branch = re.search(
                    r'(?m)^( +)if \[\[ -n "%s" \]\]; then\n([\s\S]*?)\n\1elif \[\[ -n "%s" \|\| -n "%s" \]\]; then\n'
                    % tuple(map(re.escape, (zone, domain, arn))),
                    text,
                )
                self.assertIsNotNone(branch, "the zone branch must come first and the pair check must be its elif")
                check = branch.group(2)
                # Zone set: the ARN must be empty, the domain present and valid,
                # and the zone a bare ID, or the preflight fails.
                for clause in (
                    '-n "%s"' % arn,
                    '-z "%s"' % domain,
                    '! "%s" =~ ^([A-Za-z0-9]' % domain,
                    '! "%s" =~ ^[A-Z0-9]{1,32}$' % zone,
                ):
                    self.assertIn(clause, check)
                self.assertRegex(check, r"FAILED=1|exit 1")
                # One preflight branch, plus (unprefixed workflows) one export per plan step.
                self.assertEqual(text.count('if [[ -n "%s" ]]; then\n' % zone), 1 + (0 if prefix else plans))

    def test_plan_steps_export_the_zone_only_when_set(self):
        for name, (_, plans) in PREFLIGHTS.items():
            text = tf_source.normalise_newlines((WORKFLOWS / name).read_text(encoding="utf-8"))
            with self.subTest(workflow=name):
                # Never on a command line, in any step.
                self.assertNotRegex(text, r"-var[= ]\"?route53_zone_id")
                self.assertNotRegex(text, r"TF_VAR_route53_zone_id: ")
                steps = [body for _, body in workflow_steps(text) if 'custom_domain_name=${CUSTOM_DOMAIN_NAME}' in body]
                self.assertEqual(len(steps), plans)
                for body in steps:
                    self.assertIn("ROUTE53_ZONE_ID: ${{ vars.CNA_ROUTE53_ZONE_ID }}", body)
                    self.assertIn('ROUTE53_ZONE_ID=$(optional_var "$ROUTE53_ZONE_ID")', body)
                    self.assertRegex(
                        body,
                        r'(?m)^( +)if \[\[ -n "\$ROUTE53_ZONE_ID" \]\]; then\n\1  export TF_VAR_route53_zone_id="\$ROUTE53_ZONE_ID"\n\1fi\n',
                    )
                    # The export precedes the plan that must see it.
                    self.assertLess(body.index("export TF_VAR_route53_zone_id"), body.index("terraform plan"))


if __name__ == "__main__":
    unittest.main()
