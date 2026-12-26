"""Tests for check_alb_origin_certificate.py and for its wiring into every
workflow that plans the workload root (board AWS R-004, #57)."""

import io
import json
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_alb_origin_certificate as checker  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
PLAN_WORKFLOWS = ("210-deploy.yml", "350-drift-dev.yml", "360-drift-prod.yml")


def describe(status="ISSUED", domain="origin.contoso.com", sans=None):
    return {
        "Certificate": {
            "Status": status,
            "DomainName": domain,
            "SubjectAlternativeNames": sans if sans is not None else [domain],
        }
    }


class CoverageTests(unittest.TestCase):
    def test_exact_name_passes(self):
        self.assertEqual(checker.check(describe(), "origin.contoso.com"), [])

    def test_hostname_is_case_insensitive(self):
        self.assertEqual(checker.check(describe(domain="Origin.Contoso.com"), "ORIGIN.contoso.com"), [])

    def test_san_entry_passes(self):
        document = describe(domain="www.contoso.com", sans=["www.contoso.com", "origin.contoso.com"])
        self.assertEqual(checker.check(document, "origin.contoso.com"), [])

    def test_wildcard_covers_one_label_only(self):
        document = describe(domain="*.contoso.com")
        self.assertEqual(checker.check(document, "origin.contoso.com"), [])
        self.assertTrue(checker.check(document, "a.origin.contoso.com"))
        self.assertTrue(checker.check(document, "contoso.com"))

    def test_other_name_fails(self):
        errors = checker.check(describe(domain="www.contoso.com"), "origin.contoso.com")
        self.assertTrue(any("does not cover" in error for error in errors))

    def test_not_issued_fails(self):
        errors = checker.check(describe(status="PENDING_VALIDATION"), "origin.contoso.com")
        self.assertTrue(any("not ISSUED" in error for error in errors))

    def test_alb_name_is_rejected_as_unmatchable(self):
        errors = checker.check(describe(), "cna-dev-alb-1.us-east-1.elb.amazonaws.com")
        self.assertTrue(errors)

    def test_invalid_hostname_fails(self):
        for value in ("", "https://origin.contoso.com", "*.contoso.com", "origin.contoso.com.", "origin"):
            with self.subTest(value=value):
                self.assertTrue(checker.check(describe(), value))

    def test_empty_or_invalid_input_fails_closed(self):
        for raw in ("", "not json", "{}", '{"Certificate": null}'):
            with self.subTest(raw=raw):
                code = checker.main(["x", "origin.contoso.com"], io.StringIO(raw))
                self.assertEqual(code, 1)

    def test_main_passes_on_covering_certificate(self):
        code = checker.main(["x", "origin.contoso.com"], io.StringIO(json.dumps(describe())))
        self.assertEqual(code, 0)


class WorkflowWiringTests(unittest.TestCase):
    """Every workload plan exports the origin hostname, and every input
    validation that precedes one runs the coverage check."""

    def test_every_workload_plan_exports_the_origin_hostname(self):
        for name in PLAN_WORKFLOWS:
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            workload_plans = len(re.findall(r'-var="alb_certificate_arn=\$\{ALB_CERTIFICATE_ARN\}"', text))
            exports = text.count('export TF_VAR_alb_origin_domain_name="$ALB_ORIGIN_DOMAIN_NAME"')
            with self.subTest(workflow=name):
                self.assertGreater(workload_plans, 0)
                self.assertEqual(exports, workload_plans)

    def test_every_input_validation_runs_the_coverage_check(self):
        for name in (*PLAN_WORKFLOWS, "100-validate-prereqs.yml"):
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertIn("scripts/ci/check_alb_origin_certificate.py", text)
                self.assertIn("vars.CNA_ALB_ORIGIN_DOMAIN_NAME", text)

    def test_hostname_never_travels_as_a_cli_var(self):
        for name in PLAN_WORKFLOWS:
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            with self.subTest(workflow=name):
                self.assertNotIn("-var=alb_origin_domain_name", text)
                self.assertNotIn('-var="alb_origin_domain_name', text)


if __name__ == "__main__":
    unittest.main()
