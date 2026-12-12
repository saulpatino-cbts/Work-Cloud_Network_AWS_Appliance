"""Offline guard: the origin-protection guard and its operator-facing statement
must stay wired and stay honest.

Board AWS ARCH-24 (#96) — the sibling notification that Azure was adding a
private-origin CI guard, a `300-validate` step and a README section, and asked
whether this appliance has the equivalent. It does, and did before the
notification arrived:

  * `scripts/ci/test_alb_ingress_restricted.py` asserts the origin-protection
    values in both platform roots and in the module defaults (board AWS ARCH-01,
    PR #85), and it is a step of `300-validate`.
  * `README.md` carries "CloudFront-only ALB ingress, and what it does and does
    not stop", which answers the notification's question 2 in writing: the ALB
    admits only the CloudFront origin-facing prefix list, that list covers every
    CloudFront distribution worldwide, and the WAF web ACL is attached to this
    deployment's distribution only — so an attacker's own distribution still
    reaches the app with no WAF in front of it. Closing that needs a secret
    origin header and is tracked separately (AWS ARCH-03, #72).

#96 therefore closed on evidence, not on a change. This guard is what keeps the
evidence true. Two ways the appliance could lose the protection silently, with
no Terraform edit at all, and both are what this file pins:

1. WIRING. A guard that is not run is not a guard. Every
   `scripts/ci/test_*.py` must have its own `python3 scripts/ci/<file>`
   invocation in `.github/workflows/300-validate.yml`. Dropping the step for
   `test_alb_ingress_restricted.py` would reopen ARCH-01 without touching a
   single `.tf` file, and no other check in this repository would notice.
2. STATEMENT. `README.md` must keep the phrases that carry the residual
   exposure. The restriction is a narrowing, not a complete control; a reader
   who is told only "ALB ingress is restricted to CloudFront" has been
   misinformed. Each pinned phrase is one fact an operator needs.

WHAT IT DOES NOT PROVE:

  * Nothing about a live account. No plan, no apply, no AWS call. It has not
    tried to reach an ALB and cannot show whether one answers.
  * Nothing about what `test_alb_ingress_restricted.py` itself asserts — that
    guard owns its own subject. This file only proves it is still run.
  * It checks that the step exists, not that the workflow succeeded, and not
    that `300-validate` is a required check on the branch. Branch protection is
    outside the repository tree.
  * It reads the README as text. Prose around a pinned phrase can still be
    rewritten into something misleading; the phrases are a tripwire, not a
    proof of meaning.

Python standard library only; no Terraform, no cloud, no network.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
CI_DIR = ROOT / "scripts" / "ci"
VALIDATE_WORKFLOW = ROOT / ".github" / "workflows" / "300-validate.yml"
README = ROOT / "README.md"

ORIGIN_GUARD = "test_alb_ingress_restricted.py"

# Each phrase is one fact the origin-protection paragraph has to keep. Losing
# any of them leaves a reader with a narrowing described as a control.
README_REQUIRED = (
    # the control, and its default
    "CloudFront-only ALB ingress, and what it does and does not stop",
    "restrict_alb_ingress_to_cloudfront",
    "com.amazonaws.global.cloudfront.origin-facing",
    # the residual exposure, in plain words
    "This is a narrowing, not the complete control",
    "ranges of *every* CloudFront distribution worldwide",
    "still reaches the app with no WAF in front of it",
    "secret origin header",
    # the escape hatch that removes the narrowing entirely
    "ALLOW_DIRECT_ALB_INGRESS",
)


def python_guards(directory=CI_DIR):
    """Every scripts/ci/test_*.py filename, sorted."""
    return sorted(path.name for path in directory.glob("test_*.py"))


def run_lines(workflow_text):
    """Every line of the workflow that is not a YAML comment. A `#` inside a
    shell command is kept: only a line whose first non-blank character is `#`
    is dropped."""
    return [
        line
        for line in workflow_text.splitlines()
        if not line.lstrip().startswith("#")
    ]


def wiring_findings(workflow_text, guards):
    """Guards with no `python3 scripts/ci/<file>` invocation in the workflow."""
    body = "\n".join(run_lines(workflow_text))
    findings = []
    for guard in guards:
        pattern = re.compile(
            r"python3?[ \t]+(?:\./)?scripts/ci/" + re.escape(guard) + r"(?![A-Za-z0-9_.])"
        )
        if not pattern.search(body):
            findings.append(
                f"{guard} has no `python3 scripts/ci/{guard}` step in "
                f"{VALIDATE_WORKFLOW.name}. A guard that is not run is not a "
                "guard: the finding it was written for can come back with the "
                "build still green."
            )
    return findings


def readme_findings(readme_text):
    return [
        f"README.md no longer contains {phrase!r}; without it the origin "
        "restriction reads as a complete control instead of a narrowing."
        for phrase in README_REQUIRED
        if phrase not in readme_text
    ]


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def test_every_python_guard_is_a_step_of_300_validate(self):
        guards = python_guards()
        self.assertIn(ORIGIN_GUARD, guards, f"{ORIGIN_GUARD} is gone from scripts/ci/")
        self.assertGreater(len(guards), 1, "no guards found to check")
        findings = wiring_findings(
            VALIDATE_WORKFLOW.read_text(encoding="utf-8"), guards
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_origin_guard_in_particular_is_wired(self):
        findings = wiring_findings(
            VALIDATE_WORKFLOW.read_text(encoding="utf-8"), [ORIGIN_GUARD]
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_readme_still_states_what_the_restriction_does_not_stop(self):
        findings = readme_findings(README.read_text(encoding="utf-8"))
        self.assertEqual(findings, [], "\n".join(findings))


# ─── Negative self-tests ─────────────────────────────────────────────────────

WORKFLOW = """name: "300 · Validate"
jobs:
  guardrails:
    steps:
      - name: ALB ingress restriction regression tests (ARCH-01)
        run: python3 scripts/ci/test_alb_ingress_restricted.py
      - name: KMS key policy guard
        run: python3 scripts/ci/test_kms_key_policy.py
"""


class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_the_real_shape_passes(self):
        self.assertEqual(
            wiring_findings(
                WORKFLOW, ["test_alb_ingress_restricted.py", "test_kms_key_policy.py"]
            ),
            [],
        )

    def test_a_guard_with_no_step_is_a_finding(self):
        findings = wiring_findings(WORKFLOW, ["test_waf_managed_rule_groups.py"])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("is not a guard", findings[0])

    def test_dropping_the_origin_step_is_a_finding(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_alb_ingress_restricted.py\n", ""
        )
        findings = wiring_findings(text, [ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(ORIGIN_GUARD, findings[0])

    def test_a_commented_out_step_does_not_count(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_alb_ingress_restricted.py",
            "      # - run: python3 scripts/ci/test_alb_ingress_restricted.py",
        )
        findings = wiring_findings(text, [ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)

    def test_a_step_mentioning_the_guard_only_in_its_name_does_not_count(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - name: scripts/ci/test_alb_ingress_restricted.py\n"
            "        run: echo skipped\n"
        )
        findings = wiring_findings(text, [ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)

    def test_a_longer_filename_does_not_satisfy_a_shorter_one(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python3 scripts/ci/test_kms_key_policy_extra.py\n"
        )
        findings = wiring_findings(text, ["test_kms_key_policy.py"])
        self.assertEqual(len(findings), 1, findings)

    def test_plain_python_and_a_leading_dot_slash_both_count(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: python ./scripts/ci/test_kms_key_policy.py\n"
        )
        self.assertEqual(wiring_findings(text, ["test_kms_key_policy.py"]), [])

    def test_a_multiline_run_block_counts(self):
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: |\n"
            "          set -euo pipefail\n"
            "          python3 scripts/ci/test_kms_key_policy.py\n"
        )
        self.assertEqual(wiring_findings(text, ["test_kms_key_policy.py"]), [])

    # ─── the README statement ────────────────────────────────────────────────

    def test_a_readme_that_drops_the_residual_exposure_is_a_finding(self):
        text = "\n".join(
            phrase
            for phrase in README_REQUIRED
            if phrase != "This is a narrowing, not the complete control"
        )
        findings = readme_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("narrowing", findings[0])

    def test_a_readme_with_every_phrase_passes(self):
        self.assertEqual(readme_findings("\n".join(README_REQUIRED)), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
