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

#96 was therefore resolved on evidence, not by a change. This guard is what
keeps the evidence true. Two ways the appliance could lose the protection silently, with
no Terraform edit at all, and both are what this file pins:

1. WIRING. A guard that is not run is not a guard. Every `scripts/ci/test_*`
   guard, Python and shell alike, must have its own real invocation in
   `.github/workflows/300-validate.yml` — `python3 scripts/ci/<file>` or
   `bash scripts/ci/<file>` — in a step that can still fail the build.
   Dropping the step for `test_alb_ingress_restricted.py` would reopen ARCH-01
   without touching a single `.tf` file, and no other check here would notice.
   Four ways of leaving the text while killing the check are findings too:
   `continue-on-error: true` on the step, an `if:` condition on the step,
   `|| true` after the command, and — for a shell guard — `bash -n`, which
   parses the file and runs nothing. The workflow writes `bash -n` and `bash`
   on the same paths, so the two forms have to be told apart.
2. STATEMENT. `README.md` must keep the phrases that carry the residual
   exposure. The restriction is a narrowing, not a complete control; a reader
   who is told only "ALB ingress is restricted to CloudFront" has been
   misinformed. Each pinned phrase is one fact an operator needs.

WHAT IT DOES NOT PROVE:

  * Nothing about a live account. No plan, no apply, no AWS call. It has not
    tried to reach an ALB and cannot show whether one answers.
  * Nothing about what `test_alb_ingress_restricted.py` itself asserts — that
    guard owns its own subject. This file only proves it is still run.
  * It checks that the step exists and is not neutralized in one of the four
    ways above, not that the workflow succeeded, not that the job holding the
    step is reachable from the workflow's triggers, and not that `300-validate`
    is a required check on the branch. Branch protection is outside the tree.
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
    # the residual exposure, in plain words. The wording moved when AWS
    # ARCH-13 (#82) landed: the prefix list is still only a narrowing, but
    # what closes the gap is now the secret origin header rather than
    # nothing, so the README says so and these phrases follow it.
    "this is a narrowing, not the whole control",
    "ranges of *every* CloudFront distribution worldwide",
    "with no WAF in front of them",
    "secret origin header",
    # the two controls are a pair; a README that drops this reads as though
    # either one alone were sufficient.
    "neither is sufficient alone",
    # the escape hatch that removes the narrowing entirely
    "ALLOW_DIRECT_ALB_INGRESS",
)


def all_guards(directory=CI_DIR):
    """Every scripts/ci/test_* guard, Python and shell, sorted.

    The shell guards are in scope deliberately: `300-validate` runs four of
    them, and an inventory that globbed `test_*.py` alone would have let
    `test_verify_image_signature.sh` be dropped in silence — the exact failure
    this file exists to prevent."""
    return sorted(
        path.name
        for path in directory.iterdir()
        if path.is_file()
        and path.name.startswith("test_")
        and path.suffix in (".py", ".sh")
    )


def interpreter(guard):
    """How the workflow must invoke this guard so that it can fail the build."""
    return "python3" if guard.endswith(".py") else "bash"


def invocation_pattern(guard):
    """A real run of the guard.

    `bash -n <file>` is a SYNTAX check, not a run, and must not satisfy the
    wiring requirement: the workflow uses both forms on the same files, so the
    pattern admits no flags between the interpreter and the path."""
    if guard.endswith(".py"):
        head = r"python3?[ \t]+"
    else:
        head = r"bash[ \t]+"
    return re.compile(
        head + r"(?:\./)?scripts/ci/" + re.escape(guard) + r"(?![A-Za-z0-9_.-])"
    )


STEP_START = re.compile(r"^(?P<indent>[ \t]*)-[ \t]")
# Ways to leave the text of a step in place while making it unable to fail.
NEUTRALIZERS = (
    (re.compile(r"(?m)^[ \t]*continue-on-error[ \t]*:[ \t]*true\b"), "continue-on-error: true"),
    (re.compile(r"(?m)^[ \t]*if[ \t]*:"), "an `if:` condition"),
)
SWALLOWED = re.compile(r"\|\|[ \t]*(true|:)[ \t]*$")


def _steps(workflow_text):
    """Yield the text of each YAML list item, so a step can be judged whole.

    Lines whose first non-blank character is `#` are dropped first: a
    commented-out step is not a step. A `#` inside a shell command survives,
    because it does not start the line."""
    lines = [
        line for line in workflow_text.splitlines() if not line.lstrip().startswith("#")
    ]
    current, indent = [], None
    for line in lines:
        match = STEP_START.match(line)
        if match and (indent is None or len(match.group("indent")) <= len(indent)):
            if current:
                yield "\n".join(current)
            current, indent = [line], match.group("indent")
        elif current:
            current.append(line)
    if current:
        yield "\n".join(current)


def wiring_findings(workflow_text, guards):
    """Guards with no step that actually runs them and can fail the build."""
    findings = []
    steps = list(_steps(workflow_text))
    for guard in guards:
        pattern = invocation_pattern(guard)
        running = [step for step in steps if pattern.search(step)]
        if not running:
            findings.append(
                f"{guard} has no `{interpreter(guard)} scripts/ci/{guard}` step "
                f"in {VALIDATE_WORKFLOW.name}. A guard that is not run is not a "
                "guard: the finding it was written for can come back with the "
                "build still green."
            )
            continue
        for step in running:
            for probe, label in NEUTRALIZERS:
                if probe.search(step):
                    findings.append(
                        f"{guard} is invoked in a step carrying {label}, so it "
                        "cannot fail the build. Leaving the text in place while "
                        "neutralizing the step is the same outcome as deleting it."
                    )
            for line in step.splitlines():
                if pattern.search(line) and SWALLOWED.search(line):
                    findings.append(
                        f"{guard}'s exit status is swallowed by `|| true`, so it "
                        "cannot fail the build."
                    )
    return findings


def readme_findings(readme_text):
    # Whitespace is collapsed on both sides before matching. The README is
    # hard-wrapped, so a required phrase can straddle a line break: the
    # ARCH-13 rewrite split "with no WAF in front of them" across two lines
    # and the literal-substring form of this check then reported a phrase
    # missing that was plainly there. Collapsing makes the guard pin the
    # sentence rather than the column it happens to wrap at.
    haystack = " ".join(readme_text.split())
    return [
        f"README.md no longer contains {phrase!r}; without it the origin "
        "restriction reads as a complete control instead of a narrowing."
        for phrase in README_REQUIRED
        if " ".join(phrase.split()) not in haystack
    ]


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def test_every_guard_is_a_step_of_300_validate(self):
        guards = all_guards()
        self.assertIn(ORIGIN_GUARD, guards, f"{ORIGIN_GUARD} is gone from scripts/ci/")
        self.assertTrue(
            any(name.endswith(".sh") for name in guards),
            "the shell guards vanished from scripts/ci/, or the glob stopped "
            "seeing them — either way this test would go vacuous",
        )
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
      - name: Image signature parser regression cases
        run: |
          bash -n scripts/ci/test_verify_image_signature.sh
          bash scripts/ci/test_verify_image_signature.sh
"""


class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_the_real_shape_passes(self):
        self.assertEqual(
            wiring_findings(
                WORKFLOW,
                [
                    "test_alb_ingress_restricted.py",
                    "test_kms_key_policy.py",
                    "test_verify_image_signature.sh",
                ],
            ),
            [],
        )

    def test_a_shell_guard_only_syntax_checked_is_a_finding(self):
        # `bash -n` parses the file and runs nothing. The workflow writes both
        # forms on the same path, so the pattern has to tell them apart.
        text = (
            "jobs:\n  g:\n    steps:\n"
            "      - run: bash -n scripts/ci/test_verify_image_signature.sh\n"
        )
        findings = wiring_findings(text, ["test_verify_image_signature.sh"])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("bash scripts/ci/", findings[0])

    def test_a_shell_guard_with_no_step_at_all_is_a_finding(self):
        findings = wiring_findings(WORKFLOW, ["test_resolve_byo_ai_config.sh"])
        self.assertEqual(len(findings), 1, findings)

    def test_continue_on_error_neutralizes_a_step(self):
        text = WORKFLOW.replace(
            "      - name: ALB ingress restriction regression tests (ARCH-01)\n",
            "      - name: ALB ingress restriction regression tests (ARCH-01)\n"
            "        continue-on-error: true\n",
        )
        findings = wiring_findings(text, [ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("continue-on-error: true", findings[0])

    def test_an_if_condition_neutralizes_a_step(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_alb_ingress_restricted.py\n",
            "        if: github.ref == 'refs/heads/never'\n"
            "        run: python3 scripts/ci/test_alb_ingress_restricted.py\n",
        )
        findings = wiring_findings(text, [ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("`if:` condition", findings[0])

    def test_a_swallowed_exit_status_is_a_finding(self):
        text = WORKFLOW.replace(
            "        run: python3 scripts/ci/test_alb_ingress_restricted.py\n",
            "        run: python3 scripts/ci/test_alb_ingress_restricted.py || true\n",
        )
        findings = wiring_findings(text, [ORIGIN_GUARD])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("swallowed by `|| true`", findings[0])

    def test_a_neutralizer_on_a_different_step_is_not_a_finding(self):
        # The step boundary has to be real, or every `if:` in the file would
        # condemn every guard.
        text = WORKFLOW.replace(
            "      - name: KMS key policy guard\n",
            "      - name: KMS key policy guard\n        if: always()\n",
        )
        self.assertEqual(wiring_findings(text, [ORIGIN_GUARD]), [])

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
            if phrase != "this is a narrowing, not the whole control"
        )
        findings = readme_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("narrowing", findings[0])

    def test_a_required_phrase_split_across_a_line_break_still_counts(self):
        # Guards the collapse in readme_findings: without it, hard-wrapping
        # the README silently drops a pin.
        wrapped = "\n".join(
            phrase.replace(" ", "\n  ", 1) for phrase in README_REQUIRED
        )
        self.assertEqual(readme_findings(wrapped), [])

    def test_a_readme_with_every_phrase_passes(self):
        self.assertEqual(readme_findings("\n".join(README_REQUIRED)), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
