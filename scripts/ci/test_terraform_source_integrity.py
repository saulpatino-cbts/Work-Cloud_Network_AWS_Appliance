"""The Terraform tree holds nothing the other guards cannot read (AWS #140).

Every other guard under `scripts/ci/` that asserts a security property of
`infra/terraform` reads the configuration as HCL text. That reading is only
sound while the tree contains nothing else. This guard holds the tree to that,
once, for all of them:

1. **No override and no JSON configuration.** Terraform merges `override.tf`
   and `*_override.tf` over the files it has already read, and parses
   `*.tf.json` as a first-class format. Both were confirmed by execution to be
   invisible to all fifteen HCL guards in this repository -- an
   `aws_vpc_security_group_egress_rule` to `0.0.0.0/0` on the database tier
   declared in a `.tf.json`, and an `aws_iam_policy` granting `"Action": "*"`
   declared in a `main_override.tf`, each left every guard green. The
   appliance has no legitimate use for either format, so they are refused
   rather than parsed: refusing is both simpler than a second parser and
   stronger than one, because it cannot be out of date with Terraform.

2. **No block that is declared and never instantiated.** `count = 0` and an
   empty `for_each` leave a resource in the source and out of the plan. Every
   guard that asks whether a protective resource is DECLARED is satisfied by
   one. `scripts/ci/test_refuse_destructive_plan.py` already refuses the two
   meta-arguments on the deploy-identity resources it protects; this extends
   the same rule to the whole tree, where it costs nothing because the
   appliance writes no literal `count = 0`.

3. **Every guard that discovers `.tf` files does it through the shared
   reader.** A guard that globs `*.tf` itself is a guard that will not notice
   the next override file. `scripts/ci/tf_source.py` raises on one.

What this does NOT cover, stated so the next reader does not assume it: a
`.tf` file whose content is legitimate HCL but whose *values* defeat a
control is the business of the individual guards, not this one. Nor does this
guard read `terraform plan`; it is a source-tree check and says nothing about
what is deployed.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
CI_DIR = Path(__file__).resolve().parent

#: A guard discovering Terraform files for itself, instead of asking
#: `tf_source`. Matched against the guard's source text.
SELF_GLOB = re.compile(r'(?:rglob|glob)\(\s*(?:f?["\'])[^"\']*\*\.tf(?:\.json)?["\']')

#: Guards allowed to glob for themselves, each with the reason. Keep this
#: empty unless a guard genuinely needs a different file set -- an entry here
#: is a guard that will not see the next override file.
SELF_GLOB_EXEMPT = {
    # Reads *every* file under infra/terraform by suffix, including the
    # formats this guard refuses, precisely so that a forbidden file does not
    # escape its token inventory while this guard is being fixed.
    "test_cloudfront_managed_policies.py": "inventories every suffix, not just .tf",
    "test_waf_managed_rule_groups.py": "inventories every suffix, not just .tf",
}


def guard_sources():
    return sorted(
        path
        for path in CI_DIR.iterdir()
        if path.is_file() and path.name.startswith("test_") and path.suffix == ".py"
    )


class ForbiddenFormatTests(unittest.TestCase):
    def test_the_tree_holds_no_override_or_json_configuration(self):
        findings = tf_source.forbidden_source_findings(TERRAFORM_DIR, root=ROOT)
        self.assertEqual(
            findings,
            [],
            "Terraform would read these and no guard in scripts/ci/ would:\n  "
            + "\n  ".join(findings),
        )

    def test_the_reader_itself_refuses_them(self):
        """Without this the check above passes on a reader that never raises."""
        with self.assertRaises(tf_source.ForbiddenTerraformSource):
            tf_source.terraform_files(FIXTURES_WITH_OVERRIDE)

    def test_the_tree_is_not_empty(self):
        """Without this every assertion here passes on a vanished directory."""
        self.assertGreater(len(tf_source.terraform_files(TERRAFORM_DIR)), 10)


class NeverInstantiatedTests(unittest.TestCase):
    def test_no_block_is_declared_and_never_instantiated(self):
        findings = []
        for path in tf_source.terraform_files(TERRAFORM_DIR):
            findings += tf_source.never_instantiated(
                tf_source.read(path), path.relative_to(ROOT).as_posix()
            )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_detector_sees_count_zero(self):
        text = 'resource "aws_s3_bucket_public_access_block" "a" {\n  count = 0\n}\n'
        self.assertEqual(1, len(tf_source.never_instantiated(text)))

    def test_the_detector_sees_an_empty_for_each(self):
        for empty in ("[]", "{}", "[ ]", "{ }"):
            text = f'resource "aws_wafv2_web_acl_association" "a" {{\n  for_each = {empty}\n}}\n'
            self.assertEqual(1, len(tf_source.never_instantiated(text)), empty)

    def test_a_real_count_is_not_reported(self):
        text = (
            'resource "aws_vpc_security_group_ingress_rule" "a" {\n'
            "  count = var.restrict ? 1 : 0\n}\n"
        )
        self.assertEqual([], tf_source.never_instantiated(text))

    def test_a_count_zero_inside_a_comment_is_not_reported(self):
        text = 'resource "aws_s3_bucket" "a" {\n  /*\n  count = 0\n  */\n}\n'
        self.assertEqual([], tf_source.never_instantiated(text))


class SharedReaderTests(unittest.TestCase):
    def test_every_terraform_guard_discovers_files_through_tf_source(self):
        findings = []
        for path in guard_sources():
            if path.name == Path(__file__).name:
                # This file carries the probe pattern itself as a literal.
                continue
            text = tf_source.read(path)
            if not SELF_GLOB.search(text):
                continue
            if path.name in SELF_GLOB_EXEMPT:
                continue
            findings.append(
                f"{path.name} globs for Terraform files itself instead of "
                "calling tf_source.terraform_files(). A guard that does its "
                "own discovery does not raise on the override or .tf.json "
                "file it cannot read, so its green result covers less of the "
                "configuration than it claims."
            )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_exemption_list_names_only_guards_that_exist(self):
        """An exemption for a deleted guard is an exemption nobody will notice."""
        names = {path.name for path in guard_sources()}
        stale = sorted(set(SELF_GLOB_EXEMPT) - names)
        self.assertEqual(stale, [], f"exempted guards that no longer exist: {stale}")

    def test_the_self_glob_probe_actually_matches_something(self):
        """Without this the sweep above passes on a regex that matches nothing."""
        self.assertTrue(SELF_GLOB.search('for p in d.rglob("*.tf"):'))
        self.assertTrue(SELF_GLOB.search("sorted(d.glob('*.tf'))"))
        self.assertFalse(SELF_GLOB.search('d.glob("*.yml")'))


FIXTURES_WITH_OVERRIDE = None


def _make_fixture():
    """A throwaway tree holding one override file, for the negative test."""
    import tempfile

    directory = Path(tempfile.mkdtemp(prefix="tf-source-integrity-"))
    (directory / "main.tf").write_text('resource "null_resource" "a" {}\n', encoding="utf-8")
    (directory / "main_override.tf").write_text(
        'resource "null_resource" "a" {}\n', encoding="utf-8"
    )
    return directory


if __name__ == "__main__":
    FIXTURES_WITH_OVERRIDE = _make_fixture()
    unittest.main(verbosity=2)
else:  # imported, e.g. by a test runner
    FIXTURES_WITH_OVERRIDE = _make_fixture()
