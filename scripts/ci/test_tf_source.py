"""Regression cases for the shared Terraform reader (AWS #140).

`scripts/ci/tf_source.py` is now the single reader behind every guard that
parses `infra/terraform`, so a defect here is a defect in all of them at once.
The cases below are the ones that were got wrong somewhere before: the Azure
sibling's first comment-stripper was a single regex and swallowed whole files
on `patterns_to_match = ["/*"]` and on a comment mentioning `/auth/*`, and this
repository's deploy-role guard stripped only `#`.
"""

import io
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import terraform_roots  # noqa: E402
import tf_source  # noqa: E402


def live(text):
    """The code of `text`, with comments blanked and whitespace collapsed."""
    return " ".join(tf_source.strip_comments(text).split())


class CommentTests(unittest.TestCase):
    def test_a_hash_comment_is_blanked(self):
        self.assertEqual(live("a = 1 # b = 2"), "a = 1")

    def test_a_double_slash_comment_is_blanked(self):
        self.assertEqual(live("a = 1 // b = 2"), "a = 1")

    def test_a_single_line_block_comment_is_blanked(self):
        self.assertEqual(live("a = 1 /* b = 2 */ c = 3"), "a = 1 c = 3")

    def test_a_multi_line_block_comment_is_blanked(self):
        text = "x = 0\n/*\npermissions_boundary = local.b\n*/\ny = 1\n"
        self.assertEqual(live(text), "x = 0 y = 1")

    def test_offsets_and_line_numbers_survive_stripping(self):
        text = "a = 1\n/* two\nthree */\nb = 2\n"
        stripped = tf_source.strip_comments(text)
        self.assertEqual(len(stripped), len(text))
        self.assertEqual(len(stripped.splitlines()), len(text.splitlines()))
        self.assertEqual(stripped.splitlines()[3], "b = 2")

    def test_an_unterminated_block_comment_runs_to_the_end(self):
        """Terraform rejects the file outright; reading none of it as live is
        the only safe reading, and it must not read as live code."""
        self.assertEqual(live("a = 1\n/* b = 2\nc = 3\n"), "a = 1")


class QuoteAwarenessTests(unittest.TestCase):
    """The traps that broke the sibling's first attempt."""

    def test_a_string_containing_a_block_comment_opener_is_not_a_comment(self):
        text = 'patterns_to_match = ["/*"]\ncidr_ipv4 = "0.0.0.0/0"\n'
        self.assertIn('cidr_ipv4 = "0.0.0.0/0"', tf_source.strip_comments(text))

    def test_a_comment_mentioning_a_glob_path_does_not_swallow_the_file(self):
        text = '# the /auth/* path is public\ncidr_ipv4 = "0.0.0.0/0"\n'
        self.assertIn('cidr_ipv4 = "0.0.0.0/0"', tf_source.strip_comments(text))

    def test_a_hash_inside_a_string_is_not_a_comment(self):
        self.assertEqual(live('a = "x#y"\nb = 1\n'), 'a = "x#y" b = 1')

    def test_a_brace_in_a_comment_does_not_open_a_block(self):
        text = 'resource "aws_s3_bucket" "a" {\n  # {\n  acl = "private"\n}\n'
        bodies = [body for _match, body in tf_source.blocks(text)]
        self.assertEqual(1, len(bodies))
        self.assertIn('acl = "private"', bodies[0])

    def test_a_brace_in_a_heredoc_does_not_open_a_block(self):
        text = (
            'resource "aws_iam_policy" "a" {\n'
            "  policy = <<-JSON\n    { \"Statement\": [] }\n  JSON\n"
            '  name = "p"\n}\n'
        )
        bodies = [body for _match, body in tf_source.blocks(text)]
        self.assertEqual(1, len(bodies))
        self.assertIn('name = "p"', bodies[0])


class NewlineTests(unittest.TestCase):
    """Mixed endings, whatever a checkout was pinned to."""

    def test_crlf_becomes_lf(self):
        self.assertEqual(tf_source.normalise_newlines("a\r\nb\r\n"), "a\nb\n")

    def test_a_lone_cr_becomes_lf(self):
        self.assertEqual(tf_source.normalise_newlines("a\rb"), "a\nb")

    def test_stripping_gives_the_same_answer_under_either_ending(self):
        lf = "x = 0\n/*\ny = 1\n*/\nz = 2\n"
        self.assertEqual(
            live(tf_source.normalise_newlines(lf)),
            live(tf_source.normalise_newlines(lf.replace("\n", "\r\n"))),
        )


class ForbiddenSourceTests(unittest.TestCase):
    def setUp(self):
        import shutil
        import tempfile

        self.dir = Path(tempfile.mkdtemp(prefix="tf-source-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        (self.dir / "main.tf").write_text('resource "null_resource" "a" {}\n', encoding="utf-8")

    def test_a_clean_tree_lists_its_tf_files(self):
        self.assertEqual(
            [p.name for p in tf_source.terraform_files(self.dir)], ["main.tf"]
        )

    def test_each_forbidden_name_is_refused(self):
        for name in (
            "override.tf",
            "main_override.tf",
            "extra.tf.json",
            "override.tf.json",
            "main_override.tf.json",
        ):
            with self.subTest(name=name):
                path = self.dir / name
                path.write_text("{}\n", encoding="utf-8")
                self.addCleanup(path.unlink, True)
                self.assertEqual(
                    [p.name for p in tf_source.forbidden_sources(self.dir)], [name]
                )
                with self.assertRaises(tf_source.ForbiddenTerraformSource):
                    tf_source.terraform_files(self.dir)
                path.unlink()

    def test_a_nested_forbidden_file_is_refused(self):
        nested = self.dir / "environments" / "dev"
        nested.mkdir(parents=True)
        (nested / "zz.tf.json").write_text("{}\n", encoding="utf-8")
        with self.assertRaises(tf_source.ForbiddenTerraformSource):
            tf_source.terraform_files(self.dir)

    def test_a_downloaded_module_copy_is_not_the_appliance_s_configuration(self):
        cache = self.dir / ".terraform" / "modules" / "x"
        cache.mkdir(parents=True)
        (cache / "override.tf").write_text("{}\n", encoding="utf-8")
        (cache / "cached.tf").write_text("\n", encoding="utf-8")
        self.assertEqual(tf_source.forbidden_sources(self.dir), [])
        self.assertEqual(
            [p.name for p in tf_source.terraform_files(self.dir)], ["main.tf"]
        )

    def test_the_finding_says_which_file_and_why(self):
        (self.dir / "zz.tf.json").write_text("{}\n", encoding="utf-8")
        findings = tf_source.forbidden_source_findings(self.dir, root=self.dir)
        self.assertEqual(1, len(findings))
        self.assertIn("zz.tf.json", findings[0])
        self.assertIn("never open it", findings[0])


class RootDiscoveryTests(unittest.TestCase):
    """AWS #149: one answer to "which directories is Terraform run in?".

    The tree is built here rather than read from `infra/terraform`, so these
    cases say what the rule IS, not what today's four roots happen to be.
    """

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)

    def write(self, relative, text=""):
        path = self.dir / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
        return path

    def roots(self):
        return [
            p.resolve().relative_to(self.dir.resolve()).as_posix()
            for p in tf_source.terraform_roots(self.dir)
        ]

    def test_a_called_directory_is_a_module_and_the_caller_is_a_root(self):
        self.write("env/dev/main.tf", 'module "m" {\n  source = "../../modules/m"\n}\n')
        self.write("modules/m/main.tf", "variable \"x\" {}\n")
        self.assertEqual(self.roots(), ["env/dev"])

    def test_a_json_only_root_is_discovered(self):
        """`.tf.json` matches no `*.tf` glob and Terraform loads it anyway.

        The integrity guard refuses the format repo-wide; it can only do so
        for a directory discovery has seen.
        """
        self.write("env/dev/main.tf", "\n")
        self.write("env/json/main.tf.json", "{}\n")
        self.assertEqual(self.roots(), ["env/dev", "env/json"])

    def test_a_commented_out_module_call_does_not_demote_a_root(self):
        """The dangerous direction: a comment excusing a root from validation."""
        self.write("env/dev/main.tf", "\n")
        self.write(
            "modules/m/main.tf",
            '# module "m" { source = "../../env/dev" }\n'
            '/* module "n" { source = "../../env/dev" } */\n',
        )
        self.assertEqual(self.roots(), ["env/dev", "modules/m"])

    def test_a_registry_source_does_not_make_a_local_directory_a_module(self):
        self.write("env/dev/main.tf", 'module "v" {\n  source = "a/b/c"\n}\n')
        self.assertEqual(self.roots(), ["env/dev"])

    def test_a_module_whose_only_caller_is_gone_becomes_a_root(self):
        """Loud and correct: it is no longer a module, so it needs a lock file."""
        self.write("modules/m/main.tf", "\n")
        self.assertEqual(self.roots(), ["modules/m"])

    def test_the_provider_download_cache_is_not_configuration(self):
        self.write("env/dev/main.tf", "\n")
        self.write("env/dev/.terraform/modules/x/main.tf", "\n")
        self.assertEqual(self.roots(), ["env/dev"])


class RootDiscoveryCliTests(unittest.TestCase):
    """`scripts/ci/terraform_roots.py` is how `300-validate.yml` asks."""

    def run_cli(self, *arguments):
        return subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parent / "terraform_roots.py"), *arguments],
            capture_output=True,
            text=True,
            timeout=120,
        )

    def test_it_prints_every_root_the_reader_finds(self):
        completed = self.run_cli()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(
            completed.stdout.split("\n")[:-1],
            [
                root.resolve().relative_to(tf_source.ROOT).as_posix()
                for root in tf_source.terraform_roots()
            ],
        )

    def test_the_output_carries_no_carriage_return(self):
        """`read -r` keeps one, and `terraform -chdir=<dir>\r` then fails with
        'The filename, directory name, or volume label syntax is incorrect'.
        CI is Linux and would never show it."""
        completed = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parent / "terraform_roots.py")],
            capture_output=True,
            timeout=120,
        )
        self.assertNotIn(b"\r", completed.stdout)

    def test_discovering_nothing_exits_1_with_empty_stdout(self):
        """A caller looping over an empty list would validate nothing and
        report success. Proven by calling `main` with discovery returning no
        root at all (the platform roots carry a suite since AWS #217, so the
        real tree no longer gives an empty `--with-tests` list)."""
        stream = io.StringIO()
        with mock.patch.object(tf_source, "terraform_roots", return_value=[]):
            status = terraform_roots.main(["terraform_roots.py", "--with-tests"], stream)
        self.assertEqual(status, 1)
        self.assertEqual(stream.getvalue(), "")

    def test_with_tests_lists_exactly_the_platform_roots(self):
        """AWS #217: the platform roots carry `tests/byo_egress.tftest.hcl`
        and 300-validate runs `terraform test` over this list."""
        stream = io.StringIO()
        self.assertEqual(
            terraform_roots.main(["terraform_roots.py", "--with-tests"], stream), 0
        )
        self.assertEqual(
            stream.getvalue().split(),
            [
                "infra/terraform/environments/dev/platform",
                "infra/terraform/environments/prod/platform",
            ],
        )

    def test_an_unknown_argument_is_refused(self):
        stream = io.StringIO()
        self.assertEqual(
            terraform_roots.main(["terraform_roots.py", "--all"], stream), 2
        )
        self.assertEqual(stream.getvalue(), "")


if __name__ == "__main__":
    unittest.main(verbosity=2)
