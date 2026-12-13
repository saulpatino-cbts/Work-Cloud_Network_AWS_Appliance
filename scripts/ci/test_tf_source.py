"""Regression cases for the shared Terraform reader (AWS #140).

`scripts/ci/tf_source.py` is now the single reader behind every guard that
parses `infra/terraform`, so a defect here is a defect in all of them at once.
The cases below are the ones that were got wrong somewhere before: the Azure
sibling's first comment-stripper was a single regex and swallowed whole files
on `patterns_to_match = ["/*"]` and on a comment mentioning `/auth/*`, and this
repository's deploy-role guard stripped only `#`.
"""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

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
    """Mixed endings in a repository with no `.gitattributes`."""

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


if __name__ == "__main__":
    unittest.main(verbosity=2)
