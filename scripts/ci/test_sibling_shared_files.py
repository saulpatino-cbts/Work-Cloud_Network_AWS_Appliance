"""The gate for AWS #159: the files shared with the Azure appliance are intact.

Offline. No network, no token, no sibling checkout required -- so it has no
"could not reach the sibling" state to mishandle, which is the failure this
repository has now seen four times (the core's skipped-but-green
`370-registry-cleanup` runs; the deleted `gitleaks` job reporting "no leaks"
after scanning zero commits; `Docker Build Image` skipped on main; the Azure
peer-encryption read that needed a third "unreadable" verdict).

What it refuses to let through:

  1. A shared file whose bytes no longer match the digest recorded in
     `sibling_shared_files.py`. This is the real catch: an editor who does not
     know the file is shared gets a red build naming the sibling.
  2. A shared file that has been deleted while still listed.
  3. A file that declares its own byte-identity marker but is absent from the
     manifest -- the manifest cannot shrink past the one file that announces
     itself. One, not eleven: see BYTE_IDENTITY_MARKER in the manifest for why
     the phrase is not loosened to catch more.
  4. An empty manifest, or a manifest whose rows carry no reason. A guard that
     reads nothing must fail, not pass.
  5. The loss of the paragraph in `sibling_shared_files.py` that says that
     file is itself shared and is the one copy the digests cannot cover.

What it does NOT prove, and no local test can: that the Azure appliance's
copies still match. `sibling_shared_files.py` carries that reasoning and the
`--sibling` command that does the real comparison from a checkout.
"""

from pathlib import Path
import re
import sys
import unittest


sys.path.insert(0, str(Path(__file__).resolve().parent))

import sibling_shared_files as shared  # noqa: E402


#: A recorded digest: 16 groups of 4 hex characters. Grouped for the
#: detect-secrets reason the manifest's docstring gives; the pattern
#: pins the full 64 characters either way, so a shortened digest fails.
GROUPED_SHA256 = re.compile(r"\A[0-9a-f]{4}(?:-[0-9a-f]{4}){15}\Z")

#: Spelled out here rather than imported from the module under test. The first
#: draft read the sentence from a constant in `sibling_shared_files.py` and
#: compared it against that same file's text, so rewriting both copies passed
#: -- a guard checking a file against itself. Asserted against the module
#: DOCSTRING, not its source, so a constant carrying the words cannot satisfy
#: it either.
SELF_SHARED_SENTENCE = "This file is itself shared with the sibling."


class SharedFileManifestTests(unittest.TestCase):
    def test_the_manifest_is_not_empty(self):
        # A guard over an empty list passes vacuously. Say so out loud.
        self.assertTrue(
            shared.SHARED_WITH_SIBLING,
            "the shared-file manifest is empty, so every other assertion here "
            "is vacuous (AWS #159)",
        )

    def test_every_row_is_a_digest_and_a_reason(self):
        for relative, row in sorted(shared.SHARED_WITH_SIBLING.items()):
            with self.subTest(path=relative):
                recorded, why = row
                self.assertRegex(recorded, GROUPED_SHA256)
                self.assertTrue(
                    why.strip(),
                    "a manifest row with no reason is an assertion that the file "
                    "is shared, not evidence of it",
                )

    def test_every_shared_file_still_matches_its_recorded_digest(self):
        problems = shared.verify_local_copies()
        self.assertEqual(
            problems,
            [],
            "\n\n"
            + "\n".join(problems)
            + "\n\nThese files are copies. The sibling appliance holds the same "
            "bytes at the same path; see scripts/ci/sibling_shared_files.py.",
        )

    def test_a_file_that_declares_the_marker_cannot_leave_the_manifest(self):
        # The one file that announces its own sharing in the exact phrase is
        # discovered rather than listed, so dropping it from the manifest
        # fails here. The other ten have no such signal, and the phrase is
        # deliberately not loosened to catch more -- BYTE_IDENTITY_MARKER in
        # the manifest explains which workflow comments a looser phrase would
        # sweep in, and why those files must NOT be byte-identical.
        marked = shared.discover_marked_files()
        self.assertTrue(
            marked,
            "no file carries the byte-identity marker any more; the line in "
            "resolve_rollback_target.py is the only in-file statement that a "
            "shared file here is shared (AWS #159)",
        )
        missing = sorted(marked - set(shared.SHARED_WITH_SIBLING))
        self.assertEqual(
            missing,
            [],
            "these files say they are kept byte-identical with the sibling but "
            "are not in SHARED_WITH_SIBLING, so nothing checks them: %r" % missing,
        )

    def test_the_manifest_says_it_is_itself_shared_and_uncheckable(self):
        # The one copy the digests cannot cover. If this paragraph goes, the
        # next editor has nothing telling them this file is shared either --
        # which is the exact defect AWS #159 reports about the resolver.
        self.assertIn(SELF_SHARED_SENTENCE, shared.__doc__ or "")

    def test_the_sibling_comparison_fails_closed_when_it_cannot_read(self):
        # A comparison that cannot reach the sibling must not come back empty.
        # `370-registry-cleanup` is why this is asserted and not assumed.
        self.assertNotEqual(
            shared.compare_with_sibling(
                Path(__file__).resolve().parent / "no-such-sibling-checkout"
            ),
            [],
            "compare_with_sibling() reported no problems for a sibling path "
            "that does not exist, which is a green check over nothing",
        )

    def test_the_sibling_comparison_reports_a_missing_file_rather_than_skipping(self):
        # The second unreadable case: the path exists but holds none of the
        # shared files. Every row must be reported, none silently passed over.
        problems = shared.compare_with_sibling(Path(__file__).resolve().parent)
        self.assertEqual(
            len([p for p in problems if "missing in the sibling checkout" in p]),
            len(shared.SHARED_WITH_SIBLING),
            "a sibling checkout missing every shared file must produce one "
            "problem per file: %r" % problems,
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
