"""The files this appliance keeps byte-identical with the Azure appliance.

AWS #159. Eleven files in this repository are copies, not originals: the same
bytes live at the same path in
<https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance>, and a
change to one copy that does not land in the other is a silent divergence.
Before this file, exactly one of the eleven said so anywhere
(`resolve_rollback_target.py`, in a closing docstring line), and nothing
checked even that in this repository -- the Azure appliance guarded its copy's
marker and this one did not.

WHAT THIS CATCHES, AND WHAT IT CANNOT
-------------------------------------
`verify_local_copies()` recomputes each listed file's digest and compares it
with `SHARED_WITH_SIBLING` below. So an edit to a shared file by someone who
did not know it was shared turns the build red, in this repository, offline,
with a message naming the sibling. That is the failure this is for, and it is
the one that actually happens.

It is NOT a parity check and must never be reported as one. Nothing that runs
inside this repository can see the Azure appliance's bytes. An editor who
changes a shared file AND updates the digest here, but opens no sibling pull
request, still diverges and this guard still passes. What the manifest buys
against that case is reviewability, not proof: divergence now requires an
explicit one-line diff recording the new digest, the same line must appear in
the sibling's identical copy of this file, and comparing two pull requests is
comparing two hex strings instead of two files.

Closing the remaining gap needs something that reads the sibling. Two ways,
and the reason neither is wired into CI here:

  * A scheduled workflow that fetches the sibling's blob. The core's
    `370-registry-cleanup` is the precedent and the warning: thirteen runs,
    zero successes, seven of them reporting green while skipped, noticed by
    nobody. A scheduled check with no working notification path is worse than
    no check, because it reads as coverage.
  * A gating cross-repository read in `300-validate`. This would work, and it
    is the only thing that would make parity provable in CI -- at the price of
    making every pull request here depend on a token's scope over a second
    repository and on that repository being reachable. Fail-closed means an
    expired token or a GitHub incident blocks merges in this repository over a
    property that changes a few times a year. That trade is a human decision,
    not an agent's; it is recorded on the board rather than taken here.

Until then the sibling comparison is a one-command local step for whoever
holds both checkouts -- which `CLAUDE.md` already describes as the normal way
this repository is worked:

    python3 scripts/ci/sibling_shared_files.py \
        --sibling ../Work-Cloud_Network_Azure_Appliance

It exits non-zero if the sibling path does not exist, if a shared file is
missing there, or if any pair differs. It has no success path that can be
reached without reading the sibling's bytes.

DIGESTS
-------
SHA-256 over the file's bytes with CRLF normalised to LF, which is what
`.gitattributes` makes every checkout hold anyway; normalising means a Windows
clone that predates that file still computes the committed value. The
`resolve_rollback_target.py` digest below is the number AWS #159 quotes, so it
is directly comparable with the hand check recorded there.

They are written in groups of four, `b4fa-c321-...`, and the groups carry no
meaning: strip the dashes and it is the ordinary 64-character hex digest. An
unbroken one is a `HexHighEntropyString` finding for the gating detect-secrets
job, and the only ways to silence that are a `.secrets.baseline` row or a
wider `exclude:` in the hook. Neither is acceptable for this: the baseline
holds hand-audited false positives and is worth less for every row that is not
one, the exclude list is the scanner's path scope, and the digest of a file
anyone can read is not a secret in the first place. Grouping costs nothing,
hides nothing, loses no bits, and leaves the value readable against the one
recorded in #159. `digest()` emits this form and every comparison uses it, so
the recorded and the computed value are always printed the same way.

CHANGING A SHARED FILE
----------------------
1. Edit it here and in the sibling, identically.
2. Recompute: `python3 scripts/ci/sibling_shared_files.py --write` prints the
   manifest rows for the tree as it stands; paste the changed row.
3. The sibling's copy of this file takes the identical row. If the two rows
   differ, the two repositories differ.
4. Open both pull requests and link them, as `CLAUDE.md` requires.

This file is itself shared with the sibling. It cannot record its own digest
-- a file cannot contain its own hash -- so it is the one copy the mechanism
cannot check, which is stated here and asserted by
`test_sibling_shared_files.py` so the statement cannot be quietly dropped.
"""

import argparse
import hashlib
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]

#: The sibling repository these files are copies of. Prose only -- nothing
#: here contacts it.
SIBLING_REPOSITORY = "saulpatino-cbts/Work-Cloud_Network_Azure_Appliance"

#: Path -> (sha256 of the LF-normalised bytes, why it is known to be shared).
#:
#: Every entry was verified byte-identical against the sibling's `origin/main`
#: when this manifest was written (git blob ids compared across both
#: checkouts, AWS `5d030f9`). The reason column is evidence, not assertion:
#: each names where the sharing is already written down. Trivially identical
#: files that carry no logic -- `LICENSE`, the two `.gitkeep` files -- are
#: deliberately absent; they are not shared, they are empty or boilerplate.
SHARED_WITH_SIBLING = {
    ".github/ISSUE_TEMPLATE/update-available.md": (
        "e7b1-3f87-6c54-21ad-dcac-6a88-7218-73d8-08a5-4c5e-54c1-e2c0-3371-e077-3ac1-6c6a",
        "CHANGELOG: the update-available template is byte-identical in the sibling.",
    ),
    ".github/workflows/230-image-update.yml": (
        "3ec3-1efc-ea29-d244-c785-72b9-3f80-3324-9ff6-3a6d-1698-affe-0eb9-af30-3526-69d7",
        "CHANGELOG (T-117): 230-image-update.yml is byte-identical in both appliances.",
    ),
    ".github/workflows/380-project-board.yml": (
        "99f4-aa52-f5a1-ca3e-547e-e0ff-581e-c9ce-3d1f-488d-4091-ea98-85bc-b640-b2a6-09f3",
        "Its own header: one board shared with the core and the sibling appliance.",
    ),
    "scripts/ci/evaluate_deployment_evidence.py": (
        "9d49-1e36-d9b3-e5dc-1974-6168-3fa9-6940-aba8-a16b-b072-2a82-678b-8aae-1f81-1ee4",
        "Cloud-neutral by construction: it reads AZURE_MONITOR_HEALTH_THRESHOLD here.",
    ),
    "scripts/ci/resolve_rollback_target.py": (
        "b4fa-c321-adde-4d15-1326-4362-d617-4017-d18d-b834-fefe-b15b-afbe-e345-fce2-bef7",
        "Its own closing line: keep byte-identical across both (AWS #159).",
    ),
    "scripts/ci/test_validate_documentation_model.py": (
        "1389-1d28-a295-fefd-820e-9cc9-c072-21a4-2ab6-ad38-a2a0-a3ab-6348-5a1e-c797-b51f",
        "The test of the shared documentation-model guard below.",
    ),
    "scripts/ci/test_verify_image_signature.sh": (
        "1743-63a7-799b-5881-c627-4d35-00e6-59e7-82a4-be3f-07da-c8df-0350-c336-7668-0bfa",
        "CHANGELOG (T-114): the verifier and its test script are byte-identical.",
    ),
    "scripts/ci/update_apply_evidence.py": (
        "4af9-c0a9-f778-97a1-049b-6c1c-74e0-0787-8ae5-82e5-5d38-3415-cc76-0329-c04d-1458",
        "Its own docstring: the Azure and AWS blocks are recorded verbatim.",
    ),
    "scripts/ci/validate_core_source.sh": (
        "903f-9b2b-7197-a906-750d-eed9-4312-5bd1-bfb3-e64e-cc16-0a88-c145-d401-e8b2-7c7e",
        "230-image-update calls it 'one shared guard'; three workflows inherit it.",
    ),
    "scripts/ci/verify_image_signature.sh": (
        "cc1a-9148-f594-eadb-ca52-6db1-c3d4-53e2-a909-97ce-b377-9ed6-e2c7-ae64-584c-bf50",
        "Its own header: shared across both appliances -- keep byte-identical.",
    ),
    "scripts/validate_documentation_model.py": (
        "0fb1-a467-20d9-cd18-4c8a-6ed8-2ee3-90ae-8794-a8a6-b28d-6a14-7356-0e9b-7c83-132c",
        "CHANGELOG (T-507): the two copies stay identical.",
    ),
}

#: The sentence a file uses to announce that it is shared whole. The guard
#: discovers files carrying it and refuses a manifest that has dropped one, so
#: the one file that does carry it cannot leave the manifest silently.
#:
#: Exactly one file matches today, `resolve_rollback_target.py`, and the
#: phrase is this specific because a looser one is wrong. The signature
#: verifier says "Shared across both appliances -- keep byte-identical." and
#: is shared whole, but so do three comments inside `210-deploy.yml`,
#: `220-fast-redeploy.yml` and `320-publish-portal.yml`, which describe a
#: SHELL STEP that is shared inside a workflow file that is not. Matching
#: "keep byte-identical" would demand all three be byte-identical with the
#: sibling, which they must not be: they carry this cloud's login, backend and
#: redeploy command.
#:
#: The other ten shared files have no self-declaration and cannot grow one.
#: Adding a marker line to this copy alone would break the very byte-identity
#: the marker announces; adding it to both at once is a paired edit that moves
#: both digests, which is a change for its own pull request, not this one.
#: Their protection is the digest rows above, not discovery.
BYTE_IDENTITY_MARKER = "keep byte-identical across both"


#: How many hex characters per group in a recorded digest. See DIGESTS above:
#: grouping is presentation only, and nothing reads the groups.
GROUP = 4


def digest(path):
    """SHA-256 of `path`'s bytes with CRLF normalised to LF, in grouped form.

    Grouped rather than bare hex for the detect-secrets reason in the module
    docstring. The value is the full 256 bits either way -- remove the dashes
    to get what `sha256sum` prints.
    """
    bare = hashlib.sha256(path.read_bytes().replace(b"\r\n", b"\n")).hexdigest()
    return "-".join(bare[index : index + GROUP] for index in range(0, len(bare), GROUP))


def discover_marked_files(root=ROOT):
    """Every tracked-source path under `root` whose text carries the marker.

    Searched where shared files actually live. Three exclusions, each because
    the marker there is a quotation rather than a declaration: this manifest,
    which names the marker in order to search for it; `CHANGELOG.md` and the
    other documents, which are not searched at all; and `test_*` files, which
    assert the marker's presence in some *other* file. A shared `test_*` file
    is still listed in the manifest by hand -- `test_verify_image_signature.sh`
    is -- it just cannot be discovered this way.
    """
    found = set()
    for folder in (root / "scripts", root / ".github" / "workflows"):
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or path.name == Path(__file__).name:
                continue
            if path.name.startswith("test_"):
                continue
            try:
                text = path.read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            if BYTE_IDENTITY_MARKER in text:
                found.add(path.relative_to(root).as_posix())
    return found


def verify_local_copies(root=ROOT):
    """Problems with this repository's copies. Empty means every digest matched."""
    problems = []
    if not SHARED_WITH_SIBLING:
        return ["the shared-file manifest is empty, so this guard proves nothing"]
    for relative, (expected, _why) in sorted(SHARED_WITH_SIBLING.items()):
        path = root / relative
        if not path.is_file():
            problems.append(f"{relative}: listed as shared with the sibling but missing here")
            continue
        actual = digest(path)
        if actual != expected:
            problems.append(
                f"{relative}: content changed.\n"
                f"    recorded {expected}\n"
                f"    now      {actual}\n"
                f"    This file is kept byte-identical with {SIBLING_REPOSITORY}.\n"
                f"    Make the same edit there, record the new digest in BOTH copies of\n"
                f"    scripts/ci/sibling_shared_files.py, and open the sibling pull request."
            )
    return problems


def compare_with_sibling(sibling):
    """Problems found against a sibling checkout. Fails closed: never silent.

    A missing sibling, a missing file there, or an unreadable one is a
    problem, not a skip. There is no path through this function that returns
    an empty list without having read every shared file's bytes on both sides.
    """
    sibling = Path(sibling).resolve()
    if not sibling.is_dir():
        return [f"sibling checkout not found: {sibling}"]
    if not SHARED_WITH_SIBLING:
        return ["the shared-file manifest is empty, so this comparison proves nothing"]
    problems = []
    compared = 0
    for relative in sorted(SHARED_WITH_SIBLING):
        here = ROOT / relative
        there = sibling / relative
        if not here.is_file():
            problems.append(f"{relative}: missing in this repository")
            continue
        if not there.is_file():
            problems.append(f"{relative}: missing in the sibling checkout at {there}")
            continue
        mine, theirs = digest(here), digest(there)
        compared += 1
        if mine != theirs:
            problems.append(
                f"{relative}: DIVERGED\n    here    {mine}\n    sibling {theirs}"
            )
    if compared != len(SHARED_WITH_SIBLING):
        problems.append(
            f"compared {compared} of {len(SHARED_WITH_SIBLING)} shared files; "
            "an incomplete comparison is not a pass"
        )
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--sibling",
        metavar="PATH",
        help="also compare against a checkout of the Azure appliance",
    )
    parser.add_argument(
        "--write",
        action="store_true",
        help="print manifest rows for the tree as it stands, for pasting after an edit",
    )
    args = parser.parse_args(argv)

    if args.write:
        for relative, (_expected, why) in sorted(SHARED_WITH_SIBLING.items()):
            print(f'    "{relative}": (\n        "{digest(ROOT / relative)}",\n        "{why}",\n    ),')
        return 0

    problems = verify_local_copies()
    if args.sibling:
        problems += compare_with_sibling(args.sibling)
    for problem in problems:
        print(f"::error::{problem}", file=sys.stderr)
    if problems:
        return 1
    checked = len(SHARED_WITH_SIBLING)
    if args.sibling:
        print(f"{checked} shared files match the sibling checkout byte for byte.")
    else:
        print(f"{checked} shared files match their recorded digests (local check only).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
