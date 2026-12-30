"""Offline tests of workflow files and the shell bodies of their safety assertions."""

import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import time
import unittest
from unittest.mock import patch

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402
import check_web_tls_floor as image_compatibility  # noqa: E402


ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github" / "workflows"
TERRAFORM = ROOT / "infra" / "terraform"
WORKER = re.compile(r"\bworker", re.IGNORECASE)

APP_TOKEN_ACTION = "actions/create-github-app-token@"
CHECKOUT_ACTION = re.compile(r"actions/checkout@([0-9a-f]{40})")
# A step whose shell reads a file out of the checkout needs the checkout.
WORKSPACE_READ = re.compile(r"\$GITHUB_WORKSPACE|(?<![\w/.-])scripts/[\w.-]+/")
# A credential on a command line is visible in /proc/<pid>/cmdline to every
# process in the job; CLAUDE.md forbids it. Both forms below put one there.
# The `(` lets the guard see a header built inside a bash array: H=(-H "...").
CURL_HEADER_ARGUMENT = re.compile(r"(?:^|[\s(])(?:-H|--header)\s+[\"']?Authorization:")
CURL_USER_ARGUMENT = re.compile(r"(?:^|[\s(])(?:-u|--user)\s+[\"']?[^\s\"']*\$")
# `RE_NAME='...'` declarations inside a workflow's shell body.
SHELL_PATTERN_DECLARATION = re.compile(r"^\s*(RE_[A-Z0-9_]+)=(.+)$", re.MULTILINE)
INTERPOLATED_NAMESPACE = "${DOCKERHUB_NAMESPACE}"

#: The single guard on the upstream image producer. Every workflow that trusts
#: `vars.CORE_OWNER` / `vars.CORE_REPO` calls this one script: inline copies
#: drifted once already -- 100's accepted a CORE_REPO of `.` and `..` while
#: 230's and 320's rejected them (board AWS ARCH-17) -- and must not come back.
CORE_SOURCE_GUARD = "scripts/ci/validate_core_source.sh"
#: The three values the guard owns. Matched as whole identifiers, so
#: `CORE_REPO_URL` in verify_image_signature.sh is not one of them.
CORE_SOURCE_VARIABLE = re.compile(
    r"(?<![A-Z0-9_])(?:CORE_OWNER|CORE_REPO|IMAGE_SIGNING_IDENTITY)(?![A-Z0-9_])"
)
#: Any construct that *decides something* about a value, rather than merely
#: passing it on. The first version of this guard looked only for
#: `"$CORE_REPO" =~`, and an independent review showed it missed every other
#: way the same check can be written -- an unquoted left side, reversed
#: operands, `case`, POSIX `[ ]`, and a `grep` pipeline, which is the very form
#: the guard script's own comment warns against. Deny the whole family.
#: `\s=\s` is the POSIX `[ "$x" = "y" ]` form. A shell assignment never has
#: spaces around its `=`, so this does not fire on one.
VALUE_DECISION = re.compile(r"=~|==|!=|\s=\s|\bgrep\b|\bcase\b|\s-eq\b|\s-ne\b|\bexpr\b")
#: Re-deriving the expected signing identity is the other half of what drifted,
#: and it needs no comparison operator to do it. A plain `=` would be far too
#: noisy -- `?ref=main` inside the manifest URL, and reading the variable into a
#: local -- so match the identity itself. Only the guard may build this string.
IDENTITY_DERIVATION = re.compile(r"200-build-images\.yml@refs/heads/\w+")
#: Files the inline-guard sweep reads. The guard script is the one place the
#: patterns are allowed to live; this file has to spell the shapes out to
#: detect them; CHANGELOG.md is a history and must keep quoting the old code.
INLINE_SWEEP_EXCLUDED = frozenset(
    {CORE_SOURCE_GUARD, "scripts/ci/test_workflow_regressions.py"}
)
#: A workflow that binds either variable from a repository variable is a
#: workflow that trusts the upstream producer, so it must run the guard.
CORE_SOURCE_CONSUMER = re.compile(r"\$\{\{\s*vars\.CORE_(?:OWNER|REPO)\s*\}\}")
#: The same trust, reached through a shell variable -- what a workflow-level
#: `env:` binding looks like from inside a job that only reads it.
SHELL_CORE_READ = re.compile(r"\$\{?CORE_(?:OWNER|REPO)(?![A-Z0-9_])")
#: The real upstream producer, from CLAUDE.md. The guard must accept it.
REAL_CORE_OWNER = "saulpatino-cbts"
REAL_CORE_REPO = "Work-Cloud_Network_Core"


def _resolve_bash():
    """A bash that can actually start a process, or None.

    On Windows a bare `bash` can resolve to the WSL launcher, which answers
    every invocation with `execvpe(/bin/bash) failed` and exit 1. That turns
    every positive fixture below into a false failure and -- worse -- every
    negative one into a false pass, so a guard regression would look green.
    Probe for a bash that returns the exit code it was asked for, and skip
    rather than pretend when none is found.
    """
    seen = []
    for candidate in (
        shutil.which("bash"),
        "/bin/bash",
        r"C:\Program Files\Git\bin\bash.exe",
    ):
        if not candidate or candidate in seen:
            continue
        seen.append(candidate)
        try:
            probe = subprocess.run(
                [candidate, "-c", "exit 7"], capture_output=True, timeout=10
            )
        except OSError:
            continue
        if probe.returncode == 7:
            return candidate
    return None


BASH = _resolve_bash()


def invokes_core_source_guard(step):
    """True when the step *runs* the guard, not merely mentions it.

    Every call site carries a comment naming the script, and a mutation test
    showed that a `in step["run"]` check is satisfied by the comment alone --
    so reverting the call while leaving the comment looked compliant.
    """
    body = str(step.get("run", ""))
    return any(
        CORE_SOURCE_GUARD in line.split("#", 1)[0] for line in body.splitlines()
    )


def run_core_source_guard(owner, repo, identity):
    """Run the real guard script with the three variables the workflows give it."""
    return subprocess.run(
        [BASH, str(ROOT / CORE_SOURCE_GUARD)],
        capture_output=True,
        text=True,
        timeout=10,
        cwd=str(ROOT),
        env={
            **os.environ,
            "CORE_OWNER": owner,
            "CORE_REPO": repo,
            "IMAGE_SIGNING_IDENTITY": identity,
        },
    )


def github_output(text):
    """Parse a $GITHUB_OUTPUT file the way the Actions runner does.

    Two forms are legal and 230 writes the second: `KEY=VALUE` on one line, and
    a heredoc `KEY<<DELIMITER` whose value runs until a line equal to DELIMITER.
    230's `emit` helper uses the heredoc with a random delimiter so a value can
    neither forge a second key nor close its own block (AWS ARCH-15); a parser
    that only understood `KEY=VALUE` would read the delimiter line as a key and
    miss the value entirely, which is how this parser came to exist.
    """
    values = {}
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index]
        index += 1
        if not line:
            continue
        if "<<" in line and ("=" not in line or line.index("<<") < line.index("=")):
            key, delimiter = line.split("<<", 1)
            body = []
            while index < len(lines) and lines[index] != delimiter:
                body.append(lines[index])
                index += 1
            if index >= len(lines):
                raise AssertionError(f"heredoc for {key!r} is never closed by {delimiter!r}")
            index += 1
            values[key] = "\n".join(body)
        elif "=" in line:
            key, value = line.split("=", 1)
            values[key] = value
        else:
            raise AssertionError(f"line is neither KEY=VALUE nor KEY<<DELIMITER: {line!r}")
    return values


def top_level_alternatives(pattern):
    """Split an ERE on its top-level `|`, leaving groups and classes intact."""
    parts, depth, current = [], 0, ""
    for character in pattern:
        if character in "([":
            depth += 1
        elif character in ")]":
            depth -= 1
        if character == "|" and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += character
    parts.append(current)
    return parts


def step_scripts(workflow):
    """Every shell body in a parsed workflow, as (job, step name, script)."""
    for job_name, job in (workflow.get("jobs") or {}).items():
        for step in job.get("steps") or []:
            if "run" in step:
                yield job_name, step.get("name", step.get("id", "")), step["run"]


class _NoDuplicateKeysLoader(yaml.SafeLoader):
    """SafeLoader that records a repeated mapping key instead of silently keeping the last."""

    duplicates: list

    def construct_mapping(self, node, deep=False):
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                self.duplicates.append((key, key_node.start_mark.line + 1))
            seen.add(key)
        return super().construct_mapping(node, deep)


def duplicate_keys(text):
    loader = _NoDuplicateKeysLoader(text)
    loader.duplicates = []
    try:
        loader.get_single_data()
    finally:
        loader.dispose()
    return loader.duplicates


#: Three-digit workflow numbers this repository may name *as bare numbers*
#: although no file for them exists here, because another repository owns them.
#:
#: - 200: the core's `200-build-images.yml`. This appliance points operators at
#:   it in prose that does not always spell the slug out -- "run workflow 200,
#:   then workflow 210", "run workflow `200 · Build Container Images`".
#:
#: This allowance is deliberately narrow: it applies only to a *bare* reference
#: (see STRUCTURED_SHAPES). A reference that spells out a filename or a slug,
#: such as `200-build-everything.yml`, is never excused by it -- it has to match
#: EXTERNAL_WORKFLOW_SLUGS instead. Without that split, excusing the number 200
#: would excuse every 200-something on every line, and a real dangling
#: reference would hide behind the allowance. That is not hypothetical: the
#: first version of this guard did exactly that, and `200-build-everything.yml`
#: passed it silently.
EXTERNAL_WORKFLOW_NUMBERS = frozenset({"200"})

#: Workflow slugs that a *structured* reference may name although no file for
#: them exists here. Each entry is matched whole: the text must be the slug and
#: then stop, or continue with something that cannot be part of a slug (`.yml`,
#: a space, a backtick). A bare `startswith` would excuse `390-scan-images-v2`,
#: which is exactly the shape a rename takes.
#:
#: - 200-build-images, 390-scan-images: the core's, per the core's CLAUDE.md --
#:   it signs in one and re-verifies the published digests in the other. This
#:   appliance's own CLAUDE.md names both in the cosign pin inventory of
#:   contract item 5.
#: - 370-registry-cleanup: the core's, and named here only as a cautionary
#:   precedent -- thirteen runs, zero successes, seven reporting green while
#:   skipped. AWS #159 cites it in `sibling_shared_files.py` and its guard as
#:   the reason no scheduled cross-repository check was added. Allowing the
#:   slug rather than the number 370 keeps a real dangling `370-something`
#:   here detectable.
#: - 999-build-images: the reserved "this must never resolve" number that the
#:   negative fixtures feed to the signing-identity guards, expecting rejection.
#:   Allowing the slug rather than the number 999 keeps the hole exactly the
#:   size of the fixture. test_no_workflow_uses_a_reserved_fixture_number keeps
#:   the number unreal.
EXTERNAL_WORKFLOW_SLUGS = frozenset(
    {
        "200-build-images",
        "370-registry-cleanup",
        "390-scan-images",
        "999-build-images",
    }
)

#: Reserved for negative fixtures; no workflow here may ever take one.
RESERVED_FIXTURE_NUMBERS = frozenset({"999"})

#: Files the workflow-number guard does not read.
#:
#: CHANGELOG.md is excluded on purpose. It is a history, and a history must keep
#: naming workflows that were retired. Rewriting those entries to point at
#: today's files would make the record false, so the guard must not force it.
#:
#: This file is excluded because it is the detector: it has to spell out retired
#: numbers in its own docstrings and fixtures for the tests below to mean
#: anything. Nothing is lost -- every workflow it opens is opened by name, so a
#: rename breaks those tests directly. Everything else tracked is in scope.
WORKFLOW_NUMBER_EXCLUDED_FILES = frozenset(
    {"CHANGELOG.md", "scripts/ci/test_workflow_regressions.py"}
)

#: Tracked files skipped by name because they are machine-written, not prose:
#: the Terraform lock file is pages of hex provider hashes. Named exactly
#: rather than by `.hcl` suffix -- a `.tflint.hcl` or a policy file is prose a
#: human wrote and must stay in scope.
WORKFLOW_NUMBER_EXCLUDED_BASENAMES = frozenset({".terraform.lock.hcl"})

#: Binary suffixes. The decode failure below would skip these anyway; naming
#: them keeps that path reserved for files that are *unexpectedly* undecodable,
#: which is now an error rather than a silent skip.
WORKFLOW_NUMBER_EXCLUDED_SUFFIXES = frozenset(
    {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".woff", ".woff2"}
)

#: The shapes that mean "this three digits is a workflow". A bare `\d{3}` would
#: match ports (5432), HTTP statuses (404), byte counts and years, so each
#: pattern requires a token that only a workflow reference carries.
#:
#: Each pattern opens with `(?<![-\w.])` so a three-digit group that is part of a
#: longer identifier is never read as a workflow: the backlog ids `R-006` and
#: `T-741`, a version like `1.210`, a hyphenated word.
#:
#: What this catches:
#:   * `210-deploy.yml`, `.github/workflows/230-image-update.yml`  -- filename
#:   * `350-drift-dev` written without the extension                -- NNN-slug
#:   * `workflow 210`, `workflows 350`, "workflow \`210\`"           -- the word
#:   * `210 · Deploy` (the display-name form, backticked or bare)  -- the dot
#:   * `210's plan job`                                            -- possessive
#:
#: What it does NOT catch, by design, so the next reader does not over-trust it:
#:   * a backticked bare number on its own, \`211\`. A shape for it existed and
#:     was removed: it is the one shape carrying no workflow-specific token, so
#:     it reads every backticked port, HTTP status, file mode and exit code as a
#:     workflow -- \`443\`, \`404\`, \`503\`, \`600\`, \`127\` all matched. A census over
#:     every tracked file in this repository and the sibling found it
#:     contributing no real detection in either: its one unique match was the
#:     band label in README ("\`200\` deploy/update"), itself a false positive.
#:     It cost false failures and bought nothing;
#:   * the later members of a slash-joined run such as `350/360`: only the first
#:     is next to the cue. A shape for the run itself was tried and removed in
#:     the sibling appliance -- it matched the HTTP status list `200/302/307`,
#:     which is exactly the false positive this design is meant to avoid;
#:   * a bare number in running prose ("run 211 next", "the 211 job") with no
#:     `·`, no possessive, no slug and no preceding "workflow" -- a number only
#:     ever written that way can still rot;
#:   * a number spelled with a name but no separator, e.g. `211deploy`;
#:   * a number reached through a variable or built by concatenation;
#:   * anything in an excluded file or a skipped suffix above.
#:
#: Roughly half of this repository's real references are in forms no shape
#: catches ("the same inputs as the Azure appliance's 210"). This guard covers
#: the structured forms; it is not a claim of total coverage.
FILENAME_SHAPE = re.compile(r"(?<![-\w.])(?P<number>\d{3})-[A-Za-z0-9._-]*\.ya?ml\b")
SLUG_SHAPE = re.compile(r"(?<![-\w.])(?P<number>\d{3})-[a-z][a-z0-9]{2,}(?:-[a-z0-9]+)*\b")

#: Shapes whose matched text names a *particular* workflow, not just a number.
#: Only EXTERNAL_WORKFLOW_SLUGS can excuse one of these; the bare-number
#: allowance must not, or `200-build-everything.yml` rides in on `200`.
STRUCTURED_SHAPES = (FILENAME_SHAPE, SLUG_SHAPE)

#: Shapes that identify a bare number by the company it keeps. The bare-number
#: allowance applies to these.
BARE_SHAPES = (
    re.compile(r"\bworkflows?\s+[`\"']?(?<![-\w.])(?P<number>\d{3})\b"),
    re.compile(r"(?<![-\w.])(?P<number>\d{3})\s+·"),
    re.compile(r"(?<![-\w.])(?P<number>\d{3})'s\b"),
)

WORKFLOW_NUMBER_SHAPES = STRUCTURED_SHAPES + BARE_SHAPES

#: A slug allowance ends at the slug. Anything that could continue it --
#: another letter, digit or hyphen -- means this is a different workflow.
SLUG_CONTINUES = re.compile(r"[A-Za-z0-9-]")


def existing_workflow_numbers():
    """The three-digit prefixes of the workflow files that actually exist."""
    numbers = set()
    for path in WORKFLOWS.glob("*.y*ml"):
        match = re.match(r"(\d{3})-", path.name)
        if match:
            numbers.add(match.group(1))
    return numbers


def tracked_text_files(root):
    """Tracked files the workflow-number guard reads, as paths relative to root."""
    listing = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout
    paths = []
    for name in listing.split("\0"):
        if not name or name in WORKFLOW_NUMBER_EXCLUDED_FILES:
            continue
        relative = PurePosixPath(name)
        if relative.name in WORKFLOW_NUMBER_EXCLUDED_BASENAMES:
            continue
        if relative.suffix.lower() in WORKFLOW_NUMBER_EXCLUDED_SUFFIXES:
            continue
        if (root / relative).is_file():
            paths.append(relative)
    return sorted(paths)


def names_an_allowed_slug(text_matched):
    """True when the matched text is exactly one of the allowed slugs.

    Anchored at both ends. `startswith` alone would excuse
    `390-scan-images-v2`, and a rename is precisely that shape.
    """
    for slug in EXTERNAL_WORKFLOW_SLUGS:
        if not text_matched.startswith(slug):
            continue
        rest = text_matched[len(slug) :]
        if not rest or not SLUG_CONTINUES.match(rest):
            return True
    return False


def workflow_numbers_in_line(line):
    """The workflow numbers a line refers to, split by how they were written.

    Returns (structured, bare): numbers named by a filename or slug, and
    numbers identified only by the company they keep. The split is what keeps
    the bare-number allowance from excusing a named workflow that does not
    exist -- see EXTERNAL_WORKFLOW_NUMBERS.

    Two shapes can match the same number on the same line (`workflow 210 ·
    Deploy`), so these are sets and the caller reports the location once.
    """
    structured, bare = set(), set()
    for shape in STRUCTURED_SHAPES:
        for match in shape.finditer(line):
            if names_an_allowed_slug(match.group(0).lstrip("`\"'")):
                continue
            structured.add(match.group("number"))
    for shape in BARE_SHAPES:
        for match in shape.finditer(line):
            bare.add(match.group("number"))
    return structured, bare


def findings_in_line(line, known_numbers):
    """The numbers on this line that resolve to no workflow file."""
    structured, bare = workflow_numbers_in_line(line)
    known = set(known_numbers)
    return (structured - known) | (bare - known - EXTERNAL_WORKFLOW_NUMBERS)


def stale_workflow_references(root, known_numbers):
    """(path, line number, number, line) for every workflow number with no file.

    Returns the findings and the files that could not be decoded. A file the
    guard cannot read is not a pass: it used to be skipped in silence, so a
    UTF-16 file (PowerShell 5.1 writes those with `>`) or one stray cp1252 byte
    took a whole file out of coverage with no signal. The caller asserts the
    skip list is empty.
    """
    stale = []
    undecodable = []
    for relative in tracked_text_files(root):
        try:
            text = (root / relative).read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError) as error:
            undecodable.append((relative.as_posix(), type(error).__name__))
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for value in sorted(findings_in_line(line, known_numbers)):
                stale.append((relative.as_posix(), number, value, line.strip()))
    return stale, undecodable


class WorkflowRegressionTests(unittest.TestCase):
    def test_workflow_files_have_no_duplicate_keys(self):
        # GitHub rejects a workflow whose mapping repeats a key: the whole file is
        # invalid, every push fails and the workflow cannot be dispatched.
        files = sorted(WORKFLOWS.glob("*.yml"))
        self.assertTrue(files)
        for path in files:
            with self.subTest(workflow=path.name):
                self.assertEqual(duplicate_keys(path.read_text(encoding="utf-8")), [])

    def test_duplicate_key_detector_catches_a_repeat(self):
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n  A: 3\n"), [("A", 4)])
        self.assertEqual(duplicate_keys("env:\n  A: 1\n  B: 2\n"), [])

    def test_preflight_secret_punctuation_and_placeholder_rejection(self):
        if BASH is None:
            self.skipTest("no bash on this host that can start a process")
        workflow = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        body = workflow.split("          check_secret() {", 1)[1].split("\n          }", 1)[0]
        function = "check_secret() {" + body + "\n}\n"
        cases = (
            ("synthetic<test>only", 0),
            ("PLACEHOLDER", 1),
            ("Change-Me", 1),
            ("replace_me", 1),
            ("", 1),
        )
        with tempfile.TemporaryDirectory() as directory:
            for value, expected in cases:
                with self.subTest(value=value):
                    result = subprocess.run(
                        [BASH, "-e", "-c", function + 'FAILED=0; check_secret fixture "$FIXTURE"; exit "$FAILED"'],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        env={**os.environ, "FIXTURE": value, "GITHUB_STEP_SUMMARY": str(Path(directory) / "summary")},
                    )
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_upstream_source_validation_accepts_only_the_core_signing_identity(self):
        # 230 runs this before any App token is requested: a wrong owner/repo/identity
        # variable must stop the run, not reach the token request or a deploy.
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        steps = workflow["jobs"]["detect"]["steps"]
        names = [step.get("name", "") for step in steps]
        index = next(n for n, name in enumerate(names) if name.startswith("Validate upstream source"))
        token = next(n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/create-github-app-token@"))
        self.assertLess(index, token, "validation must run before the App token is requested")
        self.assertNotIn("if", steps[index], "validation must run on every trigger, including repository_dispatch")
        self.assertTrue(
            invokes_core_source_guard(steps[index]),
            f"230 must validate through {CORE_SOURCE_GUARD}, not an inline copy of the pattern",
        )
        if BASH is None:
            self.skipTest("no bash on this host that can start a process")

        def identity(owner, repo):
            return f"https://github.com/{owner}/{repo}/.github/workflows/200-build-images.yml@refs/heads/main"

        good = identity("acme-core", "cna-core")
        owner39 = "a" * 39
        cases = (
            ("acme-core", "cna-core", good, 0),
            ("a", "cna-core", identity("a", "cna-core"), 0),
            (owner39, "cna-core", identity(owner39, "cna-core"), 0),
            (owner39 + "a", "cna-core", identity(owner39 + "a", "cna-core"), 1),
            ("acme-core", "cna-core", good.replace("@refs/heads/main", "@refs/heads/dev"), 1),
            ("acme-core", "cna-core", good.replace("200-build", "999-build"), 1),
            ("acme-core", "cna-core", good.replace("acme-core/cna-core", "other/cna-core"), 1),
            ("acme-core", "cna-core", "", 1),
            ("", "cna-core", good, 1),
            ("acme-core", "", good, 1),
            ("-acme", "cna-core", good, 1),
            ("acme-", "cna-core", good, 1),
            ("acme-core", "..", identity("acme-core", ".."), 1),
            ("acme-core", ".", identity("acme-core", "."), 1),
            ("acme-core", "cna core", identity("acme-core", "cna core"), 1),
            ("ok\nzz", "cna-core", identity("ok\nzz", "cna-core"), 1),
            ("acme-core", "r\nbad repo", identity("acme-core", "r\nbad repo"), 1),
        )
        for owner, repo, ident, expected in cases:
            with self.subTest(owner=owner, repo=repo, identity=ident):
                result = run_core_source_guard(owner, repo, ident)
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def inline_core_source_decisions(self, text, identity=True):
        """Lines that decide something about a guarded value instead of passing it on.

        `identity` turns off the expected-identity sweep for `scripts/`, where
        `verify_image_signature.sh` and its fixtures legitimately carry the
        string. No workflow does, and no workflow may.
        """
        found = []
        for number, line in enumerate(text.splitlines(), start=1):
            code = line.split("#", 1)[0]
            decided = CORE_SOURCE_VARIABLE.search(code) and VALUE_DECISION.search(code)
            if decided or (identity and IDENTITY_DERIVATION.search(code)):
                found.append((number, line.strip()))
        return found

    def test_no_file_decides_anything_about_the_core_variables_outside_the_guard(self):
        # AWS ARCH-17: the pattern was written out by hand in three workflows
        # and one copy fell behind, so a CORE_REPO of `.` or `..` passed 100 and
        # failed 230. A fourth hand-rolled copy would reopen exactly that gap,
        # so no file but the guard may compare, match, case, grep or assign any
        # of the three values -- naming one and passing it on is still fine.
        candidates = sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml"))
        candidates += sorted((ROOT / "scripts").rglob("*.sh"))
        offenders = []
        read = 0
        for path in candidates:
            relative = path.relative_to(ROOT).as_posix()
            if relative in INLINE_SWEEP_EXCLUDED:
                continue
            read += 1
            found = self.inline_core_source_decisions(
                path.read_text(encoding="utf-8"),
                identity=relative.startswith(".github/workflows/"),
            )
            for number, line in found:
                offenders.append(f"{relative}:{number}: {line}")
        self.assertGreater(read, 10, "the sweep must actually be reading the workflows and scripts")
        self.assertEqual(
            offenders,
            [],
            f"only {CORE_SOURCE_GUARD} may validate CORE_OWNER, CORE_REPO or "
            "IMAGE_SIGNING_IDENTITY; these decide about one inline: " + "; ".join(offenders),
        )

    def test_the_inline_sweep_catches_every_shape_the_guard_can_be_rewritten_in(self):
        # The first version of this sweep looked only for `"$CORE_REPO" =~` and
        # missed all of these; an independent review found them. Each one is a
        # working re-implementation of the guard, so each must be detected.
        shapes = (
            'if [[ ! "$CORE_REPO" =~ ^[A-Za-z0-9_.-]+$ ]]; then',
            'if [[ $CORE_REPO == "." ]]; then',
            'if [[ "." == "$CORE_REPO" ]]; then',
            'case "$CORE_REPO" in .|..) exit 1;; esac',
            'if [ "$CORE_REPO" = "." ]; then',
            'echo "$CORE_REPO" | grep -qE \'^[A-Za-z0-9_.-]+$\'',
            'repo="$CORE_REPO"; [[ ! "$repo" =~ ^[A-Za-z0-9_.-]+$ ]]',
            'if [[ "$IMAGE_SIGNING_IDENTITY" != "https://github.com/x/y" ]]; then',
            'EXPECTED_IDENTITY="https://github.com/${CORE_OWNER}/${CORE_REPO}'
            '/.github/workflows/200-build-images.yml@refs/heads/main"',
            'if [[ ! "$CORE_OWNER" =~ ^[A-Za-z0-9-]+$ ]]; then',
        )
        for shape in shapes:
            with self.subTest(shape=shape):
                self.assertTrue(self.inline_core_source_decisions(shape), "not detected")

    def test_the_inline_sweep_leaves_alone_the_lines_that_only_pass_the_values_on(self):
        # A sweep that fired on an `env:` binding or a presence check would be
        # turned off within a week, so prove it does not.
        innocent = (
            "          CORE_REPO: ${{ vars.CORE_REPO }}",
            "          owner: ${{ vars.CORE_OWNER }}",
            '          check_var "CORE_REPO"           "$CORE_REPO"',
            '          emit "$GITHUB_OUTPUT" source_repo "${CORE_OWNER}/${CORE_REPO:-x}" "$RE"',
            '# if [[ "$CORE_REPO" == "." ]]; then  -- a comment quoting the old code',
            '            "https://api.github.com/repos/${CORE_OWNER}/${CORE_REPO}/contents/x" \\',
            'CORE_REPO_URL="${IDENTITY%%/.github/*}"',
        )
        for line in innocent:
            with self.subTest(line=line):
                self.assertEqual(self.inline_core_source_decisions(line), [], "false positive")

    def test_every_workflow_that_trusts_the_core_variables_runs_the_guard(self):
        # Reading vars.CORE_OWNER/CORE_REPO means trusting them. The guard has
        # to run in the same job, and before the App token that those variables
        # scope -- a bad value must stop the run, not reach the core's API.
        checked = []
        for path in sorted(WORKFLOWS.glob("*.yml")) + sorted(WORKFLOWS.glob("*.yaml")):
            text = path.read_text(encoding="utf-8")
            if not CORE_SOURCE_CONSUMER.search(text):
                continue
            workflow = yaml.safe_load(text)
            for job_name, job in (workflow.get("jobs") or {}).items():
                steps = job.get("steps") or []
                # `width` defaults to 80 and folds a plain scalar at a space,
                # which would split `${{ vars.CORE_OWNER }}` across two lines
                # and hide the job from this sweep.
                job_text = yaml.safe_dump(job, width=10**9)
                # Either the job binds the repository variable itself, or it
                # reads the value as a shell variable -- which is what a
                # workflow-level `env:` binding looks like from inside a job.
                if not CORE_SOURCE_CONSUMER.search(job_text) and not SHELL_CORE_READ.search(job_text):
                    continue
                if not steps:
                    continue
                guard = next(
                    (n for n, step in enumerate(steps) if invokes_core_source_guard(step)),
                    None,
                )
                self.assertIsNotNone(
                    guard,
                    f"{path.name}:{job_name} reads the core variables without running {CORE_SOURCE_GUARD}",
                )
                checkout = next(
                    (n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith("actions/checkout@")),
                    None,
                )
                self.assertIsNotNone(checkout, f"{path.name}:{job_name} must check out before running the guard")
                self.assertLess(checkout, guard, f"{path.name}:{job_name} runs the guard before the checkout")
                token = next(
                    (n for n, step in enumerate(steps) if str(step.get("uses", "")).startswith(APP_TOKEN_ACTION)),
                    None,
                )
                if token is not None:
                    self.assertLess(
                        guard, token, f"{path.name}:{job_name} requests an App token before validating the core variables"
                    )
                # The guard reads all three values out of the environment. A
                # binding it is missing fails closed -- the empty string never
                # matches -- but it fails for the wrong reason, with an error
                # that blames the repository variable instead of the workflow.
                visible = dict((workflow.get("env") or {}), **(job.get("env") or {}))
                visible.update(steps[guard].get("env") or {})
                for name in ("CORE_OWNER", "CORE_REPO", "IMAGE_SIGNING_IDENTITY"):
                    self.assertIn(
                        name,
                        visible,
                        f"{path.name}:{job_name} runs the guard without binding {name}",
                    )
                checked.append(f"{path.name}:{job_name}")
        self.assertEqual(
            sorted(checked),
            [
                "100-validate-prereqs.yml:validate",
                # The rollback schema floor check (AWS #168) reads the core's
                # history, so these two jobs validate the variables first.
                "210-deploy.yml:policy-gates",
                "220-fast-redeploy.yml:refresh",
                "230-image-update.yml:detect",
                "320-publish-portal.yml:publish",
            ],
            "exactly these five jobs trust the core variables; a new one must run the guard too",
        )

    def test_the_shared_guard_rejects_every_illegal_core_repo(self):
        # The cases AWS ARCH-17 named, plus the real producer, which must pass.
        # https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository
        # : ASCII letters, digits, `.`, `-`, `_`, at most 100 characters. `.`
        # and `..` match that set but GitHub refuses them as repository names.
        if BASH is None:
            self.skipTest("no bash on this host that can start a process")
        cases = (
            (REAL_CORE_REPO, 0, "the real upstream producer"),
            ("a", 0, "a one-character name is legal"),
            ("x" * 100, 0, "100 characters is the documented maximum"),
            (".", 1, "`.` is not a repository name"),
            ("..", 1, "`..` is not a repository name"),
            ("", 1, "an unset or empty variable"),
            ("core\nextra", 1, "an embedded newline must not be matched line-wise"),
            ("\n" + REAL_CORE_REPO, 1, "a leading newline in front of a good value"),
            (REAL_CORE_REPO + "\n", 1, "a trailing newline after a good value"),
            ("../../etc/passwd", 1, "path traversal"),
            ("..%2F..%2Fetc", 1, "percent-encoded path traversal"),
            ("core/sub", 1, "a slash is not legal in a repository name"),
            ("core repo", 1, "a space is not legal"),
            ("x" * 101, 1, "101 characters is past the documented maximum"),
            ("core;rm -rf /", 1, "shell punctuation"),
            ("$(id)", 1, "a command substitution"),
        )
        for repo, expected, why in cases:
            with self.subTest(repo=repo, why=why):
                identity = (
                    f"https://github.com/{REAL_CORE_OWNER}/{repo}"
                    "/.github/workflows/200-build-images.yml@refs/heads/main"
                )
                result = run_core_source_guard(REAL_CORE_OWNER, repo, identity)
                self.assertEqual(
                    result.returncode,
                    expected,
                    f"{why}: " + result.stdout + result.stderr,
                )

    def test_publish_portal_runs_a_verified_digest_not_a_floating_tag(self):
        # 320 hands the CNA CLI container this workflow's AWS session credentials.
        # Pulling it by `latest` would hand them to whatever that tag points at
        # today, against the platform rule that floating tags are never deployed
        # (board ARCH-11). The image must be resolved to an immutable digest from
        # the core manifest and verified against IMAGE_SIGNING_IDENTITY before it
        # is pulled or run.
        workflow = yaml.safe_load((WORKFLOWS / "320-publish-portal.yml").read_text(encoding="utf-8"))
        # PyYAML reads YAML 1.1, where the bare key `on` is the boolean True.
        triggers = workflow.get("on") or workflow[True]
        image_tag = triggers["workflow_dispatch"]["inputs"]["image_tag"]
        self.assertEqual(image_tag.get("default", ""), "", "image_tag must not default to a tag at all")
        self.assertNotIn("latest", str(image_tag.get("default", "")))

        job = workflow["jobs"]["publish"]
        # Workflow level or job level -- both reach the verify step, and this
        # assertion is about where the value comes *from*, not which block it
        # sits in. Pinning it to the job block is how the sibling assertion on
        # COSIGN_VERSION missed a stale pin for as long as it did.
        identity = (workflow.get("env") or {}).get("IMAGE_SIGNING_IDENTITY") or (
            job.get("env") or {}
        ).get("IMAGE_SIGNING_IDENTITY")
        self.assertEqual(
            identity,
            "${{ vars.IMAGE_SIGNING_IDENTITY }}",
            "the trusted signing identity must come from the repository variable",
        )

        resolve = next((step for step in job["steps"] if step.get("id") == "resolve"), None)
        self.assertIsNotNone(resolve, "the CLI image must be resolved to a digest before it is used")
        self.assertIn("digests.cli", resolve["run"])
        self.assertIn("@sha256:", resolve["run"])
        self.assertIn("CLI_IMAGE=${IMG}@${DIG##*@}", resolve["run"])
        self.assertIn("sha-[0-9a-f]{7}", resolve["run"], "an explicit tag must be held to the immutable form")

        names = [step.get("name", "") for step in job["steps"]]
        for label in ("Resolve the CLI image to an immutable digest", "Verify image signature and provenance"):
            self.assertIn(label, names)
        index = {label: names.index(label) for label in names}
        verify = index["Verify image signature and provenance"]
        pull = index["Pull CNA image"]
        run = index["Run cna publish"]
        self.assertLess(index["Resolve the CLI image to an immutable digest"], verify)
        self.assertLess(verify, pull, "the signature must be verified before the image is pulled")
        self.assertLess(verify, run, "the signature must be verified before the image is run")
        self.assertIn("scripts/ci/verify_image_signature.sh", job["steps"][verify]["run"])

        for label in ("Pull CNA image", "Run cna publish"):
            with self.subTest(step=label):
                step = job["steps"][index[label]]
                self.assertIn('"$CLI_IMAGE"', step["run"])
                self.assertNotIn("IMAGE_TAG", step["run"])
                self.assertNotIn("IMAGE_TAG", step.get("env") or {})

    def publish_portal_resolve_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "320-publish-portal.yml").read_text(encoding="utf-8"))
        return next(step for step in workflow["jobs"]["publish"]["steps"] if step.get("id") == "resolve")["run"]

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_publish_portal_resolve_step_refuses_every_reference_it_must_not_publish(self):
        # The manifest is untrusted input and CLI_IMAGE goes into $GITHUB_ENV,
        # so the step's refusals are run, not read: a floating tag, a tag the
        # manifest cannot resolve, a foreign namespace, a missing digest, and a
        # value carrying a newline (which a line-wise `grep` would accept and
        # which would then append extra KEY=VALUE lines to $GITHUB_ENV).
        namespace = "example"
        image = f"docker.io/{namespace}/cna:sha-abcdef1"
        digest = "docker.io/" + namespace + "/cna@sha256:" + "1" * 64
        good = {"sha_tag": "sha-abcdef1", "images": {"cli": image}, "digests": {"cli": digest}}

        def altered(**changes):
            manifest = json.loads(json.dumps(good))
            for dotted, value in changes.items():
                section, key = dotted.split("__")
                manifest[section][key] = value
            return manifest

        cases = (
            ("good manifest, no pin", good, "", 0),
            ("good manifest, matching pin", good, "sha-abcdef1", 0),
            ("floating pin", good, "latest", 1),
            ("floating role pin", good, "cli-latest", 1),
            ("unresolvable pin", good, "sha-0000000", 1),
            ("foreign namespace", altered(images__cli="docker.io/attacker/cna:sha-abcdef1"), "", 1),
            ("digest of another namespace", altered(digests__cli="docker.io/attacker/cna@sha256:" + "2" * 64), "", 1),
            ("digest carrying a newline", altered(digests__cli=digest + "\nINJECTED=yes"), "", 1),
            ("image carrying a newline", altered(images__cli=image + "\nINJECTED=yes"), "", 1),
            # A v1 reading of a manifest carrying v2 keys would skip the SBOM.
            ("v2 evidence without schema_version", {**good, "evidence": {"sbom": "buildkit-spdx"}}, "", 1),
            ("v2 registries without schema_version", {**good, "registries": {"aws": []}}, "", 1),
            ("schema_version 1 with v2 keys", {**good, "schema_version": 1, "evidence": {}}, "", 1),
            ("schema_version as a string", {**good, "schema_version": "2"}, "", 1),
            ("unknown schema_version", {**good, "schema_version": 3}, "", 1),
        )
        script = self.publish_portal_resolve_step()
        for label, manifest, requested, expected in cases:
            with self.subTest(manifest=label), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "latest-build.json"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                github_env = Path(directory) / "github_env"
                github_env.touch()
                github_output = Path(directory) / "github_output"
                github_output.touch()
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    env={
                        **os.environ,
                        "MANIFEST_PATH": path.as_posix(),
                        "DOCKERHUB_NAMESPACE": namespace,
                        "IMAGE_REPOSITORY": "cna",
                        "REQUESTED_TAG": requested,
                        "GITHUB_ENV": str(github_env),
                        "GITHUB_OUTPUT": str(github_output),
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                written = github_env.read_text(encoding="utf-8").splitlines()
                self.assertNotIn("INJECTED=yes", written, "a manifest value must never add a line to $GITHUB_ENV")
                if expected == 0:
                    self.assertEqual(written, [f"CLI_IMAGE={image}@sha256:" + "1" * 64])
                    self.assertEqual(github_output.read_text(encoding="utf-8").splitlines(), ["schema_version=1"])
                else:
                    self.assertEqual(written, [])

    def test_app_tokens_narrow_their_permissions(self):
        # AWS ARCH-21: without a `permission-*` input create-github-app-token
        # mints a token holding every permission the App installation has, for
        # the whole job — in 210 and 330 that job also holds the AWS session.
        # Today no call site needs a write: 230 reads one file from the core,
        # and 210/330 only configure a `github` provider that owns nothing.
        found = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    if not str(step.get("uses", "")).startswith(APP_TOKEN_ACTION):
                        continue
                    found += 1
                    with self.subTest(workflow=path.name, job=job_name, step=step.get("name", "")):
                        inputs = step.get("with") or {}
                        granted = {
                            key: value
                            for key, value in inputs.items()
                            if key.startswith("permission-")
                        }
                        self.assertTrue(
                            granted,
                            "declare the permissions this token needs; the default is all of them",
                        )
                        self.assertEqual(
                            sorted({str(value) for value in granted.values()}),
                            ["read"],
                            f"{granted} grants a write: say in a comment why the step needs it "
                            "before relaxing this guard",
                        )
        self.assertGreaterEqual(found, 4)

    def test_no_workflow_puts_a_credential_on_a_curl_command_line(self):
        # AWS ARCH-22: argv is readable by every process in the job through
        # /proc. Credentials reach curl through a config file instead.
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, step_name, script in step_scripts(workflow):
                for number, line in enumerate(script.splitlines(), 1):
                    if line.lstrip().startswith("#"):
                        continue
                    where = f"{path.name} / {job_name} / {step_name} line {number}"
                    with self.subTest(where=where):
                        self.assertIsNone(CURL_HEADER_ARGUMENT.search(line), line.strip())
                        self.assertIsNone(CURL_USER_ARGUMENT.search(line), line.strip())

    def test_app_tokens_are_scoped_to_one_repository(self):
        # An unscoped App token spans every repository the App is installed on.
        # 230 deliberately targets the upstream core repository; every other
        # token must name its repository. Checked per step on the parsed `with:`.
        found = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                for step in job.get("steps") or []:
                    if not str(step.get("uses", "")).startswith("actions/create-github-app-token@"):
                        continue
                    found += 1
                    with self.subTest(workflow=path.name, job=job_name):
                        self.assertTrue(str((step.get("with") or {}).get("repositories", "")).strip())
        self.assertGreaterEqual(found, 4)


class WorkspaceCheckoutTests(unittest.TestCase):
    """AWS ARCH-16: a job that reads the checkout must check the repository out."""

    def test_every_job_that_reads_the_workspace_checks_it_out_first(self):
        pins = set()
        checked = 0
        for path in sorted(WORKFLOWS.glob("*.yml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_name, job in (workflow.get("jobs") or {}).items():
                seen_checkout = False
                for step in job.get("steps") or []:
                    pin = CHECKOUT_ACTION.search(str(step.get("uses", "")))
                    if pin:
                        seen_checkout = True
                        pins.add(pin.group(1))
                        continue
                    script = step.get("run")
                    if not script or not WORKSPACE_READ.search(script):
                        continue
                    checked += 1
                    with self.subTest(workflow=path.name, job=job_name, step=step.get("name", "")):
                        self.assertTrue(
                            seen_checkout,
                            "this step reads a file from the checkout, but no "
                            "actions/checkout step runs before it in this job",
                        )
        self.assertTrue(checked)
        # One pin for the whole repository: a second one is an unreviewed bump.
        self.assertEqual(len(pins), 1, sorted(pins))


class DeployWorkflowPermissionTests(unittest.TestCase):
    """AWS #52: 210 grants least privilege at the top and widens per job.

    The workflow-level block used to grant `actions`, `contents`,
    `security-events` and `attestations` write to every job. Azure's 210 grants
    only `contents: read` and `id-token: write` there; the one job that pushes
    the release catalog (`verify`) asks for `contents: write` itself.
    """

    def setUp(self):
        self.workflow = yaml.safe_load(
            (WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8")
        )

    def test_top_level_permissions_are_minimal(self):
        self.assertEqual(
            self.workflow.get("permissions"),
            {"contents": "read", "id-token": "write"},
        )

    def test_only_verify_widens_and_only_to_contents_write(self):
        widened = {
            name: job["permissions"]
            for name, job in self.workflow["jobs"].items()
            if "permissions" in job
        }
        self.assertEqual(
            widened, {"verify": {"contents": "write", "id-token": "write"}}
        )

    def test_the_catalog_push_runs_in_the_job_granted_contents_write(self):
        for name, job in self.workflow["jobs"].items():
            pushes = any(
                re.search(r"\bgit push\b", step.get("run") or "")
                for step in job.get("steps") or []
            )
            if pushes:
                with self.subTest(job=name):
                    self.assertEqual(
                        (job.get("permissions") or {}).get("contents"), "write"
                    )


class InstallerStateBackendRepointTests(unittest.TestCase):
    """AWS #52: the installer never silently re-points an environment's backend."""

    @classmethod
    def setUpClass(cls):
        cls.text = (ROOT / "scripts" / "Initialize-CnaAwsGitHubSecrets.ps1").read_text(
            encoding="utf-8"
        )

    def test_the_recorded_backend_is_compared_before_anything_is_created(self):
        guard = self.text.index("Get-RegisteredEnvironmentVariable -RepoName $Repo")
        first_creation = self.text.index('"iam", "create-open-id-connect-provider"')
        self.assertLess(guard, first_creation)
        for name in ("TFSTATE_BUCKET", "TFSTATE_LOCK_TABLE"):
            with self.subTest(variable=name):
                self.assertIn(f'@("{name}", $Tfstate', self.text[guard - 400 : guard])

    def test_a_mismatch_throws_unless_replacement_is_explicit(self):
        start = self.text.index("# AWS #52: never silently point")
        block = self.text[start : self.text.index("# ─── -RemoveBootstrapPolicy", start)]
        self.assertRegex(block, r"if \(-not \$ReplaceTfstateBackend\) \{\s*throw ")
        self.assertIn("[switch]$ReplaceTfstateBackend", self.text)


class ManifestValueInjectionTests(unittest.TestCase):
    """AWS ARCH-15: no value out of the core's manifest may forge a workflow key."""

    #: The environments the compare step loops over when it emits per-environment outputs.
    LOOPED_ENVIRONMENTS = ("dev", "prod")
    #: The per-environment output suffixes that loop writes.
    LOOPED_SUFFIXES = ("_behind", "_ai_mode")
    #: The outputs written once, by name.
    DIRECT_OUTPUTS = (
        "sha_tag",
        "api_image",
        "web_image",
        "migrator_image",
        "source_repo",
        "source_run_id",
    )

    def setUp(self):
        self.workflow = yaml.safe_load(
            (WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8")
        )
        self.script = next(
            step for step in self.workflow["jobs"]["detect"]["steps"] if step.get("id") == "compare"
        )["run"]
        self.code = [
            line for line in self.script.splitlines() if not line.lstrip().startswith("#")
        ]

    def test_manifest_values_are_matched_whole_not_line_by_line(self):
        # `printf '%s' "$V" | grep -Eq '^...$'` matches one LINE: a value whose
        # first line is well formed passed, carrying its remaining lines into
        # $GITHUB_OUTPUT as extra keys. Bash's [[ =~ ]] matches the whole value.
        code = "\n".join(self.code)
        self.assertNotIn("grep -Eq", code)
        self.assertNotIn("grep -q", code)
        self.assertIn('if [[ ! "$VALUE" =~ $PATTERN ]]; then', code)

    def test_every_workflow_file_write_in_the_compare_step_goes_through_emit(self):
        writes = [
            line.strip()
            for line in self.code
            if "GITHUB_OUTPUT" in line or "GITHUB_ENV" in line
        ]
        self.assertTrue(writes)
        for line in writes:
            with self.subTest(line=line):
                self.assertTrue(line.startswith('emit "$GITHUB_OUTPUT"'), line)
        for key in self.DIRECT_OUTPUTS:
            with self.subTest(key=key):
                self.assertIn(f'emit "$GITHUB_OUTPUT" {key}', self.script)
        for suffix in self.LOOPED_SUFFIXES:
            with self.subTest(key=suffix):
                self.assertIn(f'emit "$GITHUB_OUTPUT" "${{ENV_NAME}}{suffix}"', self.script)
        loop = "for ENV_NAME in " + " ".join(self.LOOPED_ENVIRONMENTS) + "; do"
        self.assertIn(loop, self.script)
        # Every declared job output is written, and nothing else is.
        emitted = {
            *self.DIRECT_OUTPUTS,
            *(
                environment + suffix
                for environment in self.LOOPED_ENVIRONMENTS
                for suffix in self.LOOPED_SUFFIXES
            ),
        }
        self.assertEqual(emitted, set(self.workflow["jobs"]["detect"]["outputs"]))
        self.assertEqual(len(writes), len(self.DIRECT_OUTPUTS) + len(self.LOOPED_SUFFIXES))

    def test_emit_refuses_a_line_break_and_writes_a_random_delimited_heredoc(self):
        self.assertIn("*$'\\n'* | *$'\\r'*", self.script)
        self.assertIn("refusing to write it to a workflow file", self.script)
        self.assertIn('DELIMITER="cna_$(openssl rand -hex 16)"', self.script)
        self.assertIn(
            """printf '%s<<%s\\n%s\\n%s\\n' "$KEY" "$DELIMITER" "$VALUE" "$DELIMITER" >> "$FILE\"""",
            self.script,
        )

    def test_every_expected_form_is_declared_once_and_anchored_end_to_end(self):
        code = "\n".join(self.code)
        declared = {}
        for name, raw in SHELL_PATTERN_DECLARATION.findall(code):
            self.assertNotIn(name, declared, f"{name} is declared twice")
            declared[name] = raw.strip().strip('"').strip("'")
        self.assertTrue(declared, "the expected forms must be declared, not spelled out inline")
        # The one shell variable a pattern may interpolate is the namespace,
        # and only after it has been matched against its own declared form.
        namespace_check = 'if [[ ! "$DOCKERHUB_NAMESPACE" =~ $RE_NAMESPACE ]]; then'
        self.assertIn(namespace_check, code)
        interpolating = [
            index
            for index, line in enumerate(self.code)
            if SHELL_PATTERN_DECLARATION.match(line) and INTERPOLATED_NAMESPACE in line
        ]
        self.assertTrue(interpolating)
        self.assertLess(
            next(index for index, line in enumerate(self.code) if namespace_check in line),
            min(interpolating),
            "the namespace must be validated before a pattern interpolates it",
        )
        for name, pattern in declared.items():
            with self.subTest(pattern=name):
                resolved = pattern.replace(INTERPOLATED_NAMESPACE, "namespace")
                for other, value in declared.items():
                    resolved = resolved.replace(
                        "${" + other + "}", value.replace(INTERPOLATED_NAMESPACE, "namespace")
                    )
                self.assertNotIn("${", resolved, "unresolved reference in a pattern")
                for branch in top_level_alternatives(resolved):
                    self.assertTrue(branch.startswith("^"), branch)
                    self.assertTrue(branch.endswith("$"), branch)
        # Every emit call must name one of the declared forms; no call site
        # spells a pattern out again (CLAUDE.md: never hardcode at a call site).
        used = re.findall(r'emit "\$GITHUB_OUTPUT"[^\n]*"(\$RE_[A-Z0-9_]+)"\s*$', self.script, re.MULTILINE)
        self.assertTrue(used)
        for reference in used:
            with self.subTest(reference=reference):
                self.assertIn(reference.lstrip("$"), declared)


class ServiceConnectOrderingTests(unittest.TestCase):
    def terraform_resource_body(self, resource_type, resource_name):
        text = (TERRAFORM / "modules" / "compute" / "main.tf").read_text(encoding="utf-8")
        marker = f'resource "{resource_type}" "{resource_name}" {{'
        start = text.index(marker) + len(marker)
        depth = 1
        for index in range(start, len(text)):
            if text[index] == "{":
                depth += 1
            elif text[index] == "}":
                depth -= 1
                if depth == 0:
                    return text[start:index]
        self.fail(f"unterminated Terraform resource {resource_type}.{resource_name}")

    def test_web_waits_for_api_service_connect_registration(self):
        api = self.terraform_resource_body("aws_ecs_service", "api")
        web = self.terraform_resource_body("aws_ecs_service", "web")

        self.assertRegex(api, r"(?m)^\s*wait_for_steady_state\s*=\s*true\s*$")
        depends_on = re.search(r"depends_on\s*=\s*\[(.*?)\]", web, re.DOTALL)
        self.assertIsNotNone(depends_on, "web service must explicitly depend on the API service")
        self.assertIn("aws_ecs_service.api", depends_on.group(1))


#: Every workflow that plans the workload root, and how many plan steps it has:
#: 210's plan job, its prod re-plan and its apply-job re-plan; 330's destroy
#: plan; the 350/360 drift plans. The count is part of the contract, so a new
#: plan step (or a removed one) cannot pass this guard vacuously.
WORKLOAD_PLAN_WORKFLOWS = {
    "210-deploy.yml": 3,
    "330-teardown.yml": 1,
    "350-drift-dev.yml": 1,
    "360-drift-prod.yml": 1,
}
BEDROCK_MODEL_ENV = "${{ vars.CNA_BEDROCK_MODEL_ID }}"
BEDROCK_MODEL_ARGUMENT = '-var="bedrock_model_id=${BEDROCK_MODEL_ID}"'
WORKLOAD_AI_MODE_ARGUMENT = '-var="ai_mode=${AI_MODE}"'


def bedrock_model_wiring_findings(texts):
    """Workload plans that would plan `saas` without the configured model.

    `bedrock_model_id` has no usable default: for `ai_mode = "saas"` the
    workload root's validation rejects an empty value, so a plan step that
    passes `ai_mode` but not the model fails every saas environment. 210 has
    always passed it; 330 and the 350/360 drift plans did not (PR #191 review),
    so a drift preview or a teardown of a saas environment never got past
    validation.
    """
    findings = []
    for name, expected in WORKLOAD_PLAN_WORKFLOWS.items():
        workflow = yaml.safe_load(texts[name])
        plans = []
        for job in (workflow.get("jobs") or {}).values():
            for step in job.get("steps") or []:
                script = step.get("run") or ""
                if "terraform plan" in script and WORKLOAD_AI_MODE_ARGUMENT in script:
                    plans.append(step)
        if len(plans) != expected:
            findings.append(
                f"{name}: expected {expected} workload plan step(s) passing ai_mode, "
                f"found {len(plans)}"
            )
        for step in plans:
            label = f"{name}: {step.get('name', '?')}"
            if (step.get("env") or {}).get("BEDROCK_MODEL_ID") != BEDROCK_MODEL_ENV:
                findings.append(f"{label}: env BEDROCK_MODEL_ID is not {BEDROCK_MODEL_ENV}")
            if BEDROCK_MODEL_ARGUMENT not in step["run"]:
                findings.append(f"{label}: the plan does not pass {BEDROCK_MODEL_ARGUMENT}")
    return findings


class BedrockRuntimeContractTests(unittest.TestCase):
    def _texts(self):
        return {
            name: (WORKFLOWS / name).read_text(encoding="utf-8")
            for name in WORKLOAD_PLAN_WORKFLOWS
        }

    def test_every_workload_plan_passes_the_configured_model_as_210_does(self):
        findings = bedrock_model_wiring_findings(self._texts())
        self.assertEqual(findings, [], "\n".join(findings))

    def test_a_drift_plan_without_the_model_argument_is_caught(self):
        texts = self._texts()
        texts["350-drift-dev.yml"] = texts["350-drift-dev.yml"].replace(
            BEDROCK_MODEL_ARGUMENT + " \\\n", ""
        )
        findings = bedrock_model_wiring_findings(texts)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("350-drift-dev.yml", findings[0])

    def test_a_drift_plan_without_the_model_variable_is_caught(self):
        texts = self._texts()
        texts["360-drift-prod.yml"] = texts["360-drift-prod.yml"].replace(
            "          BEDROCK_MODEL_ID: " + BEDROCK_MODEL_ENV + "\n", ""
        )
        findings = bedrock_model_wiring_findings(texts)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("360-drift-prod.yml", findings[0])

    def test_workload_uses_application_profile_as_primary_bedrock_model_id(self):
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                text = (
                    TERRAFORM / "environments" / environment / "workload" / "locals.tf"
                ).read_text(encoding="utf-8")
                self.assertIn(
                    "CNA_BEDROCK_MODEL_ID              = "
                    "local.bedrock_inference_profile_arn != null "
                    "? local.bedrock_inference_profile_arn : "
                    "one(module.ai[*].chat_model_arn)",
                    text,
                )
                self.assertIn(
                    "CNA_BEDROCK_INFERENCE_PROFILE_ARN = "
                    "local.bedrock_inference_profile_arn != null "
                    "? local.bedrock_inference_profile_arn : \"\"",
                    text,
                )


class FoundryRecommendationAgentVariableTests(unittest.TestCase):
    """The Foundry recommendation agent is addressed by name, never by id.

    The core's enrichment path is Azure-only and this appliance injects no
    `FOUNDRY_*` variable today (AWS #145). The guard exists so that it can never
    *start* with the wrong spelling: `azure-ai-projects` 2.x resolves a Foundry
    agent through the OpenAI Responses surface, which takes the agent's **name**
    and has no lookup that accepts an `asst_...` id. The core keeps reading
    `FOUNDRY_RECOMMENDATION_AGENT_ID` only as a deprecated alias so an existing
    deploy survives; nothing new may be written with it, here least of all,
    because a new injection would hand an operator a key whose name says "id".

    Scope is the executable surface -- Terraform, workflows and scripts. Prose
    in `CLAUDE.md` and `CHANGELOG.md` has to be able to name the legacy key to
    explain it, so markdown is deliberately not scanned.
    """

    #: Anything but the `_NAME` suffix. Catches `_ID`, and also a future
    #: `_AGENT_IDENTIFIER` or a bare `FOUNDRY_RECOMMENDATION_AGENT`.
    WRONG_SPELLING = re.compile(r"FOUNDRY_RECOMMENDATION_AGENT(?!_NAME\b)")
    SCANNED_SUFFIXES = frozenset({".tf", ".tfvars", ".hcl", ".yml", ".yaml", ".sh", ".py", ".json", ".ps1"})
    SCANNED_ROOTS = ("infra", ".github", "scripts")
    #: This file quotes the legacy spelling to describe and to test it.
    SELF = Path(__file__).resolve()

    def scanned_files(self):
        for root in self.SCANNED_ROOTS:
            base = ROOT / root
            if not base.is_dir():
                continue
            for path in sorted(base.rglob("*")):
                if not path.is_file() or path.suffix not in self.SCANNED_SUFFIXES:
                    continue
                if path.resolve() == self.SELF:
                    continue
                # Local build and cache directories are not repository content.
                if any(part.startswith(".") and part not in (".github",) for part in path.relative_to(ROOT).parts[:-1]):
                    continue
                yield path

    def test_the_guard_scans_something(self):
        """A guard that silently reads nothing passes for the wrong reason."""
        self.assertGreater(len(list(self.scanned_files())), 50)

    def test_no_executable_file_spells_the_agent_variable_as_an_id(self):
        offenders = []
        for path in self.scanned_files():
            text = path.read_text(encoding="utf-8", errors="replace")
            if self.WRONG_SPELLING.search(text):
                offenders.append(str(path.relative_to(ROOT).as_posix()))
        self.assertEqual(
            offenders,
            [],
            "the Foundry recommendation agent variable is FOUNDRY_RECOMMENDATION_AGENT_NAME "
            "and its value is an agent name, not an asst_... id",
        )

    def test_the_guard_would_catch_the_legacy_spelling(self):
        """The negative case, so the assertion above cannot rot into a no-op."""
        self.assertRegex("FOUNDRY_RECOMMENDATION_AGENT_ID", self.WRONG_SPELLING)
        self.assertIsNone(self.WRONG_SPELLING.search("FOUNDRY_RECOMMENDATION_AGENT_NAME"))


class BreakGlassLocalAdminTests(unittest.TestCase):
    """No break-glass local admin on AWS (AWS #213, after core #322 / core PR #345).

    The core's migrator seeds a local admin from `LOCAL_ADMIN_PASSWORD` and,
    since core #345, a migrator run with it unset or blank clears every local
    admin's password and sessions. This appliance never injects it (README,
    "No break-glass local admin is seeded"), so every `210` migrator run is
    the "off" case and there is nothing to revoke. Injecting it later is a
    deliberate decision: it must reach the migrator task (the only place the
    seed and the revocation run), not only web, or the first deploy of a
    post-#345 image revokes it. This guard makes that decision visible.
    """

    SCANNED_SUFFIXES = FoundryRecommendationAgentVariableTests.SCANNED_SUFFIXES
    SCANNED_ROOTS = FoundryRecommendationAgentVariableTests.SCANNED_ROOTS
    SELF = FoundryRecommendationAgentVariableTests.SELF
    scanned_files = FoundryRecommendationAgentVariableTests.scanned_files

    def test_no_executable_file_injects_the_break_glass_password(self):
        offenders = [
            str(path.relative_to(ROOT).as_posix())
            for path in self.scanned_files()
            if "LOCAL_ADMIN_PASSWORD" in path.read_text(encoding="utf-8", errors="replace")
        ]
        self.assertEqual(
            offenders,
            [],
            "AWS seeds no break-glass admin. Adding LOCAL_ADMIN_PASSWORD needs an owner decision, "
            "an optional Secrets Manager secret injected into the migrator task as well as web, "
            "and README updates (AWS #213)",
        )


class RetiredWorkerTests(unittest.TestCase):
    """The cna-worker image is retired (core REVIEW.md R-016); nothing may deploy one again."""

    def test_deploy_wakes_every_service_without_asserting_replica_counts_during_verify(self):
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        roll = next(
            step["run"]
            for step in workflow["jobs"]["apply"]["steps"]
            if step.get("name") == "Roll ECS services to pick up updated secrets"
        )
        services = ("web", "api")
        for service in services:
            self.assertIn(f'"${{NAME_PREFIX}}-{service}"', roll)
        self.assertIn('if [ "$DESIRED" = "0" ]; then', roll)
        self.assertIn("--desired-count 1 --force-new-deployment", roll)
        self.assertIn(
            'aws ecs wait services-stable --cluster "$CLUSTER" --services '
            '"${NAME_PREFIX}-web" "${NAME_PREFIX}-api"',
            roll,
        )

        verify_scripts = "\n".join(
            step["run"] for step in workflow["jobs"]["verify"]["steps"] if "run" in step
        )
        self.assertNotIn("desiredCount", verify_scripts)
        self.assertNotIn("runningCount", verify_scripts)
        self.assertIsNone(WORKER.search(verify_scripts))

    def compare_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        return next(step for step in workflow["jobs"]["detect"]["steps"] if step.get("id") == "compare")["run"]

    def test_image_update_guard_does_not_require_a_worker_image(self):
        # The core's manifest has carried no images.worker since R-016; a guard
        # that requires it fails every 230 run at the detect step.
        script = self.compare_step()
        guard = next(line for line in script.splitlines() if "jq -e" in line and ".sha_tag" in line)
        self.assertNotIn("worker", guard)
        self.assertIsNone(WORKER.search(script), "230's compare step must not read, loop over or emit a worker image")
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        self.assertNotIn("worker_image", workflow["jobs"]["detect"]["outputs"])
        self.assertNotIn("worker_image", workflow["jobs"]["update-dev"]["with"])

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_accepts_a_manifest_with_or_without_worker(self):
        def image(role):
            return f"docker.io/example/cna:{role}-sha-abcdef1"

        def digest(digit):
            return f"docker.io/example/cna@sha256:{digit * 64}"

        current = {
            "sha_tag": "sha-abcdef1",
            "run_id": "1",
            "images": {"api": image("api"), "web": image("web"), "migrator": image("migrator")},
            "digests": {"api": digest("1"), "web": digest("2"), "migrator": digest("3")},
        }
        # Manifests built before core R-016 still carry the worker.
        legacy = json.loads(json.dumps(current))
        legacy["images"]["worker"] = image("worker")
        legacy["digests"]["worker"] = digest("4")
        no_web = json.loads(json.dumps(current))
        del no_web["images"]["web"]
        script = self.compare_step()
        self.assertIn("M=/tmp/latest-build.json", script)
        for label, manifest, expected in (("current", current, 0), ("legacy", legacy, 0), ("no web", no_web, 1)):
            with self.subTest(manifest=label), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "latest-build.json"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                output = Path(directory) / "output"
                result = subprocess.run(
                    ["bash", "-e", "-o", "pipefail", "-c", script.replace("M=/tmp/latest-build.json", f"M='{path.as_posix()}'")],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    cwd=directory,
                    env={
                        **os.environ,
                        "CORE_OWNER": "acme-core",
                        "CORE_REPO": "cna-core",
                        "DOCKERHUB_NAMESPACE": "example",
                        "FORCE": "false",
                        "GITHUB_OUTPUT": str(output),
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                if expected == 0:
                    outputs = github_output(output.read_text(encoding="utf-8"))
                    self.assertEqual(outputs["api_image"], image("api") + "@sha256:" + "1" * 64)
                    self.assertEqual(outputs["web_image"], image("web") + "@sha256:" + "2" * 64)
                    self.assertEqual(outputs["migrator_image"], image("migrator") + "@sha256:" + "3" * 64)
                    self.assertNotIn("worker_image", outputs)

    def run_compare(self, directory, manifest, catalogs, force="false", expect_refusal=False):
        """Run 230's compare step against `manifest` and per-env `catalogs`."""
        if BASH is None:
            self.skipTest("no bash on this host that can start a process")
        path = Path(directory) / "latest-build.json"
        path.write_text(json.dumps(manifest), encoding="utf-8")
        for env_name, catalog in catalogs.items():
            target = Path(directory) / ".deployment-catalog" / env_name
            target.mkdir(parents=True)
            (target / "latest.json").write_text(json.dumps(catalog), encoding="utf-8")
        output = Path(directory) / "output"
        script = self.compare_step()
        self.assertIn("M=/tmp/latest-build.json", script)
        result = subprocess.run(
            [BASH, "-e", "-o", "pipefail", "-c", script.replace("M=/tmp/latest-build.json", f"M='{path.as_posix()}'")],
            capture_output=True,
            text=True,
            timeout=20,
            cwd=directory,
            env={
                **os.environ,
                "CORE_OWNER": "acme-core",
                "CORE_REPO": "cna-core",
                "DOCKERHUB_NAMESPACE": "example",
                "FORCE": force,
                "GITHUB_OUTPUT": str(output),
            },
        )
        if expect_refusal:
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("::error::", result.stdout + result.stderr)
            return result.stdout + result.stderr
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return github_output(output.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_reads_catalog_v1_and_v2_and_refuses_anything_else(self):
        # AWS #174 / Core #355: 230 accepts v1 and the strict v2 contract and
        # emits the same canonical references for both.
        roles = ("cli", "api", "web", "migrator")
        v1 = {
            "sha_tag": "sha-abcdef1",
            "commit": "a" * 40,
            "built_at": "2026-12-26T21:27:05Z",
            "run_id": "52010197405",
            "images": {
                role: "docker.io/example/cna:" + ("" if role == "cli" else f"{role}-") + "sha-abcdef1" for role in roles
            },
            "digests": {role: f"docker.io/example/cna@sha256:{digit * 64}" for role, digit in zip(roles, "0123")},
        }
        v2 = {
            "schema_version": 2,
            **v1,
            "registries": {
                "dockerhub": "docker.io/example/cna",
                "ecr": "123456789012.dkr.ecr.us-east-1.amazonaws.com/vendor/cna",
                "acr": "vendorcna-abc123.azurecr.io/cna",
            },
            "evidence": {
                "role_annotation": True,
                "provenance": "slsaprovenance02",
                "sbom": "buildkit-spdx",
                "signature_storage": "oci-referrers",
            },
        }
        expected = {
            "api_image": "docker.io/example/cna:api-sha-abcdef1@sha256:" + "1" * 64,
            "web_image": "docker.io/example/cna:web-sha-abcdef1@sha256:" + "2" * 64,
            "migrator_image": "docker.io/example/cna:migrator-sha-abcdef1@sha256:" + "3" * 64,
        }
        catalog = {"ai_mode": "byo-api", **expected}
        for label, manifest in (("v1", v1), ("v2", v2), ("v2 dockerhub only", {**v2, "registries": {"dockerhub": "docker.io/example/cna"}})):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                outputs = self.run_compare(directory, manifest, {"dev": catalog, "prod": catalog})
                for key, value in expected.items():
                    self.assertEqual(outputs[key], value)
                self.assertEqual(outputs["sha_tag"], "sha-abcdef1")
                self.assertEqual(outputs["source_run_id"], "52010197405")
                self.assertEqual(outputs["dev_behind"], "false")
                self.assertEqual(outputs["prod_ai_mode"], "byo-api")

        def changed(base, path, value):
            manifest = json.loads(json.dumps(base))
            target = manifest
            for key in path[:-1]:
                target = target[key]
            if value is KeyError:
                del target[path[-1]]
            else:
                target[path[-1]] = value
            return manifest

        refused = (
            ("v2 evidence differs", changed(v2, ("evidence", "sbom"), "cyclonedx")),
            ("v2 evidence missing", changed(v2, ("evidence",), KeyError)),
            ("v2 registries missing", changed(v2, ("registries",), KeyError)),
            ("v2 unknown registry", changed(v2, ("registries", "gcr"), "gcr.io/example/cna")),
            ("v2 foreign dockerhub", changed(v2, ("registries", "dockerhub"), "docker.io/other/cna")),
            ("v2 malformed ecr", changed(v2, ("registries", "ecr"), "evil.example.com/cna")),
            ("v2 malformed acr", changed(v2, ("registries", "acr"), "evil.example.com/cna")),
            ("v2 without cli", changed(changed(v2, ("images", "cli"), KeyError), ("digests", "cli"), KeyError)),
            ("v2 without migrator", changed(changed(v2, ("images", "migrator"), KeyError), ("digests", "migrator"), KeyError)),
            ("v2 without commit", changed(v2, ("commit",), KeyError)),
            ("v2 numeric run_id", changed(v2, ("run_id",), 52010197405)),
            ("v2 unknown top-level key", changed(v2, ("extra",), "x")),
            ("schema_version 3", changed(v2, ("schema_version",), 3)),
            ("schema_version as a string", changed(v2, ("schema_version",), "2")),
            ("schema_version 1 spelled out", changed(v1, ("schema_version",), 1)),
            ("v1 body with v2 registries", changed(v1, ("registries",), v2["registries"])),
            ("v1 body with v2 evidence", changed(v1, ("evidence",), v2["evidence"])),
        )
        for label, manifest in refused:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                self.run_compare(directory, manifest, {"dev": catalog}, expect_refusal=True)
        # AWS #207 / AZURE #164: 230 compared only the API sha tag, so an
        # environment whose catalog recorded a web or migrator from another
        # build was never reported behind.
        def ref(role, tag, digit):
            return f"docker.io/example/cna:{role}-{tag}@sha256:{digit * 64}"

        manifest = {
            "sha_tag": "sha-abcdef1",
            "run_id": "1",
            "images": {role: f"docker.io/example/cna:{role}-sha-abcdef1" for role in ("api", "web", "migrator")},
            "digests": {
                "api": "docker.io/example/cna@sha256:" + "1" * 64,
                "web": "docker.io/example/cna@sha256:" + "2" * 64,
                "migrator": "docker.io/example/cna@sha256:" + "3" * 64,
            },
        }
        current = {
            "ai_mode": "byo-api",
            "api_image": ref("api", "sha-abcdef1", "1"),
            "web_image": ref("web", "sha-abcdef1", "2"),
            "migrator_image": ref("migrator", "sha-abcdef1", "3"),
        }

        def variant(**changes):
            catalog = dict(current)
            for key, value in changes.items():
                if value is None:
                    del catalog[key]
                else:
                    catalog[key] = value
            return catalog

        cases = (
            ("all three match", current, "false"),
            ("stale web tag", variant(web_image=ref("web", "sha-0000000", "9")), "true"),
            ("web same tag, other digest", variant(web_image=ref("web", "sha-abcdef1", "9")), "true"),
            ("stale migrator", variant(migrator_image=ref("migrator", "sha-0000000", "9")), "true"),
            ("catalog predates migrator", variant(migrator_image=None), "true"),
            ("catalog migrator empty", variant(migrator_image=""), "true"),
            ("web recorded without digest", variant(web_image="docker.io/example/cna:web-sha-abcdef1"), "true"),
            ("stale api", variant(api_image=ref("api", "sha-0000000", "9")), "true"),
        )
        for label, catalog, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as directory:
                outputs = self.run_compare(directory, manifest, {"dev": catalog, "prod": catalog})
                self.assertEqual(outputs["dev_behind"], expected)
                self.assertEqual(outputs["prod_behind"], expected)
                # ai_mode is passed through unchanged whether or not it is behind.
                self.assertEqual(outputs["dev_ai_mode"], "byo-api")
                self.assertEqual(outputs["prod_ai_mode"], "byo-api")

        with self.subTest(case="never deployed stays skipped"), tempfile.TemporaryDirectory() as directory:
            outputs = self.run_compare(directory, manifest, {"dev": current}, force="true")
            self.assertEqual(outputs["dev_behind"], "true")
            self.assertEqual(outputs["prod_behind"], "false")
            self.assertEqual(outputs["prod_ai_mode"], "saas")

        with self.subTest(case="manifest without migrator"), tempfile.TemporaryDirectory() as directory:
            no_migrator = json.loads(json.dumps(manifest))
            del no_migrator["images"]["migrator"]
            del no_migrator["digests"]["migrator"]
            outputs = self.run_compare(directory, no_migrator, {"dev": variant(migrator_image=None)})
            self.assertEqual(outputs["dev_behind"], "false")
            self.assertEqual(outputs["migrator_image"], "")

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_image_update_refreshes_an_open_prod_request_for_the_same_tag(self):
        # AWS #207: a digest-only change makes prod behind under the same sha
        # tag, so the open request with that title must carry the new refs.
        if BASH is None:
            self.skipTest("no bash on this host that can start a process")
        workflow = yaml.safe_load((WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8"))
        script = workflow["jobs"]["request-prod"]["steps"][0]["run"]
        fake_curl = (
            "#!/usr/bin/env bash\n"
            'method=GET; prev=""; url=""\n'
            'for a in "$@"; do [ "$prev" = -X ] && method=$a; case $a in https://*) url=$a;; esac; prev=$a; done\n'
            'case "$url" in */labels) exit 0;; esac\n'
            'echo "$method $url" >> "$FAKE_DIR/calls"\n'
            'if [ "$method" = GET ]; then cat "$FAKE_DIR/issues.json"; else cat > "$FAKE_DIR/sent.json"; '
            'echo \'{"number":7,"html_url":"https://example.invalid/7"}\'; fi\n'
        )

        def run(directory, issues):
            fake = Path(directory)
            (fake / "curl").write_text(fake_curl, encoding="utf-8", newline="\n")
            (fake / "issues.json").write_text(json.dumps(issues), encoding="utf-8")
            env = {
                **os.environ,
                "FAKE_DIR": fake.as_posix(),
                "GH_TOKEN": "",
                "REPO": "acme/appliance",
                "SHA_TAG": "sha-abcdef1",
                "API_IMAGE": "docker.io/example/cna:api-sha-abcdef1@sha256:" + "1" * 64,
                "WEB_IMAGE": "docker.io/example/cna:web-sha-abcdef1@sha256:" + "2" * 64,
                "MIGRATOR_IMAGE": "docker.io/example/cna:migrator-sha-abcdef1@sha256:" + "3" * 64,
                "AI_MODE": "saas",
                "SOURCE_REPO": "acme/core",
                "SOURCE_RUN_ID": "1",
                "RUNNER_TEMP": fake.as_posix(),
            }
            prelude = (
                f"D='{fake.as_posix()}'; if command -v cygpath >/dev/null; then D=$(cygpath -u \"$D\"); fi\n"
                'chmod +x "$D/curl"; export PATH="$D:$PATH"\n'
            )
            result = subprocess.run(
                [BASH, "-e", "-o", "pipefail", "-c", prelude + script],
                capture_output=True,
                text=True,
                timeout=20,
                cwd=directory,
                env=env,
                stdin=subprocess.DEVNULL,
            )
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            calls = (fake / "calls").read_text(encoding="utf-8").split()
            sent = fake / "sent.json"
            return calls, json.loads(sent.read_text(encoding="utf-8")) if sent.exists() else None

        title = "Update available for prod: sha-abcdef1"
        with self.subTest(case="no open request"), tempfile.TemporaryDirectory() as directory:
            calls, sent = run(directory, [])
            self.assertIn("POST", calls)
            body = sent["body"]
            self.assertIn("web-sha-abcdef1@sha256:" + "2" * 64, body)
        with self.subTest(case="open request with older digest"), tempfile.TemporaryDirectory() as directory:
            stale = body.replace("2" * 64, "9" * 64)
            calls, sent = run(directory, [{"number": 7, "title": title, "body": stale}])
            self.assertIn("PATCH", calls)
            self.assertNotIn("POST", calls)
            self.assertEqual(sent["body"], body)
        with self.subTest(case="open request already current"), tempfile.TemporaryDirectory() as directory:
            calls, sent = run(directory, [{"number": 7, "title": title, "body": body}])
            self.assertEqual(calls, ["GET", "https://api.github.com/repos/acme/appliance/issues?state=open&labels=update-available&per_page=100"])
            self.assertIsNone(sent)

    def test_no_workflow_script_or_template_references_a_worker(self):
        paths = [
            *sorted(WORKFLOWS.glob("*.yml")),
            *sorted((ROOT / ".github" / "ISSUE_TEMPLATE").glob("*")),
            *sorted((ROOT / "scripts" / "ci").glob("*.sh")),
        ]
        self.assertTrue(paths)
        for path in paths:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                hits = [n for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1) if WORKER.search(line)]
                self.assertEqual(hits, [])

    def test_terraform_declares_no_worker(self):
        # The `removed` block that forgot module.observability's worker log
        # group was retired under #49: no environment had applied anything, so
        # nothing worker-shaped is left in Terraform code (comments aside). A
        # clone whose state still holds the group gets a plan that
        # refuse_destructive_plan.py refuses, never a deletion.
        files = tf_source.terraform_files(TERRAFORM)
        self.assertTrue(files)
        for path in files:
            with self.subTest(path=path.relative_to(ROOT).as_posix()):
                hits = [
                    number
                    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1)
                    if WORKER.search(line) and not line.strip().startswith("#")
                ]
                self.assertEqual(hits, [])


def _bash_runs():
    """True when `bash` on PATH can actually execute a script.

    On a Windows checkout `bash` usually resolves to the WSL stub, which is on
    PATH but cannot run anything (`execvpe(/bin/bash) failed`).
    """
    if not shutil.which("bash"):
        return False
    try:
        return subprocess.run(["bash", "-c", "exit 0"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


BASH_RUNS = _bash_runs()
BOARD_URL = "https://github.com/users/synthetic-owner/projects/1"
BOARD_ITEM_URL = "https://github.com/synthetic-owner/synthetic-repo/issues/1"
# Not a credential: the step only checks this is non-empty before calling the
# mocked `gh`, which never authenticates.
BOARD_TOKEN = "synthetic-value-not-a-real-credential"


class ProjectBoardShellTests(unittest.TestCase):
    """380 files new items on the shared board; it must never gate one.

    The board is user-owned, and the App installation token behind it cannot
    write a user-owned Project (board issue #162). Before these tests the add
    step let `gh`'s non-zero exit propagate, so every newly opened issue and
    pull request got a red `380 - Project Board` run that said nothing about
    the item: every run that reached the add has failed, in both appliances.
    """

    def setUp(self):
        # Skipping is a developer convenience on a machine without a usable
        # shell. In CI it would delete the only guard this fix has.
        if not BASH_RUNS:
            if os.environ.get("CI"):
                self.fail("CI is set but `bash` cannot execute: these guards would skip silently.")
            self.skipTest("no usable bash on PATH (this is an error under CI)")

    def add_step(self):
        workflow = yaml.safe_load((WORKFLOWS / "380-project-board.yml").read_text(encoding="utf-8"))
        script = workflow["jobs"]["add-to-board"]["steps"][0]["run"]
        # The body must read its inputs from env, so it is testable as written.
        self.assertNotIn("${{", script)
        return script

    def run_add(self, *, gh_status=0, gh_stderr="", board_url=BOARD_URL, token=BOARD_TOKEN):
        script = self.add_step()
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        path = Path(directory)
        gh = path / "gh"
        # Records the argv it was given, so a test can assert what the step
        # asked for rather than a string this mock invented, and renders the
        # success line the way `gh` would: it is `gh` that applies --jq, so the
        # mock supplies the one field real item-add output would have.
        gh.write_text(
            "#!/usr/bin/env bash\n"
            'printf "%s\\n" "$*" > "$MOCK_GH_ARGV"\n'
            'printf "%s" "$MOCK_GH_STDERR" >&2\n'
            '[ "$MOCK_GH_STATUS" -eq 0 ] && printf "Added %s as item PVTI_synthetic\\n" "$MOCK_ITEM_URL"\n'
            'exit "$MOCK_GH_STATUS"\n',
            encoding="utf-8",
        )
        gh.chmod(0o755)
        self.argv_file = path / "argv"
        result = subprocess.run(
            ["bash", "-e", "-c", script],
            capture_output=True,
            text=True,
            timeout=10,
            env={
                **os.environ,
                "PATH": f"{path}{os.pathsep}{os.environ['PATH']}",
                "PROJECT_BOARD_URL": board_url,
                "GH_TOKEN": token,
                "ITEM_URL": BOARD_ITEM_URL,
                "MOCK_GH_STATUS": str(gh_status),
                "MOCK_GH_STDERR": gh_stderr,
                "MOCK_GH_ARGV": str(self.argv_file),
                "MOCK_ITEM_URL": BOARD_ITEM_URL,
            },
        )
        return result

    def gh_argv(self):
        """What the step actually invoked `gh` with, or "" if it never did."""
        return self.argv_file.read_text(encoding="utf-8") if self.argv_file.exists() else ""

    def test_a_board_that_rejects_the_token_is_a_warning_not_a_failure(self):
        # The regression itself: this is the live state of both appliances.
        result = self.run_add(gh_status=1, gh_stderr="unknown owner type\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::", result.stdout)
        self.assertIn("unknown owner type", result.stdout)

    def test_a_failure_that_is_not_the_known_gap_is_not_blamed_on_it(self):
        result = self.run_add(gh_status=1, gh_stderr="HTTP 401: Bad credentials\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Bad credentials", result.stdout)
        self.assertIn("NOT the known entitlement gap", result.stdout)

    def test_a_multi_line_gh_failure_produces_exactly_one_annotation(self):
        # A newline inside an annotation starts a second one, which would let
        # gh's output forge a line of its own.
        result = self.run_add(
            gh_status=1, gh_stderr="unknown owner type\n::error::forged\nthird line\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        annotations = [line for line in result.stdout.splitlines() if line.startswith("::")]
        self.assertEqual(len(annotations), 1, result.stdout)
        self.assertIn("third line", annotations[0])

    def test_a_successful_add_reports_the_item_url_the_step_asked_gh_for(self):
        result = self.run_add()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("::warning::", result.stdout)
        # Not a literal the mock invented: the mock echoes the url it was told
        # to render, so an expression that dropped it would show up here.
        self.assertEqual(result.stdout.strip(), f"Added {BOARD_ITEM_URL} as item PVTI_synthetic")
        self.assertIn(f"--url {BOARD_ITEM_URL}", self.gh_argv())

    def test_the_jq_expression_reads_only_fields_item_add_emits(self):
        # `gh project item-add --format json` exports {id, title, body, type,
        # url}. `.content` is item-list's shape; reading it here is not an
        # error -- jq returns null and "Added " + null is "Added " -- so the
        # success line silently loses the item URL, which is the one fact it
        # exists to report. Both appliances shipped exactly that.
        expression = self.add_step().split("--jq '", 1)[1].split("'", 1)[0]
        self.assertNotIn(".content", expression)
        self.assertIn(".url", expression)
        self.assertIn(".id", expression)

    def test_a_missing_token_is_a_notice_and_gh_is_never_called(self):
        result = self.run_add(token="", gh_status=99)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::notice::", result.stdout)
        self.assertEqual(self.gh_argv(), "")

    def test_a_malformed_board_url_still_fails_the_run(self):
        # A variable the owner set wrong is a real misconfiguration, not a
        # missing entitlement: it must stay loud rather than warn and pass.
        result = self.run_add(board_url="https://example.invalid/not-a-project")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(self.gh_argv(), "")

    def test_a_credential_in_the_board_url_is_not_echoed_back(self):
        # A repository variable is never masked the way a secret is, so a value
        # pasted into the wrong settings field would reach the run log.
        pasted_value = "synthetic-basic-auth-value-0123"
        result = self.run_add(
            board_url=f"https://user:{pasted_value}@github.com/users/synthetic-owner/projects/1"
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(pasted_value, result.stdout)
        self.assertNotIn(pasted_value, result.stderr)
        self.assertIn("<redacted>", result.stdout)


class CosignPinInventoryTests(unittest.TestCase):
    """Board AWS ARCH-28 / AZURE ARCH-18.

    The cosign release is pinned in eight workflow files across three
    repositories and only a human keeps them equal. Both appliances' CLAUDE.md
    said it was "pinned identically here and in the core", which reads as two
    places; this appliance alone holds three, and the core holds two more.
    Someone bumping what the sentence described would have left workflows
    verifying with a different cosign release than the one that signed the
    image.

    That is not a hypothetical. `320-publish-portal` gained a verification gate
    and a pin, written in the job's `env` -- and this inventory only read the
    workflow's own `env`, so it never saw it. CLAUDE.md went on saying six, the
    cosign bump to v3.1.6 moved 210 and 220 and left 320 on v3.1.3, and nothing
    failed. A prod-capable workflow verified signatures with a release carrying
    the advisory that attacks exactly that check. Pins are now read at job and
    step level too: a pin anywhere in the file counts.

    Nothing here can read the other two repositories. These assertions cover what
    this one can prove: which of its own workflows carry a pin, that they agree,
    and that CLAUDE.md still names the right number.
    """

    PINNED_WORKFLOWS = {"210-deploy.yml", "220-fast-redeploy.yml", "320-publish-portal.yml"}
    # Three here, three in the sibling appliance, two in the core.
    TOTAL_PINS_ACROSS_THE_PLATFORM = 8

    def _pins(self):
        """Every workflow of this repository that pins a cosign release.

        Read at workflow level *and* at job and step level. The convention is
        workflow level, but a job-level pin verifies exactly the same way, and
        a guard that only looked at the top of the file did not see the 320
        pin for as long as it existed.
        """
        found = {}
        for path in sorted(WORKFLOWS.glob("*.yml")):
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            scopes = [document.get("env") or {}]
            for job in (document.get("jobs") or {}).values():
                if isinstance(job, dict):
                    scopes.append(job.get("env") or {})
                    for step in job.get("steps") or []:
                        if isinstance(step, dict):
                            scopes.append(step.get("env") or {})
            versions = {
                scope["COSIGN_VERSION"] for scope in scopes if scope.get("COSIGN_VERSION") is not None
            }
            if len(versions) > 1:
                raise AssertionError(f"{path.name} pins more than one cosign release: {sorted(versions)}")
            if versions:
                found[path.name] = versions.pop()
        return found

    def test_exactly_the_documented_workflows_carry_a_pin(self):
        self.assertEqual(
            set(self._pins()),
            self.PINNED_WORKFLOWS,
            "a workflow gained or lost a COSIGN_VERSION pin; update CLAUDE.md and "
            "this test together, and tell the sibling appliance and the core",
        )

    def test_the_pins_in_this_repository_agree(self):
        versions = set(self._pins().values())
        self.assertEqual(
            len(versions),
            1,
            f"this repository's workflows verify with different cosign releases: {self._pins()}",
        )

    def test_every_verification_site_reads_the_role_requirement_from_the_variable(self):
        """AWS #125, mirroring Azure #86: the requirement is the repository variable, nowhere else.

        A literal `true` in one workflow would make every pre-core-#207 digest
        undeployable there -- rollback included -- while the other sites still
        accepted it; a literal `false` would quietly ignore the variable.
        """
        for name in sorted(self.PINNED_WORKFLOWS):
            document = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
            self.assertEqual(
                (document.get("env") or {}).get("REQUIRE_SIGNED_IMAGE_ROLE"),
                "${{ vars.REQUIRE_SIGNED_IMAGE_ROLE }}",
                f"{name} must pass REQUIRE_SIGNED_IMAGE_ROLE from the repository variable at workflow level",
            )

    def test_claude_md_states_the_real_count_and_names_the_files(self):
        contract = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        self.assertIn(
            "**eight**",
            contract,
            "CLAUDE.md must state how many files carry the COSIGN_VERSION pin",
        )
        for name in self.PINNED_WORKFLOWS | {"200-build-images.yml", "390-scan-images.yml"}:
            self.assertIn(
                name.removesuffix(".yml"),
                contract,
                f"CLAUDE.md does not name {name}",
            )
        self.assertEqual(
            len(self.PINNED_WORKFLOWS) * 2 + 2,
            self.TOTAL_PINS_ACROSS_THE_PLATFORM,
        )

    #: cosign 3.0 made the new Sigstore bundle format the default, and v3.0.3
    #: shipped "Fix signing/verifying annotations for new bundle". Below it the
    #: signed `role` annotation (core #207, AWS #125) can misbehave, so the
    #: `-a role=` check REQUIRE_SIGNED_IMAGE_ROLE turns on would be unreliable.
    ANNOTATION_FLOOR = (3, 0, 3)

    def test_every_pin_is_at_or_above_the_annotation_floor(self):
        pins = self._pins()
        self.assertTrue(pins, "no COSIGN_VERSION pin was found, so the floor proves nothing")
        for name, version in sorted(pins.items()):
            with self.subTest(workflow=name):
                match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)", str(version))
                self.assertIsNotNone(match, f"{name}: COSIGN_VERSION {version!r} is not vX.Y.Z")
                self.assertGreaterEqual(
                    tuple(int(part) for part in match.groups()),
                    self.ANNOTATION_FLOOR,
                    f"{name}: COSIGN_VERSION {version} is below v3.0.3, the first release "
                    "that verifies annotations in the default bundle format (AWS #125)",
                )


class SignedImageRoleTests(unittest.TestCase):
    """AWS #125 / Azure #86, phase 2 of core #207.

    The core signs `role=<role>` into every digest. `REQUIRE_SIGNED_IMAGE_ROLE`
    -- a repository variable: `true` turns it on, unset, empty or `false` leave
    it off, and any other value fails the run -- makes the shared verifier
    pass `-a role=<role>` to `cosign verify`. It must reach
    every step that calls the verifier from the repository variable (a step it
    does not reach silently verifies without the role), and it must never be
    hardcoded on: every digest signed before core #207 carries no annotation,
    so turning it on early breaks rollback to them.

    The behaviour -- `-a` present when true, absent when off, any other value
    refused before cosign runs, never given to `verify-attestation` -- is
    exercised against a fake cosign in
    `test_verify_image_signature.sh`. These are the static halves.
    """

    VERIFIER = "scripts/ci/verify_image_signature.sh"
    #: A call that verifies an image: the script followed by a role. `bash -n`
    #: in 300-validate only parses it and is not a caller.
    VERIFIER_CALL = re.compile(r"scripts/ci/verify_image_signature\.sh\s+(?:cli|api|web|migrator)\b")
    EXPECTED_CALLERS = {"210-deploy.yml", "220-fast-redeploy.yml", "320-publish-portal.yml"}
    EXPRESSION = "${{ vars.REQUIRE_SIGNED_IMAGE_ROLE }}"

    def _verifier_steps(self):
        """`(workflow, job, step name, effective env)` for every verifier call."""
        found = []
        for path in sorted(WORKFLOWS.glob("*.yml")):
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            workflow_env = document.get("env") or {}
            for job_id, job in (document.get("jobs") or {}).items():
                if not isinstance(job, dict):
                    continue
                job_env = job.get("env") or {}
                for step in job.get("steps") or []:
                    if not isinstance(step, dict) or not self.VERIFIER_CALL.search(str(step.get("run", ""))):
                        continue
                    env = {**workflow_env, **job_env, **(step.get("env") or {})}
                    found.append((path.name, job_id, step.get("name", ""), env))
        return found

    def test_every_verifier_call_reads_the_repository_variable(self):
        steps = self._verifier_steps()
        self.assertTrue(
            self.EXPECTED_CALLERS <= {workflow for workflow, *_ in steps},
            f"expected verifier calls in {sorted(self.EXPECTED_CALLERS)}; found {steps}",
        )
        for workflow, job, name, env in steps:
            with self.subTest(workflow=workflow, job=job, step=name):
                self.assertEqual(
                    env.get("REQUIRE_SIGNED_IMAGE_ROLE"),
                    self.EXPRESSION,
                    "a step that calls the verifier must receive REQUIRE_SIGNED_IMAGE_ROLE "
                    "from the repository variable, never a literal",
                )

    def test_no_workflow_hardcodes_the_role_requirement(self):
        # The flip is a human decision recorded on AWS #125, made by setting the
        # repository variable -- never by writing a value into a workflow.
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r"REQUIRE_SIGNED_IMAGE_ROLE\s*[:=]\s*(.+)", text):
                with self.subTest(workflow=path.name, line=match.group(0)):
                    self.assertEqual(match.group(1).strip(), self.EXPRESSION)

    def _verifier_text(self):
        return (ROOT / self.VERIFIER).read_text(encoding="utf-8")

    def _role_requirement_case(self):
        text = self._verifier_text()
        match = re.search(r'case "\$\{REQUIRE_SIGNED_IMAGE_ROLE:-\}" in\n(.*?)\nesac\n', text, re.S)
        self.assertIsNotNone(match, "the REQUIRE_SIGNED_IMAGE_ROLE case statement was not found")
        return text, match.group(1)

    def test_only_the_literal_true_turns_the_annotation_on(self):
        text, case = self._role_requirement_case()
        self.assertRegex(case, r'(?m)^\s+true\)\s+ROLE_ANNOTATION_ARGS=\(-a "role=\$\{ROLE\}"\) ;;$')
        self.assertRegex(case, r'(?m)^\s+""\|false\)\s+ROLE_ANNOTATION_ARGS=\(\) ;;$')
        self.assertEqual(
            text.count("ROLE_ANNOTATION_ARGS=(-a"),
            1,
            "the role annotation must be set in exactly one place, under the literal `true`",
        )

    def test_any_other_value_fails_closed(self):
        # Converged with the Azure appliance (AWS #125): a `True`, `yes` or `1`
        # is refused with an error, not read as off behind a warning -- an
        # operator who meant to turn the check on must not get a green run
        # that never checked the role.
        _, case = self._role_requirement_case()
        other = re.search(r"(?ms)^\s+\*\)\n(.*?)\n\s+;;", case)
        self.assertIsNotNone(other, "the catch-all branch of the role-requirement case was not found")
        self.assertIn("::error::", other.group(1))
        self.assertNotIn("::warning::", other.group(1))
        self.assertRegex(other.group(1), r"(?m)^\s+exit 1$")

    def test_the_role_requirement_is_read_before_cosign_runs(self):
        text = self._verifier_text()
        self.assertLess(
            text.index('case "${REQUIRE_SIGNED_IMAGE_ROLE:-}" in'),
            text.index('echo "${ROLE}: verifying signature on ${REF}"'),
        )

    def test_verify_attestation_is_never_given_an_annotation(self):
        # `cosign attest` has no -a flag, so the attestation cannot carry the
        # role; asking verify-attestation for one would fail every image.
        text = self._verifier_text()
        call = re.search(
            r"cosign_verify_with_either_timestamp \"\$WORK/attestations\.jsonl\" verify-attestation(?:[^\n]*\\\n)*[^\n]*\n",
            text,
        )
        self.assertIsNotNone(call, "the verify-attestation call was not found")
        self.assertNotIn("-a", call.group(0).split())
        self.assertNotIn("ROLE_ANNOTATION", call.group(0))
        # The annotation is passed at the `verify` call site only; the shared
        # timestamp helper must not add it on its own, or verify-attestation
        # would inherit it.
        helper = re.search(r"(?ms)^cosign_verify_with_either_timestamp\(\) \{\n.*?^\}\n", text)
        self.assertIsNotNone(helper, "cosign_verify_with_either_timestamp was not found")
        self.assertNotIn("ROLE_ANNOTATION", helper.group(0))
        verify_call = re.search(
            r"cosign_verify_with_either_timestamp \"\$WORK/signatures\.json\" verify \\\n(?:[^\n]*\\\n)*[^\n]*\n",
            text,
        )
        self.assertIsNotNone(verify_call, "the signature verify call was not found")
        self.assertIn('${ROLE_ANNOTATION_ARGS[@]+"${ROLE_ANNOTATION_ARGS[@]}"}', verify_call.group(0))

    def test_the_tag_prefix_check_is_unconditional(self):
        # It catches a caller-side role/reference transposition before cosign
        # runs, and it is the only role check while the variable is off.
        text = self._verifier_text()
        prefix_check = text.index('if [ "${REF_TAG#"$EXPECTED_TAG_PREFIX"}" = "$REF_TAG" ]; then')
        self.assertLess(prefix_check, text.index("REQUIRE_SIGNED_IMAGE_ROLE:-"))
        self.assertLess(prefix_check, text.index('echo "${ROLE}: verifying signature on ${REF}"'))

    def test_the_two_failure_modes_are_reported_distinctly(self):
        text = self._verifier_text()
        self.assertIn("but not as role '${ROLE}'", text)
        self.assertIn("no signature from the expected identity", text)


class WorkflowNumberReferenceTests(unittest.TestCase):
    """Every workflow number a tracked file names must resolve to a real file.

    Ported from the sibling Azure appliance, where `100-validate-prereqs` told
    the operator in its step summary to "run workflow 211 · Deploy Azure Platform
    (Split)" next. There has been no 211 in either appliance since the import
    from the core -- the deploy workflow is 210 -- so the one instruction the
    preflight exists to give pointed at nothing, and Terraform output
    descriptions and script warnings repeated it.

    The two appliances are structurally identical and share their workflow
    numbering with the core, so the same rot can land here. This repository is
    clean today; the guard is what keeps it clean after the next rename or
    retirement.
    """

    def test_every_workflow_number_named_in_a_tracked_file_exists(self):
        known = existing_workflow_numbers()
        self.assertIn("210", known, "the workflow directory did not parse as expected")
        stale, undecodable = stale_workflow_references(ROOT, known)
        self.assertEqual(
            stale,
            [],
            "these tracked files name a workflow number with no file in .github/workflows:\n"
            + "\n".join(f"  {path}:{line} -> {number}: {text}" for path, line, number, text in stale),
        )
        self.assertEqual(
            undecodable,
            [],
            "these tracked files could not be read as UTF-8, so the guard did not scan "
            "them; re-save them as UTF-8 or add the suffix to the excluded list:\n"
            + "\n".join(f"  {path} ({error})" for path, error in undecodable),
        )

    def test_a_core_owned_workflow_named_in_full_is_not_a_finding(self):
        """The appliance must be able to name the core's workflows.

        CLAUDE.md contract item 5 names 200-build-images (signs) and
        390-scan-images (re-verifies). Neither file exists here.
        """
        line = (
            "two in the sibling appliance, and the core's `200-build-images.yml` (signs) "
            "and `390-scan-images.yml` (re-verifies)."
        )
        self.assertEqual(findings_in_line(line, existing_workflow_numbers()), set())

    def test_a_named_workflow_that_does_not_exist_is_a_finding_even_at_200(self):
        """The bare-number allowance must never excuse a named workflow.

        `200` is allowed as a bare number because this appliance tells
        operators to "run workflow 200". The first version of this guard put
        that number in one list and let it excuse structured references too, so
        `200-build-everything.yml` -- a workflow that exists in no repository of
        the platform -- passed in silence. Since 200 is the most-referenced
        number here, that was the largest hole in the guard.
        """
        known = existing_workflow_numbers()
        for text in (
            "run `200-build-everything.yml` next",
            "see 200-deploy-nowhere for the details",
            "the core's `390-scan-images-v2.yml` runs weekly",
            "`200-build-images-next` replaced it",
            "run 390-scan-everything next",
        ):
            with self.subTest(text=text):
                self.assertNotEqual(
                    findings_in_line(text, known), set(), f"{text!r} should be a finding"
                )

    def test_the_bare_number_allowance_still_works_for_the_core(self):
        """The forms this repository actually uses must stay clean."""
        known = existing_workflow_numbers()
        for text in (
            "Run workflow 200, then workflow 210 for the first deployment.",
            "run the core's workflow `200 · Build Container Images`, then 210",
        ):
            with self.subTest(text=text):
                self.assertEqual(findings_in_line(text, known), set())

    def test_a_backticked_number_that_is_not_a_workflow_is_not_a_finding(self):
        """Ports, statuses, modes and exit codes are not workflow numbers.

        A shape for a backticked bare number read all of these as workflows.
        This appliance's prose is full of them -- ALB listeners, CloudFront
        status polling -- so the shape was removed; see WORKFLOW_NUMBER_SHAPES.
        """
        known = existing_workflow_numbers()
        for text in (
            "the ALB listens on `443` and redirects from `080`",
            "returns `404` when the engagement is unknown",
            "a `503` from the registry is retried",
            "HTTP `200`/`302`/`307` are accepted",
            "chmod `600` on the key, exit code `127` means not found",
            "- **Numbered workflows in bands** (`000` bootstrap, `200` deploy/update)",
        ):
            with self.subTest(text=text):
                self.assertEqual(findings_in_line(text, known), set())

    def test_every_external_slug_names_a_number_absent_from_this_repository(self):
        """An entry that shadows a real local workflow would be a hole."""
        for slug in EXTERNAL_WORKFLOW_SLUGS:
            number = slug.split("-", 1)[0]
            self.assertNotIn(
                number,
                existing_workflow_numbers(),
                f"{slug} is excused as another repository's, but {number} exists here",
            )

    def test_no_workflow_uses_a_reserved_fixture_number(self):
        # The negative fixtures name 999-build-images and expect rejection. If a
        # real workflow ever took the number, those fixtures would start naming a
        # live workflow and the slug allowance would become a hole.
        self.assertEqual(existing_workflow_numbers() & RESERVED_FIXTURE_NUMBERS, set())

    def test_the_guard_reads_a_useful_number_of_files_and_sees_real_references(self):
        """Non-vacuity, on what was read rather than what was listed.

        If `git ls-files` returned nothing, or every file failed to decode,
        every assertion above would pass while reading no bytes. Counting the
        listing is not enough -- it does not notice files dropped at the decode
        step -- so this also requires the scan to have actually found the
        references this repository is known to contain.
        """
        paths = tracked_text_files(ROOT)
        self.assertGreater(len(paths), 50, paths)
        self.assertIn("README.md", [path.as_posix() for path in paths])
        self.assertNotIn("CHANGELOG.md", [path.as_posix() for path in paths])

        seen = 0
        for relative in paths:
            try:
                text = (ROOT / relative).read_text(encoding="utf-8")
            except (UnicodeDecodeError, OSError):
                continue
            for line in text.splitlines():
                structured, bare = workflow_numbers_in_line(line)
                seen += len(structured) + len(bare)
        self.assertGreater(
            seen, 50, "the scan found almost no workflow references; it is not reading the files"
        )


def workflow_step(file_name, job, step_name):
    """One named step of one job, parsed from a workflow file."""
    workflow = yaml.safe_load((WORKFLOWS / file_name).read_text(encoding="utf-8"))
    for step in workflow["jobs"][job]["steps"]:
        if step.get("name") == step_name:
            return step
    raise AssertionError(f"{file_name}: {job} has no step named {step_name!r}")


class _ShellStepTestCase(unittest.TestCase):
    """Base for tests that run a workflow step's real shell body under bash.

    Grepping a workflow for `exit 1` proves only that the characters are
    present. These tests execute the step with stub executables ahead of it on
    PATH, so a step that annotates and returns 0 is caught by its exit code.
    """

    def setUp(self):
        # BASH comes from _resolve_bash(): on Windows a bare `bash` is often
        # the WSL stub that fails every invocation, which would turn each
        # negative fixture below into a false pass.
        if BASH is None:
            if os.environ.get("CI"):
                self.fail("CI is set but no usable bash was found: these guards would skip silently.")
            self.skipTest("no usable bash (this is an error under CI)")
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        self.bin = Path(directory)

    def stub(self, name, body):
        """Install an executable stub ahead of the real tool on PATH."""
        path = self.bin / name
        path.write_text("#!/usr/bin/env bash\n" + body, encoding="utf-8", newline="\n")
        path.chmod(0o755)
        return path

    def run_script(self, script, env):
        return subprocess.run(
            [BASH, "-e", "-c", script],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(self.bin),
            env={
                **os.environ,
                "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
                **env,
            },
        )


#: Synthetic references in the shape validate_image_ref accepts. Not real
#: digests: seven and sixty-four repeated hex characters.
FIXTURE_NAMESPACE = "synthetic-namespace"


def pinned(role, digit):
    return f"docker.io/{FIXTURE_NAMESPACE}/cna:{role}-sha-{digit * 7}@sha256:{digit * 64}"


class FastRedeployHealthGateTests(_ShellStepTestCase):
    """Board AWS ARCH-29.

    220's post-update probe used to annotate and return 0 on every bad
    outcome: a failed probe was a `::warning::`, and a missing CloudFront
    distribution was a `::warning::` plus `exit 0`. A redeploy that left the
    web tier down therefore finished green. It was also a single
    `--max-time 15` attempt taken immediately after an ECS service update,
    which catches the service mid-replacement and so fired on healthy deploys
    too -- noisy on success and silent on failure at once.

    These tests run the step's real shell with stub `aws`, `curl` and `sleep`
    executables, so they assert the exit code rather than the text.
    """

    STEP = "Verify cna-web health after update"
    PREFIX = "cna-dev-use1"
    ALB_DNS = "synthetic-alb-1234567890.us-east-1.elb.amazonaws.com"
    EDGE_HOST = "d1synthetic9edge.cloudfront.net"

    def script(self):
        step = workflow_step("220-fast-redeploy.yml", "refresh", self.STEP)
        script = step["run"]
        # The body must read everything from env, or it is not testable as
        # written -- and an expanded `${{ }}` would be input injected into
        # shell source, which CLAUDE.md forbids.
        self.assertNotIn("${{", script)
        # The step only runs when a web image was given.
        self.assertEqual(step.get("if"), "inputs.web_image != ''")
        return script

    def probe(self, *, codes="200", wait_status=0, alb_dns=None, edge_host=None):
        """Run the health step against stubbed AWS and HTTP.

        `codes` is a space-separated list of HTTP codes the stub `curl`
        returns, one per call, the last repeating; `fail` makes curl exit
        non-zero without printing, which is what a connection failure looks
        like to the step.
        """
        self.stub(
            "aws",
            'printf "%s\\n" "$*" >> "$MOCK_AWS_ARGV"\n'
            'case "$1 $2" in\n'
            '  "ecs wait") exit "$MOCK_ECS_WAIT_STATUS" ;;\n'
            '  "elbv2 describe-load-balancers") printf "%s\\n" "$MOCK_ALB_DNS" ;;\n'
            '  "cloudfront list-distributions") printf "%s\\n" "$MOCK_EDGE_HOST" ;;\n'
            "  *) exit 64 ;;\n"
            "esac\n",
        )
        self.stub(
            "curl",
            'printf "%s\\n" "$*" >> "$MOCK_CURL_ARGV"\n'
            'COUNT=$(wc -l < "$MOCK_CURL_ARGV")\n'
            'read -r -a CODES <<< "$MOCK_CURL_CODES"\n'
            "INDEX=$((COUNT - 1))\n"
            '[ "$INDEX" -ge "${#CODES[@]}" ] && INDEX=$(( ${#CODES[@]} - 1 ))\n'
            'CODE="${CODES[$INDEX]}"\n'
            '[ "$CODE" = "fail" ] && exit 7\n'
            'printf "%s" "$CODE"\n',
        )
        # Without this the failing cases would sleep for five real minutes.
        self.stub("sleep", 'printf "%s\\n" "$*" >> "$MOCK_SLEEP_ARGV"\n')
        self.aws_argv = self.bin / "aws-argv"
        self.curl_argv = self.bin / "curl-argv"
        self.sleep_argv = self.bin / "sleep-argv"
        for recorder in (self.aws_argv, self.curl_argv, self.sleep_argv):
            recorder.write_text("", encoding="utf-8", newline="\n")
        return self.run_script(
            self.script(),
            {
                "CLUSTER": f"{self.PREFIX}-cluster",
                "SERVICE": f"{self.PREFIX}-web",
                "PREFIX": self.PREFIX,
                "MOCK_ECS_WAIT_STATUS": str(wait_status),
                "MOCK_ALB_DNS": self.ALB_DNS if alb_dns is None else alb_dns,
                "MOCK_EDGE_HOST": self.EDGE_HOST if edge_host is None else edge_host,
                "MOCK_CURL_CODES": codes,
                "MOCK_AWS_ARGV": str(self.aws_argv),
                "MOCK_CURL_ARGV": str(self.curl_argv),
                "MOCK_SLEEP_ARGV": str(self.sleep_argv),
            },
        )

    def calls(self, recorder):
        return [line for line in recorder.read_text(encoding="utf-8").splitlines() if line]

    def test_a_healthy_probe_passes_on_the_first_attempt(self):
        result = self.probe(codes="200")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("::error::", result.stdout)
        self.assertEqual(len(self.calls(self.curl_argv)), 1, result.stdout)

    def test_the_probe_is_taken_against_the_cloudfront_host(self):
        # Not the ALB: the ALB can be restricted to CloudFront (ARCH-01), so
        # probing it directly would fail every redeploy.
        self.probe(codes="200")
        probed = self.calls(self.curl_argv)[0]
        self.assertIn(f"https://{self.EDGE_HOST}/api/health", probed)
        self.assertNotIn(self.ALB_DNS, probed)

    def test_the_probe_retries_until_the_service_answers(self):
        # The defect's other half: one attempt right after an ECS update
        # catches the service mid-replacement.
        result = self.probe(codes="503 503 000 200")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(self.calls(self.curl_argv)), 4, result.stdout)
        self.assertEqual(len(self.calls(self.sleep_argv)), 3, result.stdout)

    def test_a_probe_that_never_succeeds_fails_the_run(self):
        result = self.probe(codes="503")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(len(self.calls(self.curl_argv)), 20, result.stdout)

    def test_a_curl_that_cannot_connect_fails_the_run(self):
        result = self.probe(codes="fail")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)
        self.assertIn("000", result.stdout)

    def test_an_auth_wall_counts_as_reachable(self):
        # 401/403 means the app answered; the acceptance set is the same one
        # 210 and the sibling's 220 use, so the three cannot drift.
        for code in ("302", "307", "401", "403"):
            with self.subTest(code=code):
                result = self.probe(codes=code)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_missing_cloudfront_distribution_fails_the_run(self):
        # The old step warned and exited 0 here, having verified nothing.
        result = self.probe(edge_host="None", codes="200")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(
            self.calls(self.curl_argv), [], "no probe was possible, so none should be claimed"
        )

    def test_an_empty_cloudfront_lookup_fails_the_run(self):
        result = self.probe(edge_host="", codes="200")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)

    def test_a_missing_load_balancer_fails_the_run(self):
        result = self.probe(alb_dns="None", codes="200")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(self.calls(self.curl_argv), [])

    def test_an_unstable_waiter_alone_does_not_fail_the_run(self):
        # The waiter can time out on a service that settles seconds later, so
        # it stays a warning; the probe is the gate.
        result = self.probe(wait_status=255, codes="200")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("::warning::", result.stdout)

    def test_a_window_of_nothing_but_502_names_the_certificate(self):
        # The same hard gate 210 draws: a persistent 502 behind healthy
        # targets is a missing HTTPS listener, not a slow app.
        result = self.probe(codes="502")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("CNA_ALB_CERTIFICATE_ARN", result.stdout)

    def test_the_step_has_no_path_that_returns_success_unverified(self):
        # Static backstop for the behavioural cases above: the old step's
        # `exit 0` on a missing distribution is exactly the shape to forbid.
        self.assertNotIn("exit 0", self.script())


class RollbackDecisionPathTests(_ShellStepTestCase):
    """Board AWS ARCH-30 (from CORE T-716).

    A rollback against live AWS cannot be exercised here and must not be. What
    is exercised is the decision logic: which references a rollback resolves,
    which it refuses, and whether the guards can be reached at all. These
    tests run 210's two image-resolution steps as written, with `jq` stubbed,
    and assert the resolved references and exit codes.

    They do not prove that a rollback succeeds against AWS: no Terraform runs,
    no ECS service is updated and no cloud call is made.
    """

    POLICY_STEP = "Resolve Docker Hub image defaults"
    PLAN_STEP = "Resolve and validate image references"
    RESOLVER_STEP = "Resolve rollback targets from release catalog"

    def setUp(self):
        super().setUp()
        self.github_env = self.bin / "github-env"
        self.github_output = self.bin / "github-output"
        self.github_summary = self.bin / "github-summary"
        self.jq_argv = self.bin / "jq-argv"
        for recorder in (
            self.github_env,
            self.github_output,
            self.github_summary,
            self.jq_argv,
        ):
            recorder.write_text("", encoding="utf-8", newline="\n")

    def resolve(self, step_name, job, *, jq_output="", records=None, **inputs):
        # `jq` is not installed on every development machine, and stubbing it
        # also makes the catalog lookup deterministic. What the step asked for
        # is asserted from the recorded argv; jq's own behaviour is not under
        # test here.
        workspace = self.bin
        if records is None:
            self.stub("jq", 'printf "%s\\n" "$*" >> "$MOCK_JQ_ARGV"\nprintf "%s" "$MOCK_JQ_OUTPUT"\n')
        else:
            workspace = Path(tempfile.mkdtemp(dir=self.bin))
            catalog = workspace / ".deployment-catalog" / "dev"
            catalog.mkdir(parents=True)
            for i, record in enumerate(records):
                (catalog / f"{i}.json").write_text(json.dumps(record), encoding="utf-8")
        script = workflow_step("210-deploy.yml", job, step_name)["run"]
        self.assertNotIn("${{", script)
        env = {
            "DEPLOY_MODE": "release",
            "INPUT_API_IMAGE": "",
            "INPUT_WEB_IMAGE": "",
            "INPUT_MIGRATOR_IMAGE": "",
            "PREVIOUS_API_IMAGE": "",
            "PREVIOUS_WEB_IMAGE": "",
            "PREVIOUS_MIGRATOR_IMAGE": "",
            "GATED_API_IMAGE": "",
            "GATED_WEB_IMAGE": "",
            "GATED_MIGRATOR_IMAGE": "",
            "EFFECTIVE_API_IMAGE": "",
            "EFFECTIVE_WEB_IMAGE": "",
            "EFFECTIVE_MIGRATOR_IMAGE": "",
            "EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID": "",
            "ENVIRONMENT": "dev",
            "DOCKERHUB_NAMESPACE": FIXTURE_NAMESPACE,
            "GITHUB_WORKSPACE": str(workspace),
            "GITHUB_ENV": str(self.github_env),
            "GITHUB_OUTPUT": str(self.github_output),
            "GITHUB_STEP_SUMMARY": str(self.github_summary),
            "MOCK_JQ_ARGV": str(self.jq_argv),
            "MOCK_JQ_OUTPUT": jq_output,
        }
        env.update(inputs)
        result = self.run_script(script, env)
        written = github_output(self.github_env.read_text(encoding="utf-8"))
        outputs = github_output(self.github_output.read_text(encoding="utf-8"))
        return result, written, outputs

    def plan(self, **kwargs):
        return self.resolve(self.PLAN_STEP, "plan", **kwargs)

    def gates(self, **kwargs):
        return self.resolve(self.POLICY_STEP, "policy-gates", **kwargs)

    # --- what a rollback resolves ------------------------------------------

    def test_a_rollback_deploys_what_the_catalog_resolver_wrote(self):
        # resolve_rollback_target.py writes EFFECTIVE_* into $GITHUB_ENV before
        # this step; those values must win over anything else in scope.
        result, written, outputs = self.plan(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            GATED_API_IMAGE=pinned("api", "a"),
            GATED_WEB_IMAGE=pinned("web", "a"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "a"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["api_image"], pinned("api", "a"))
        self.assertEqual(outputs["web_image"], pinned("web", "a"))
        self.assertEqual(outputs["migrator_image"], pinned("migrator", "a"))
        self.assertEqual(written["EFFECTIVE_API_IMAGE"], pinned("api", "a"))

    def test_a_rollback_without_a_resolver_result_uses_the_previous_references(self):
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
            GATED_API_IMAGE=pinned("api", "b"),
            GATED_WEB_IMAGE=pinned("web", "b"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["api_image"], pinned("api", "b"))
        self.assertEqual(outputs["migrator_image"], pinned("migrator", "b"))

    def test_a_rollback_never_deploys_the_release_inputs(self):
        # The regression that would make a rollback a no-op: resolving the
        # forward images while the run reports itself as a rollback.
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
            GATED_API_IMAGE=pinned("api", "b"),
            GATED_WEB_IMAGE=pinned("web", "b"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(
            set(outputs.values()), {pinned(role, "b") for role in ("api", "web", "migrator")}
        )
        self.assertNotIn("c" * 7, self.github_output.read_text(encoding="utf-8"))

    def test_a_release_ignores_the_previous_references(self):
        result, _, outputs = self.plan(
            DEPLOY_MODE="release",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
            GATED_API_IMAGE=pinned("api", "c"),
            GATED_WEB_IMAGE=pinned("web", "c"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "c"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["api_image"], pinned("api", "c"))

    def test_plan_refuses_a_web_digest_that_the_policy_gate_did_not_approve(self):
        result, _, outputs = self.plan(
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            GATED_API_IMAGE=pinned("api", "c"),
            GATED_WEB_IMAGE=pinned("web", "b"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "c"),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the policy-gated image", result.stdout)
        self.assertEqual(outputs, {})

    def test_plan_refuses_a_migrator_digest_that_the_policy_gate_did_not_approve(self):
        # The release tag agrees, but the exact digest is not the one gated.
        result, _, outputs = self.plan(
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            GATED_API_IMAGE=pinned("api", "c"),
            GATED_WEB_IMAGE=pinned("web", "c"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "c").replace("c" * 64, "d" * 64),
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("differs from the policy-gated image", result.stdout)
        self.assertEqual(outputs, {})

    def test_policy_refuses_an_older_migrator_for_release_and_rollback(self):
        for mode, prefix in (("release", "INPUT"), ("rollback", "PREVIOUS")):
            with self.subTest(mode=mode):
                result, written, outputs = self.gates(
                    DEPLOY_MODE=mode,
                    **{
                        f"{prefix}_API_IMAGE": pinned("api", "c"),
                        f"{prefix}_WEB_IMAGE": pinned("web", "c"),
                        f"{prefix}_MIGRATOR_IMAGE": pinned("migrator", "b"),
                    },
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("same Core build", result.stdout)
                self.assertEqual(written, {})
                self.assertEqual(outputs, {})

    # --- what a rollback refuses -------------------------------------------

    def test_a_rollback_refuses_a_floating_previous_reference(self):
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=f"docker.io/{FIXTURE_NAMESPACE}/cna:api-latest",
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(outputs, {})

    def test_a_rollback_refuses_a_reference_for_the_wrong_role(self):
        # An api reference pasted into the web field would redeploy the wrong
        # container behind the right service name.
        result, _, _ = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("api", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)

    def test_a_rollback_refuses_a_reference_from_another_namespace(self):
        result, _, _ = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b").replace(FIXTURE_NAMESPACE, "someone-else"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)

    # --- the migrator a rollback has to find for itself --------------------

    def test_a_rollback_reads_the_migrator_from_the_record_that_deployed_both_images(self):
        # workflow_dispatch has no previous_migrator_image input, so the step
        # looks the migrator up in the catalog by matching both image references.
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            GATED_API_IMAGE=pinned("api", "b"),
            GATED_WEB_IMAGE=pinned("web", "b"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "b"),
            jq_output=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(outputs["migrator_image"], pinned("migrator", "b"))
        asked = self.jq_argv.read_text(encoding="utf-8").replace("\\", "/")
        self.assertIn(pinned("api", "b"), asked)
        self.assertIn(pinned("web", "b"), asked)
        self.assertIn(".deployment-catalog/dev", asked)

    @unittest.skipUnless(shutil.which("jq"), "rollback catalog fixture requires jq")
    def test_catalog_lookup_handles_reused_api_and_refuses_conflicting_matches(self):
        api = pinned("api", "a")
        web = pinned("web", "b")
        migrator = pinned("migrator", "b")
        old = {"api_image": api, "web_image": pinned("web", "a"), "migrator_image": pinned("migrator", "a")}
        target = {"api_image": api, "web_image": web, "migrator_image": migrator}
        records = [old, target, target, {**target, "migrator_image": ""}]
        conflict = {**target, "migrator_image": pinned("migrator", "c")}
        env = {
            "DEPLOY_MODE": "rollback",
            "PREVIOUS_API_IMAGE": api,
            "PREVIOUS_WEB_IMAGE": web,
            "GATED_API_IMAGE": api,
            "GATED_WEB_IMAGE": web,
            "GATED_MIGRATOR_IMAGE": migrator,
        }
        for resolve in (self.gates, self.plan):
            with self.subTest(job=resolve.__name__):
                result, written, _ = resolve(records=records, **env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(written["EFFECTIVE_MIGRATOR_IMAGE"], migrator)
                for rejected in ([old], [*records, conflict]):
                    result, _, _ = resolve(records=rejected, **env)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("unambiguous migrator", result.stdout)

    def test_a_rollback_with_no_matching_catalog_record_fails(self):
        # Deploying api and web from one release with a migrator from another
        # is a schema mismatch; refusing is the only safe answer.
        result, _, outputs = self.plan(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            jq_output="",
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(outputs, {})

    def test_the_catalog_lookup_is_not_attempted_for_a_release(self):
        self.plan(
            DEPLOY_MODE="release",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            GATED_API_IMAGE=pinned("api", "c"),
            GATED_WEB_IMAGE=pinned("web", "c"),
            GATED_MIGRATOR_IMAGE=pinned("migrator", "c"),
        )
        self.assertEqual(self.jq_argv.read_text(encoding="utf-8"), "")

    # --- the guard in front of the whole path ------------------------------

    def test_the_policy_gates_accept_a_complete_rollback_request(self):
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(written["EFFECTIVE_API_IMAGE"], pinned("api", "b"))

    def test_the_policy_gates_refuse_a_rollback_the_catalog_cannot_satisfy(self):
        # Empty inputs AND an empty resolver result: the resolver either did
        # not run or found no approved, healthy, promotion-ready record, and
        # the resolver itself exits 1 in the second case. Either way the gates
        # must refuse rather than plan an empty reference. Issue #53 relaxed
        # where the references may come from; it relaxed nothing about what
        # counts as a complete, pinned target.
        result, written, _ = self.gates(DEPLOY_MODE="rollback")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("::error::", result.stdout)
        self.assertEqual(written, {})

    def test_the_policy_gates_accept_a_rollback_the_resolver_filled_in(self):
        """Board AWS issue #53 (AWS T-119) / Azure #31 (AZURE T-110).

        The regression this whole change exists for. `policy-gates` used to
        exit 1 whenever the previous_* inputs were empty, while the resolver
        step -- in the plan job only -- ran in exactly that case, so
        resolve_rollback_target.py was unreachable from the Run-workflow
        dialog and the comments promised a behaviour the workflow could not
        deliver. The resolver now runs in policy-gates too, before the gate
        looks at the references, so a rollback launched with nothing pasted
        reaches the plan.

        This fixture is the state the gates see once that step has run: no
        inputs, EFFECTIVE_* written to the environment by the resolver.
        """
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID="900",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for role in ("api", "web", "migrator"):
            self.assertEqual(
                written[f"EFFECTIVE_{role.upper()}_IMAGE"], pinned(role, "a")
            )

    def test_a_resolved_rollback_target_is_shown_before_the_apply_gate(self):
        # Option A's condition in issue #53: a rollback launched with empty
        # inputs targets whatever the catalog said was previous, so the
        # operator must be able to see what they are about to deploy. The
        # summary is written in policy-gates, which is the first job, long
        # before the `hub` apply gate.
        self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID="900",
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("Rollback target", summary)
        self.assertIn("resolved from the release catalog", summary)
        for role in ("api", "web", "migrator"):
            self.assertIn(pinned(role, "a"), summary)

    def test_the_summary_names_the_release_the_resolver_excluded(self):
        # AWS #136 / Azure #96. The exclusion of the release deployed now is
        # the control that stops a rollback resolving to the thing the
        # operator is rolling away from. The run summary is the only
        # operator-facing surface before the apply approval, so the control
        # has to be visible there rather than taken on trust.
        self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
            EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID="900",
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("excluding the release deployed now (run 900)", summary)

    def test_a_catalog_resolution_with_no_named_exclusion_is_refused(self):
        # AWS #136 / Azure #96. resolve_rollback_target.py refuses outright
        # when it cannot identify the release deployed now, and writes
        # EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID beside the references on every
        # exit 0. References arriving without it therefore mean the exclusion
        # cannot be shown -- which is precisely the state the fail-open defect
        # produced. Refuse, rather than print a summary claiming a clean
        # catalog resolution over a target nobody can examine.
        result, _, _ = self.gates(
            DEPLOY_MODE="rollback",
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("did not report which release it excluded", result.stdout)
        self.assertNotIn(
            "resolved from the release catalog",
            self.github_summary.read_text(encoding="utf-8"),
        )

    def test_a_pasted_rollback_target_is_shown_as_pasted(self):
        # The same summary must not claim the catalog chose a target the
        # operator typed in: that would make the audit trail wrong in the one
        # direction that matters during an incident.
        self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("supplied as workflow inputs", summary)
        self.assertNotIn("resolved from the release catalog", summary)

    def test_a_half_filled_rollback_is_refused_rather_than_half_resolved(self):
        # Found by an independent review of the issue #53 fix. The resolver's
        # result takes precedence over the inputs, so if it ran on a dialog
        # with one reference pasted and the other forgotten, it would silently
        # discard the operator's reference and deploy the catalog's choice —
        # while the run summary said nothing had been supplied. The resolver's
        # condition is therefore AND, and this stays a hard error.
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(written, {})

    def test_a_call_passing_only_the_migrator_is_refused_not_displaced(self):
        # AWS #136 / Azure #96 finding 2. With the resolver's `if:` now also
        # requiring previous_migrator_image to be empty, a workflow_call
        # rollback that passes only that reference gets no EFFECTIVE_* at all
        # -- which is this fixture's state -- and must hit the same hard
        # error as any other half-filled rollback. Before the fix the
        # resolver ran, MIGRATOR_IMAGE took the catalog's value over the
        # caller's, and the summary said no references were supplied.
        result, written, _ = self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
        )
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertEqual(written, {})
        self.assertIn("Rollback could not determine a complete target", result.stdout)
        self.assertNotIn(
            "resolved from the release catalog",
            self.github_summary.read_text(encoding="utf-8"),
        )

    def test_the_resolver_cannot_run_when_one_reference_was_pasted(self):
        # The static half of the test above: the behavioural fixture cannot
        # prove the step did not run, because the `if:` is evaluated by the
        # runner, not by the shell.
        for job in ("policy-gates", "plan"):
            condition = workflow_step("210-deploy.yml", job, self.RESOLVER_STEP)["if"]
            with self.subTest(job=job):
                self.assertNotIn(
                    "||",
                    condition,
                    "the rollback resolver in %s runs when EITHER reference is "
                    "empty. Its result wins over the inputs, so on a half-filled "
                    "dialog it discards the reference the operator pasted. The "
                    "condition must be AND: %r" % (job, condition),
                )
                self.assertIn(
                    "inputs.previous_api_image == '' && inputs.previous_web_image == ''",
                    condition,
                    "%s: the resolver must run only when BOTH references are "
                    "empty: %r" % (job, condition),
                )
                self.assertIn(
                    "inputs.previous_migrator_image == ''",
                    condition,
                    "%s: AWS #136 / Azure #96 finding 2 -- a workflow_call "
                    "rollback passing previous_migrator_image alone satisfied "
                    "this condition, the resolver ran, and its migrator "
                    "displaced the caller's while the summary reported that no "
                    "references were supplied. All THREE previous_* references "
                    "must be empty before the catalog chooses: %r"
                    % (job, condition),
                )

    def test_a_pasted_rollback_is_never_reported_as_catalog_resolved(self):
        # Belt and braces for the summary's honesty: even if EFFECTIVE_* were
        # somehow set, a run that carries pasted references must not claim the
        # catalog chose them.
        self.gates(
            DEPLOY_MODE="rollback",
            PREVIOUS_API_IMAGE=pinned("api", "b"),
            PREVIOUS_WEB_IMAGE=pinned("web", "b"),
            PREVIOUS_MIGRATOR_IMAGE=pinned("migrator", "b"),
            EFFECTIVE_API_IMAGE=pinned("api", "a"),
            EFFECTIVE_WEB_IMAGE=pinned("web", "a"),
            EFFECTIVE_MIGRATOR_IMAGE=pinned("migrator", "a"),
        )
        summary = self.github_summary.read_text(encoding="utf-8")
        self.assertIn("supplied as workflow inputs", summary)
        self.assertNotIn("resolved from the release catalog", summary)

    def test_a_release_writes_no_rollback_target_summary(self):
        self.gates(
            DEPLOY_MODE="release",
            INPUT_API_IMAGE=pinned("api", "c"),
            INPUT_WEB_IMAGE=pinned("web", "c"),
            INPUT_MIGRATOR_IMAGE=pinned("migrator", "c"),
        )
        self.assertNotIn(
            "Rollback target", self.github_summary.read_text(encoding="utf-8")
        )

    # --- static wiring the behavioural tests cannot see --------------------

    def test_the_resolver_step_runs_the_real_resolver_under_python3(self):
        # Both jobs, not just the plan: a resolver wired into one of them is
        # how issue #53 happened. Asserted per job so neither can be dropped.
        for job in ("policy-gates", "plan"):
            with self.subTest(job=job):
                step = workflow_step("210-deploy.yml", job, self.RESOLVER_STEP)
                self.assertIn("scripts/ci/resolve_rollback_target.py", step["run"])
                # `python3` is the interpreter on the runner image; `python` is
                # not guaranteed to be there.
                self.assertRegex(step["run"], r"\bpython3\b")
                self.assertIn(
                    ".deployment-catalog/${{ inputs.environment }}",
                    step["env"]["CATALOG_DIR"],
                )

    def test_both_jobs_resolve_the_rollback_target_under_the_same_condition(self):
        # Two different conditions would let the gates judge one reference set
        # and the plan deploy another -- the same class of defect as #53, with
        # the gate and the plan disagreeing instead of the gate and the
        # resolver.
        conditions = {
            job: workflow_step("210-deploy.yml", job, self.RESOLVER_STEP)["if"]
            for job in ("policy-gates", "plan")
        }
        for job, condition in conditions.items():
            with self.subTest(job=job):
                self.assertIn("inputs.deploy_mode == 'rollback'", condition)
                self.assertIn("inputs.previous_api_image == ''", condition)
                self.assertIn("inputs.previous_web_image == ''", condition)
        self.assertEqual(
            conditions["policy-gates"],
            conditions["plan"],
            "the resolver's condition differs between policy-gates and plan, so "
            "the gates can judge a reference set the plan will not resolve "
            "(issue #53): %r" % conditions,
        )

    def test_the_resolver_runs_before_the_gate_that_used_to_reject_it(self):
        # Step order is the whole fix. The resolver writing EFFECTIVE_* into
        # $GITHUB_ENV after the gate has already exited 1 would change nothing.
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        names = [
            step.get("name") for step in workflow["jobs"]["policy-gates"]["steps"]
        ]
        self.assertIn(self.RESOLVER_STEP, names)
        self.assertIn(self.POLICY_STEP, names)
        self.assertLess(
            names.index(self.RESOLVER_STEP),
            names.index(self.POLICY_STEP),
            "the rollback resolver must run before the step that rejects an "
            "incomplete rollback, or it cannot supply what that step demands "
            "(issue #53): %r" % names,
        )

    def test_the_gates_read_the_resolver_result_rather_than_only_the_inputs(self):
        # The textual half of the behavioural test above: the gate's rollback
        # branch must fall back from EFFECTIVE_* to the pasted inputs, exactly
        # as the plan job does, so both jobs resolve identically.
        script = workflow_step("210-deploy.yml", "policy-gates", self.POLICY_STEP)["run"]
        for role in ("API", "WEB", "MIGRATOR"):
            self.assertIn(
                "${EFFECTIVE_%s_IMAGE:-$PREVIOUS_%s_IMAGE}" % (role, role),
                script,
                "the policy gates ignore the resolver's %s result, so a rollback "
                "launched from the dispatch dialog with empty inputs is rejected "
                "before the plan ever sees it (issue #53)." % role,
            )

    def test_the_apply_job_deploys_exactly_what_the_plan_resolved(self):
        # A rollback that re-resolved its images in the apply job could apply
        # something the plan never showed a human.
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        plan_outputs = workflow["jobs"]["plan"]["outputs"]
        apply_env = workflow["jobs"]["apply"]["env"]
        for role in ("api", "web", "migrator"):
            self.assertEqual(
                plan_outputs[f"{role}_image"],
                f"${{{{ steps.resolve_images.outputs.{role}_image }}}}",
            )
            self.assertEqual(
                apply_env[f"EFFECTIVE_{role.upper()}_IMAGE"],
                f"${{{{ needs.plan.outputs.{role}_image }}}}",
            )

    def test_the_shared_resolver_still_carries_its_byte_identity_marker(self):
        # The Azure appliance has guarded this since AZURE #96 and this
        # repository did not, so the marker could be deleted from this copy
        # with every check green (AWS #159). Kept deliberately close to the
        # sibling's wording so the two are comparable at a glance.
        #
        # NOT a parity check, and it must not be read as one: nothing in this
        # repository can see the Azure appliance's copy, so this would pass
        # against a resolver whose logic had fully diverged. All it asserts is
        # that the marker telling the next editor the file is shared survives,
        # plus the property AWS #136 added: the running release is excluded.
        #
        # The digest half of the problem -- the marker surviving while the
        # bytes change -- is `scripts/ci/test_sibling_shared_files.py`, which
        # records what this file and ten others must hash to.
        source = (ROOT / "scripts" / "ci" / "resolve_rollback_target.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("keep byte-identical across both", source)
        self.assertIn("latest.json", source)


# ---------------------------------------------------------------------------
# Full workload migration gate (AWS #207).
# ---------------------------------------------------------------------------


class WorkloadMigrationWiringTests(unittest.TestCase):
    def test_terraform_waits_for_a_create_time_gate_before_service_updates(self):
        directory = TERRAFORM / "modules" / "compute"
        migration = (directory / "migrations.tf").read_text(encoding="utf-8")
        compute = (directory / "main.tf").read_text(encoding="utf-8")
        for role in ("api", "web"):
            with self.subTest(role=role):
                (_, service), = hcl_blocks(compute, re.compile(rf'resource "aws_ecs_service" "{role}"\s*\{{'))
                self.assertRegex(service, r"depends_on\s*=\s*\[[^]]*\bterraform_data\.migration\b")
        (_, task), = hcl_blocks(migration, re.compile(r'resource "aws_ecs_task_definition" "migrator"\s*\{'))
        (_, gate), = hcl_blocks(migration, re.compile(r'resource "terraform_data" "migration"\s*\{'))
        # The pull reference is the verified migrator digest, rewritten to the
        # vendor ECR repository only when catalog v2 selected one (AWS #174).
        self.assertRegex(task, r"\bimage\s*=\s*local\.pull_migrator_image\b")
        locals_tf = (directory / "locals.tf").read_text(encoding="utf-8")
        self.assertRegex(
            locals_tf,
            r'pull_migrator_image\s*=\s*var\.image_repository == "" \|\| var\.migrator_image == null \? var\.migrator_image :',
        )
        self.assertNotRegex(task, r"\btask_role_arn\s*=")
        self.assertIn('provisioner "local-exec"', gate)
        self.assertNotIn("on_failure", gate)
        self.assertNotIn("when = destroy", gate)
        (_, triggers), = hcl_blocks(gate, re.compile(r"triggers_replace\s*=\s*\{"))
        for ref in (
            "var.web_image", "var.migrator_image", "aws_ecs_task_definition.migrator.arn",
            "var.migration_database", "var.migration_secret_versions",
        ):
            self.assertIn(ref, triggers)
        self.assertRegex(triggers, r"\brun_id\s*=\s*var\.migration_run_id\b")
        self.assertRegex(gate, r"\bMIGRATION_TASK_FAMILY\s*=\s*local\.migrator_family\b")
        self.assertRegex(gate, r"\bMIGRATION_RUN_ID\s*=\s*var\.migration_run_id\b")
        # CORE #341: the drain gate reads the live web service and is bounded
        # by a module variable, then runs before the migrator is launched.
        self.assertRegex(gate, r"\bMIGRATION_WEB_SERVICE\s*=\s*local\.web_service_name\b")
        self.assertRegex(
            gate, r"\bMIGRATION_DRAIN_TIMEOUT_SECONDS\s*=\s*tostring\(var\.migration_drain_timeout_seconds\)",
        )
        runner = (ROOT / "scripts" / "ci" / "run_ecs_migrator.sh").read_text(encoding="utf-8")
        main_flow = runner[runner.index("\ntask_arn=\"\""):]
        self.assertLess(main_flow.index("\nwait_for_prior_tasks"), main_flow.index("\nwait_for_web_drained"))
        self.assertLess(main_flow.index("\nwait_for_web_drained"), main_flow.index("ecs run-task"))
        for environment in ("dev", "prod"):
            root = (TERRAFORM / "environments" / environment / "workload" / "main.tf").read_text(encoding="utf-8")
            self.assertRegex(root, r"migration_secret_versions\s*=\s*module\.runtime\.migration_secret_versions")
            self.assertRegex(root, r"migration_database\s*=\s*module\.database\.migration_database")
            self.assertRegex(root, r"migration_run_id\s*=\s*var\.migration_run_id")

    def test_selected_migrator_is_bound_into_all_three_workload_plans(self):
        jobs = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))["jobs"]
        policy = jobs["policy-gates"]
        self.assertEqual(policy["outputs"]["migrator_image"], "${{ steps.policy_images.outputs.migrator_image }}")
        selection = workflow_step("210-deploy.yml", "plan", "Resolve and validate image references")
        self.assertEqual(selection["env"]["GATED_MIGRATOR_IMAGE"], "${{ needs.policy-gates.outputs.migrator_image }}")
        for job in ("plan", "apply_platform", "apply"):
            with self.subTest(job=job):
                plans = [step["run"] for step in jobs[job]["steps"]
                         if "terraform plan " in step.get("run", "") and WORKLOAD_AI_MODE_ARGUMENT in step["run"]]
                self.assertEqual(len(plans), 1)
                self.assertIn('-var="migrator_image=${EFFECTIVE_MIGRATOR_IMAGE}"', plans[0])
                self.assertIn('-var="migration_run_id=${GITHUB_RUN_ID}"', plans[0])
                if job != "plan":
                    self.assertEqual(jobs[job]["env"]["EFFECTIVE_MIGRATOR_IMAGE"], "${{ needs.plan.outputs.migrator_image }}")
        for step in jobs["apply"]["steps"]:
            self.assertNotIn("migrator-task-definition.json", step.get("run", ""))

    def test_drift_plans_use_the_deployed_migrator(self):
        for workflow in ("350-drift-dev.yml", "360-drift-prod.yml"):
            with self.subTest(workflow=workflow):
                jobs = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"]
                plans = [step["run"] for job in jobs.values() for step in job["steps"]
                         if "terraform plan " in step.get("run", "") and WORKLOAD_AI_MODE_ARGUMENT in step["run"]]
                self.assertEqual(len(plans), 1)
                self.assertIn("""MIGRATOR_IMAGE=$(catalog_value '.migrator_image' "")""", plans[0])
                self.assertIn('-var="migrator_image=${MIGRATOR_IMAGE}"', plans[0])
                self.assertIn("""MIGRATION_RUN_ID=$(catalog_value '.workflow_run_id' "")""", plans[0])
                self.assertIn('-var="migration_run_id=${MIGRATION_RUN_ID}"', plans[0])
                self.assertNotIn("GITHUB_RUN_ID", plans[0])


class AIConfigEpochWiringTests(unittest.TestCase):
    def test_both_workload_tiers_consume_the_same_mode_independent_epoch(self):
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                directory = TERRAFORM / "environments" / environment / "workload"
                locals_source = (directory / "locals.tf").read_text(encoding="utf-8")
                main_source = (directory / "main.tf").read_text(encoding="utf-8")
                (_, epoch), = hcl_blocks(locals_source, re.compile(r'resource "terraform_data" "ai_config_epoch"\s*\{'))
                (_, triggers), = hcl_blocks(epoch, re.compile(r"triggers_replace\s*=\s*\{"))
                self.assertRegex(triggers, r"\bmode\s*=\s*var\.ai_mode\b")
                self.assertRegex(triggers, r"\bproviders\s*=\s*sort\(local\.effective_byo_ai_providers\)")
                # #217: the configured order is the core's tie-break, so the
                # contract keeps it; only the epoch trigger sorts it.
                self.assertRegex(
                    locals_source,
                    r"effective_byo_ai_providers\s*=\s*local\.ai_saas \? \[\] : distinct\(var\.byo_ai_providers\)",
                )
                (_, shared), = hcl_blocks(locals_source, re.compile(r"ai_mode_env_vars\s*=\s*\{"))
                self.assertRegex(shared, r"CNA_AI_CONFIG_EPOCH\s*=\s*terraform_data\.ai_config_epoch\.id\b")
                (_, compute), = hcl_blocks(main_source, re.compile(r'module "compute"\s*\{'))
                for role in ("web", "api"):
                    self.assertRegex(compute, rf"\b{role}_environment\s*=\s*merge\([^)]*local\.ai_mode_env_vars\b")

    def test_rollback_replaces_epoch_in_all_workload_plans_without_changing_release_plans(self):
        for job, step_name in (
            ("plan", "Terraform plan (workload)"),
            ("apply_platform", "Terraform plan (workload) — post-platform"),
            ("apply", "Terraform plan (workload) — post-platform"),
        ):
            with self.subTest(job=job):
                step = workflow_step("210-deploy.yml", job, step_name)
                self.assertEqual(step["env"]["DEPLOY_MODE"], "${{ inputs.deploy_mode }}")
                script = step["run"]
                self.assertRegex(
                    script,
                    r'if \[\[ "\$DEPLOY_MODE" == "rollback" \]\]; then\n'
                    r' +OPTIONAL_TERRAFORM_ARGS\+=\("-replace=terraform_data\.ai_config_epoch"\)\nfi\n',
                )
                self.assertEqual(script.count("-replace=terraform_data.ai_config_epoch"), 1)
                self.assertRegex(script, r'terraform plan -out=tfplan[\s\S]*"\$\{OPTIONAL_TERRAFORM_ARGS\[@\]\}"')

    def test_legacy_byo_images_are_gated_before_planning_or_fast_mutation(self):
        full = "Require epoch-aware images in BYO mode"
        step = workflow_step("210-deploy.yml", "policy-gates", full)
        self.assertEqual(step["if"], "inputs.ai_mode == 'byo-api'")
        self.assertIn('--ai-epoch "$EFFECTIVE_API_IMAGE" "$EFFECTIVE_WEB_IMAGE"', step["run"])
        names = job_step_names("210-deploy.yml", "policy-gates")
        self.assertLess(names.index(full), names.index("Set up Terraform"))
        fast = "Protect the deployed BYO AI configuration"
        names = job_step_names("220-fast-redeploy.yml", "refresh")
        self.assertLess(names.index("Verify the replacement web image against the deployed TLS mode"), names.index(fast))
        for role in ("api", "web"):
            self.assertLess(names.index(fast), names.index(f"Update cna-{role} image"))
        gate = workflow_step("220-fast-redeploy.yml", "refresh", fast)
        self.assertEqual(gate["env"]["WEB_TASK_DEFINITION"], "${{ steps.web_tls_floor.outputs.task_definition }}")
        api = workflow_step("220-fast-redeploy.yml", "refresh", "Update cna-api image")
        self.assertEqual(api["env"]["EXPECTED_TASK_DEFINITION"], "${{ steps.ai_epoch.outputs.api_task_definition }}")

    def test_exact_published_digest_and_epoch_ancestry_are_required_per_role(self):
        oldest = image_compatibility.AI_EPOCH_FLOOR
        head = "c" * 40
        env = {
            "CORE_OWNER": "owner",
            "CORE_REPO": "core",
            "GH_TOKEN": "fixture",
            "IMAGE_SIGNING_IDENTITY": "https://github.com/owner/core/.github/workflows/200-build-images.yml@refs/heads/main",
        }
        for role in ("api", "web"):
            ref = pinned(role, "a")
            tag, digest = ref.split("@")
            with patch.dict(os.environ, env):
                for published_digest, status, expected in ((digest, "ahead", 0), (digest, "behind", 1), ("sha256:" + "b" * 64, "ahead", 1)):
                    with self.subTest(role=role, status=status, digest_matches=published_digest == digest):
                        commit = "a" * 40
                        manifest = {
                            "images": {role: tag},
                            "digests": {role: f"docker.io/{FIXTURE_NAMESPACE}/cna@{published_digest}"},
                            "commit": commit,
                            "sha_tag": "sha-aaaaaaa",
                        }
                        page = {"oid": head, "history": {
                            "nodes": [{
                                "file": {"object": {"isTruncated": False, "text": json.dumps(manifest)}},
                                "parents": {"totalCount": 1, "nodes": [{"oid": commit}]},
                            }],
                            "pageInfo": {"hasNextPage": False},
                        }}
                        with (
                            patch.object(image_compatibility, "catalog_page", return_value=page),
                            patch("check_rollback_schema_floor.GitHubCoreHistory._get",
                                  return_value={"status": status, "merge_base_commit": {"sha": oldest}}) as compare,
                        ):
                            self.assertEqual(image_compatibility.check_ai_epoch([ref]), expected)
                            if published_digest == digest:
                                compare.assert_called_once_with(f"compare/{oldest}...{commit}?per_page=1")
                            else:
                                compare.assert_not_called()


class ByoDeployGateWiringTests(unittest.TestCase):
    """AWS #217 (AWS R-021): CNA_ENABLE_BYO_API is checked before any AWS
    session and reaches every Terraform plan that reads ai_mode or the BYO
    egress allowlist, so no plan can run with the gate left at its default."""

    RESOLVER_CALL = re.compile(r"^\s*resolve_byo_ai_config\b(.*)$", re.MULTILINE)
    PLAN_STEP = re.compile(r"^Terraform (?:drift )?plan\b(?! summary)")
    GATE_EXPORT = 'export TF_VAR_enable_byo_api="$ENABLE_BYO_API"'
    PROVIDERS_EXPORT = 'export TF_VAR_byo_ai_providers="$BYO_AI_PROVIDERS_JSON"'
    EXPECTED_PLAN_STEPS = {
        "210-deploy.yml": 5,
        "330-teardown.yml": 1,
        "350-drift-dev.yml": 2,
        "360-drift-prod.yml": 2,
    }

    @staticmethod
    def _workflow(name):
        return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))

    def test_gate_runs_in_policy_gates_before_any_aws_session(self):
        jobs = self._workflow("210-deploy.yml")["jobs"]
        steps = jobs["policy-gates"]["steps"]
        names = [step.get("name", "") for step in steps]
        gate = names.index("Require the BYO deploy gate (R-021)")
        oidc = next(i for i, step in enumerate(steps) if "configure-aws-credentials" in str(step.get("uses", "")))
        self.assertLess(gate, oidc, "the R-021 gate must run before the policy-gates job opens an AWS session")
        self.assertNotIn("if", steps[gate], "the gate must run in every mode: a bad spelling fails saas too")
        self.assertEqual(steps[gate]["env"].get("VAR_ENABLE_BYO_API"), "${{ vars.CNA_ENABLE_BYO_API }}")
        self.assertEqual(len(self.RESOLVER_CALL.findall(steps[gate]["run"])), 1)

        def ancestors(job):
            needs = jobs[job].get("needs") or []
            needs = [needs] if isinstance(needs, str) else needs
            return set(needs).union(*(ancestors(n) for n in needs)) if needs else set()

        for name in jobs:
            if name != "policy-gates":
                with self.subTest(job=name):
                    self.assertIn("policy-gates", ancestors(name), f"{name} could run before the R-021 gate")

    def test_every_plan_step_carries_the_gate(self):
        for workflow, expected in self.EXPECTED_PLAN_STEPS.items():
            plans = [
                step
                for job in self._workflow(workflow)["jobs"].values()
                for step in job.get("steps", [])
                if self.PLAN_STEP.match(step.get("name", ""))
            ]
            self.assertEqual(len(plans), expected, f"{workflow}: plan step inventory changed; review its R-021 wiring")
            for step in plans:
                with self.subTest(workflow=workflow, step=step["name"]):
                    script = step["run"]
                    calls = self.RESOLVER_CALL.findall(script)
                    self.assertEqual(len(calls), 1, "each plan step resolves the BYO config exactly once")
                    self.assertEqual(len(re.findall(r'"\$\w+"', calls[0])), 4, "the resolver takes the gate as its 4th argument")
                    self.assertIn(self.GATE_EXPORT, script)
                    self.assertLess(script.index(calls[0]), script.index(self.GATE_EXPORT))
                    if "(platform)" in step["name"]:
                        self.assertIn(self.PROVIDERS_EXPORT, script, "the platform allowlist needs the resolved providers")


class FastRedeployAIEpochTests(_ShellStepTestCase):
    def test_byo_checks_the_image_and_refuses_missing_or_invalid_epoch(self):
        if not shutil.which("jq"):
            if os.environ.get("CI"):
                self.fail("jq is required in CI")
            self.skipTest("jq is not installed")
        self.stub("aws", 'case "$2" in\n'
                         '  describe-services) printf "%s\\n" "$TASK_DEFINITION" ;;\n'
                         '  describe-task-definition) [[ "$4" == "$TASK_DEFINITION" ]] || exit 98\n'
                         '    printf "%s\\n" "$CONTAINERS" ;;\n'
                         '  *) exit 97 ;;\n'
                         'esac\n')
        self.stub("python3", '[[ "$2" == --ai-epoch && "$3" == "$INPUT_IMAGE" ]] || exit 99\n'
                             'touch checked\nexit "$FLOOR_STATUS"\n')
        step = workflow_step("220-fast-redeploy.yml", "refresh", "Protect the deployed BYO AI configuration")
        for role in ("api", "web"):
            arn = f"arn:aws:ecs:us-east-1:123456789012:task-definition/cna-{role}:42"
            reference = pinned(role, "a")
            for mode, epoch, floor_status, checked, status in (
                ("saas", None, 7, False, 0),
                ("byo-api", None, 0, False, 1),
                ("byo-api", "invalid epoch", 0, False, 1),
                ("byo-api", "a\n", 0, False, 1),
                ("byo-api", "test-epoch", 7, True, 7),
                ("byo-api", "test-epoch", 0, True, 0),
            ):
                with self.subTest(role=role, mode=mode, epoch=epoch, floor_status=floor_status):
                    (self.bin / "checked").unlink(missing_ok=True)
                    (self.bin / "gate.out").unlink(missing_ok=True)
                    environment = [{"name": "CNA_AI_MODE", "value": mode}]
                    if epoch is not None:
                        environment.append({"name": "CNA_AI_CONFIG_EPOCH", "value": epoch})
                    result = self.run_script(step["run"], {
                        "CLUSTER": "test-cluster", "API_SERVICE": "test-api",
                        "GITHUB_WORKSPACE": str(self.bin), "GITHUB_OUTPUT": "gate.out",
                        "INPUT_API_IMAGE": reference if role == "api" else "",
                        "INPUT_WEB_IMAGE": reference if role == "web" else "",
                        "INPUT_IMAGE": reference, "FLOOR_STATUS": str(floor_status),
                        "TASK_DEFINITION": arn, "WEB_TASK_DEFINITION": arn,
                        "CONTAINERS": json.dumps([{"name": f"cna-{role}", "environment": environment}]),
                    })
                    self.assertEqual(result.returncode, status, result.stderr)
                    self.assertEqual((self.bin / "checked").exists(), checked)
                    if role == "api" and status == 0:
                        self.assertEqual((self.bin / "gate.out").read_text().strip(), f"api_task_definition={arn}")
                    else:
                        self.assertFalse((self.bin / "gate.out").exists())


class MigrationAttemptGuardTests(_ShellStepTestCase):
    def test_apply_and_catalog_jobs_require_attempt_one_without_relying_on_policy(self):
        jobs = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))["jobs"]
        for job in ("apply_platform", "apply", "verify"):
            guard = jobs[job]["steps"][0]
            self.assertEqual(guard["name"], "Require a fresh 210 run")
            self.assertNotIn("if", guard)
            self.assertNotIn("continue-on-error", guard)
            for attempt in ("1", "2", ""):
                with self.subTest(job=job, attempt=attempt):
                    result = self.run_script(guard["run"], {"GITHUB_RUN_ATTEMPT": attempt})
                    self.assertEqual(result.returncode, 0 if attempt == "1" else 1, result.stdout)
                    if attempt != "1":
                        self.assertIn("Start a fresh 210 workflow run", result.stdout)


@unittest.skipUnless(shutil.which("jq"), "migration runner requires jq")
class EcsMigratorRunnerTests(_ShellStepTestCase):
    """Exercise the real waiter/exit gate with no AWS CLI on the execution path."""

    def run_migrator(self, scenario, **overrides):
        self.stub("aws", """\
printf '%s\\n' "$*" >> "$CALLS"
shift 2  # explicit --region
case "$1 $2 $3" in
  "rds wait db-instance-available")
    [[ "$SCENARIO" != "db-unavailable" ]] ;;
  "ecs list-tasks --cluster")
    if [[ "$*" == *"--desired-status RUNNING"* ]]; then
      case "$SCENARIO" in
        list-denied) exit 254 ;;
        list-malformed) echo '{}' ;;
        prior-running|prior-missing|prior-describe-denied|prior-wait-lied)
          printf '{"taskArns":["%s"]}\\n' "$PRIOR" ;;
        *) echo '{"taskArns":[]}' ;;
      esac
    elif [[ "$*" == *"--desired-status PENDING"* ]]; then
      case "$SCENARIO" in
        prior-pending) printf '{"taskArns":["%s"]}\\n' "$PRIOR" ;;
        *) echo '{"taskArns":[]}' ;;
      esac
    else
      case "$SCENARIO" in
        prior-stopping|prior-stopped) printf '{"taskArns":["%s"]}\\n' "$PRIOR" ;;
        *) echo '{"taskArns":[]}' ;;
      esac
    fi ;;
  "ecs describe-services --cluster")
    [[ "$*" == *"--services $MIGRATION_WEB_SERVICE "* ]] || exit 112
    lb='[{"targetGroupArn":"'"$WEB_TG"'"}]'
    one='[{"id":"ecs-svc/1","status":"PRIMARY","rolloutState":"COMPLETED"}]'
    case "$WEB_SCENARIO" in
      greenfield) echo '{"services":[],"failures":[{"reason":"MISSING"}]}'; exit 0 ;;
      inactive) echo '{"services":[{"serviceName":"web","status":"INACTIVE","deployments":[]}],"failures":[]}'; exit 0 ;;
      denied) exit 254 ;;
      no-target-group) lb='[]'; deployments="$one" ;;
      slow-steady) sleep 2; deployments="$one" ;;
      rolling) deployments='[{"id":"ecs-svc/2","status":"PRIMARY","rolloutState":"IN_PROGRESS"},{"id":"ecs-svc/1","status":"ACTIVE","rolloutState":"COMPLETED"}]' ;;
      rolling-then-done|rolling-then-slow-done)
        if [[ -f "$WEB_SETTLED" ]]; then
          deployments="$one"
          # A clean answer that arrives after the deadline must not count.
          [[ "$WEB_SCENARIO" == rolling-then-slow-done ]] && sleep 2
        else touch "$WEB_SETTLED"; deployments='[{"id":"ecs-svc/2","status":"PRIMARY","rolloutState":"IN_PROGRESS"}]'; fi ;;
      *) deployments="$one" ;;
    esac
    printf '{"services":[{"serviceName":"web","status":"ACTIVE","deployments":%s,"loadBalancers":%s}],"failures":[]}\\n' "$deployments" "$lb" ;;
  "elbv2 describe-target-groups --output")
    [[ "$WEB_SCENARIO" != tg-list-denied ]] || exit 254
    # The outgoing group of a replacement, plus groups the gate must ignore:
    # another environment's, another VPC's, and a non-web group of this one.
    printf '{"TargetGroups":[%s]}\n' "$(printf '{"TargetGroupArn":"%s","TargetGroupName":"%s","VpcId":"%s"},' \
      "$WEB_TG" test-web vpc-a "$OLD_TG" test-tls vpc-a "$OTHER_TG" test-web vpc-b \
      "$OTHER_TG" test-prod-web vpc-a "$OTHER_TG" test-api vpc-a | sed 's/,$//')" ;;
  "elbv2 describe-target-health --target-group-arn")
    if [[ "$4" == "$OLD_TG" ]]; then
      if [[ "$WEB_SCENARIO" == old-group-draining ]]; then
        echo '{"TargetHealthDescriptions":[{"Target":{"Id":"10.0.1.7","Port":3000},"TargetHealth":{"State":"draining"}}]}'
      else
        echo '{"TargetHealthDescriptions":[]}'
      fi
      exit 0
    fi
    [[ "$4" == "$WEB_TG" ]] || exit 113
    case "$WEB_SCENARIO" in
      draining) echo '{"TargetHealthDescriptions":[{"Target":{"Id":"10.0.1.5","Port":3000},"TargetHealth":{"State":"healthy"}},{"Target":{"Id":"10.0.1.9","Port":3000},"TargetHealth":{"State":"draining"}}]}' ;;
      no-state) echo '{"TargetHealthDescriptions":[{"Target":{"Id":"10.0.1.5","Port":3000},"TargetHealth":{}}]}' ;;
      *) echo '{"TargetHealthDescriptions":[{"Target":{"Id":"10.0.1.5","Port":3000},"TargetHealth":{"State":"healthy"}}]}' ;;
    esac ;;
  "ecs run-task --cluster")
    case "$SCENARIO" in
      denied) exit 254 ;;
      launch-failure) echo '{"tasks":[],"failures":[{"reason":"capacity"}]}' ;;
      *) printf '{"tasks":[{"taskArn":"%s"}],"failures":[]}\\n' "$TASK" ;;
    esac ;;
  "ecs wait tasks-stopped")
    if [[ "$*" == *"$PRIOR"* ]]; then
      case "$SCENARIO" in
        prior-running) exit 255 ;;
        prior-stopping) touch "$PRIOR_DRAINED" ;;
      esac
    else
      [[ "$SCENARIO" != "timeout" ]]
    fi ;;
  "ecs describe-tasks --cluster")
    if [[ "$*" == *"$PRIOR"* ]]; then
      desired=RUNNING
      status=RUNNING
      case "$SCENARIO" in
        prior-missing) echo '{"tasks":[],"failures":[{"reason":"MISSING"}]}'; exit 0 ;;
        prior-stopping)
          desired=STOPPED
          if [[ -f "$PRIOR_DRAINED" ]]; then status=STOPPED; else status=STOPPING; fi ;;
        prior-stopped|prior-describe-denied) desired=STOPPED; status=STOPPED ;;
      esac
      printf '{"tasks":[{"taskArn":"%s","desiredStatus":"%s","lastStatus":"%s"}],"failures":[]}\\n' "$PRIOR" "$desired" "$status"
      # An errored request must not pass even if it printed plausible JSON.
      [[ "$SCENARIO" != "prior-describe-denied" ]]
      exit "$?"
    fi
    case "$SCENARIO" in
      nonzero) CODE=',"exitCode":1' ;;
      no-exit) CODE='' ;;
      wrong-revision) MIGRATION_TASK_DEFINITION=unapproved; CODE=',"exitCode":0' ;;
      *) CODE=',"exitCode":0' ;;
    esac
    printf '{"tasks":[{"taskArn":"%s","taskDefinitionArn":"%s","lastStatus":"STOPPED","containers":[{"name":"cna-migrator"%s}]}],"failures":[]}\\n' "$TASK" "$MIGRATION_TASK_DEFINITION" "$CODE" ;;
  "ecs stop-task --cluster") ;;
  *) exit 111 ;;
esac
""")
        calls = self.bin / "calls"
        calls.write_text("", encoding="utf-8")
        drained = self.bin / "prior-drained"
        drained.unlink(missing_ok=True)
        settled = self.bin / "web-settled"
        settled.unlink(missing_ok=True)
        result = self.run_script('bash "$RUNNER"', {
            "CALLS": str(calls),
            "SCENARIO": scenario,
            "WEB_SCENARIO": "steady",
            "WEB_SETTLED": str(settled),
            "WEB_TG": "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/test-web/abc",
            "OLD_TG": "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/test-tls/def",
            "OTHER_TG": "arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/other/fff",
            "MIGRATION_WEB_SERVICE": "test-web",
            "MIGRATION_NAME_PREFIX": "test",
            "MIGRATION_VPC_ID": "vpc-a",
            "MIGRATION_DRAIN_TIMEOUT_SECONDS": "0",
            "MIGRATION_DRAIN_POLL_SECONDS": "0",
            "RUNNER": str(ROOT / "scripts" / "ci" / "run_ecs_migrator.sh"),
            "TASK": "arn:aws:ecs:us-east-1:111111111111:task/test/123",
            "PRIOR": "arn:aws:ecs:us-east-1:111111111111:task/test/previous",
            "PRIOR_DRAINED": str(drained),
            "MIGRATION_REGION": "us-east-1",
            "MIGRATION_CLUSTER": "test",
            "MIGRATION_TASK_DEFINITION": "arn:aws:ecs:us-east-1:111111111111:task-definition/test:5",
            "MIGRATION_TASK_FAMILY": "test",
            "MIGRATION_RUN_ID": "123456",
            "GITHUB_RUN_ID": "123456",
            "GITHUB_RUN_ATTEMPT": "1",
            "MIGRATION_DATABASE_ID": "test-db",
            "MIGRATION_SUBNETS": "subnet-a,subnet-b",
            "MIGRATION_SECURITY_GROUP": "sg-a",
            "MIGRATION_PROJECT": "test",
            "MIGRATION_LOG_GROUP": "/ecs/test/api",
            "MIGRATION_TOKEN": "synthetic-id",
            **overrides,
        })
        return result, calls.read_text(encoding="utf-8")

    def test_only_successful_stopped_task_passes(self):
        result, calls = self.run_migrator("success")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Database migration completed", result.stdout)
        self.assertIn("ecs run-task --cluster test --launch-type FARGATE", calls)
        self.assertIn("--task-definition arn:aws:ecs:us-east-1:111111111111:task-definition/test:5", calls)
        self.assertIn("assignPublicIp=DISABLED", calls)
        self.assertIn("--client-token synthetic-id", calls)
        self.assertIn("--started-by 210-deploy-123456", calls)
        self.assertLess(calls.index("rds wait"), calls.index("ecs run-task"))
        for status in ("RUNNING", "PENDING", "STOPPED"):
            query = f"ecs list-tasks --cluster test --family test --desired-status {status}"
            self.assertLess(calls.index(query), calls.index("ecs run-task"))
        self.assertLess(calls.index("--desired-status STOPPED"), calls.index("ecs describe-services"))
        self.assertLess(calls.index("ecs describe-services --cluster test --services test-web"), calls.index("ecs run-task"))
        self.assertLess(calls.index("elbv2 describe-target-groups"), calls.index("ecs run-task"))
        self.assertLess(calls.index("elbv2 describe-target-health"), calls.index("ecs run-task"))
        self.assertIn("--target-group-arn arn:aws:elasticloadbalancing:us-east-1:111111111111:targetgroup/test-tls/def", calls)
        self.assertNotIn("targetgroup/other/", calls)
        self.assertLess(calls.index("ecs wait"), calls.index("ecs describe-tasks"))
        self.assertNotIn("stop-task", calls)

    def test_runner_checks_planned_id_against_first_attempt_context_before_aws(self):
        for overrides in ({"GITHUB_RUN_ID": "123457"}, {"GITHUB_RUN_ATTEMPT": "2"}, {"GITHUB_RUN_ATTEMPT": ""}):
            with self.subTest(overrides=overrides):
                result, calls = self.run_migrator("success", **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("does not match a fresh GitHub Actions run", result.stderr)
                self.assertEqual(calls, "")

    def test_prior_task_with_desired_stopped_must_finish_stopping(self):
        result, calls = self.run_migrator("prior-stopping")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("desired=STOPPED, last=STOPPING", result.stdout)
        before_launch = calls.split("ecs run-task", 1)[0]
        self.assertEqual(before_launch.count("ecs describe-tasks"), 2)
        self.assertIn("ecs wait tasks-stopped", before_launch)
        self.assertNotIn("stop-task", before_launch)

    def test_terminal_prior_task_does_not_require_a_wait(self):
        result, calls = self.run_migrator("prior-stopped")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        before_launch = calls.split("ecs run-task", 1)[0]
        self.assertIn("ecs describe-tasks", before_launch)
        self.assertNotIn("ecs wait tasks-stopped", before_launch)

    def test_prior_active_or_unconfirmed_task_blocks_launch(self):
        for scenario in ("prior-running", "prior-pending", "prior-wait-lied", "prior-missing", "prior-describe-denied", "list-denied", "list-malformed"):
            with self.subTest(scenario=scenario):
                result, calls = self.run_migrator(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("ecs run-task", calls)
                self.assertNotIn("ecs stop-task", calls)
                if scenario in ("prior-running", "prior-pending", "prior-wait-lied"):
                    self.assertIn("still active", result.stderr)
                    self.assertIn("migrator/cna-migrator/previous", result.stdout)

    # CORE #341: older web traffic must be drained before the reconciler runs.
    def test_greenfield_or_inactive_web_service_passes_the_drain_gate(self):
        for web in ("greenfield", "inactive"):
            with self.subTest(web=web):
                result, calls = self.run_migrator("success", WEB_SCENARIO=web)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("does not exist yet", result.stdout)
                self.assertNotIn("describe-target-health", calls)
                self.assertIn("ecs run-task", calls)

    def test_web_rollout_or_draining_targets_refuse_after_the_bounded_wait(self):
        for web, evidence in (
            ("rolling", "rollout=IN_PROGRESS"),
            ("draining", "Draining web target 10.0.1.9:3000"),
            # A target-group replacement: the service names only the new
            # group, while the outgoing one still drains.
            ("old-group-draining", "Draining web target 10.0.1.7:3000"),
        ):
            with self.subTest(web=web):
                result, calls = self.run_migrator(
                    "success", WEB_SCENARIO=web,
                    MIGRATION_DRAIN_TIMEOUT_SECONDS="2", MIGRATION_DRAIN_POLL_SECONDS="1",
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(evidence, result.stdout)
                self.assertIn("still rolling or draining after 2s", result.stderr)
                self.assertIn("220-fast-redeploy cannot help", result.stderr)
                self.assertIn("force-new-deployment", result.stderr)
                self.assertIn("services-stable", result.stderr)
                self.assertGreater(calls.count("ecs describe-services"), 1)
                self.assertNotIn("ecs run-task", calls)
                self.assertNotIn("ecs stop-task", calls)

    def test_unreadable_web_state_refuses_without_waiting(self):
        result, calls = self.run_migrator(
            "success", WEB_SCENARIO="denied", MIGRATION_DRAIN_TIMEOUT_SECONDS="60",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not describe the web service test-web", result.stderr)
        self.assertEqual(calls.count("ecs describe-services"), 1)
        self.assertNotIn("ecs run-task", calls)

    def test_unconfirmed_target_health_refuses_without_waiting(self):
        for web, evidence in (
            ("no-target-group", "Could not read the web service target groups"),
            ("no-state", "Could not read target health for"),
            ("tg-list-denied", "Could not list the web target groups in vpc-a"),
        ):
            with self.subTest(web=web):
                result, calls = self.run_migrator(
                    "success", WEB_SCENARIO=web, MIGRATION_DRAIN_TIMEOUT_SECONDS="60",
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(evidence, result.stderr)
                self.assertEqual(calls.count("ecs describe-services"), 1)
                self.assertNotIn("ecs run-task", calls)

    def test_the_poll_never_sleeps_past_the_drain_deadline(self):
        started = time.monotonic()
        result, calls = self.run_migrator(
            "success", WEB_SCENARIO="rolling",
            MIGRATION_DRAIN_TIMEOUT_SECONDS="1", MIGRATION_DRAIN_POLL_SECONDS="30",
        )
        self.assertLess(time.monotonic() - started, 20)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("still rolling or draining after 1s", result.stderr)
        self.assertNotIn("ecs run-task", calls)

    def test_rollout_that_finishes_within_the_wait_lets_the_migrator_run(self):
        result, calls = self.run_migrator(
            "success", WEB_SCENARIO="rolling-then-done",
            MIGRATION_DRAIN_TIMEOUT_SECONDS="30", MIGRATION_DRAIN_POLL_SECONDS="0",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls.count("ecs describe-services"), 2)
        self.assertIn("one completed deployment and no draining targets", result.stdout)
        self.assertIn("Database migration completed", result.stdout)

    def test_a_clean_probe_that_returns_after_the_deadline_does_not_count(self):
        result, calls = self.run_migrator(
            "success", WEB_SCENARIO="rolling-then-slow-done",
            MIGRATION_DRAIN_TIMEOUT_SECONDS="1", MIGRATION_DRAIN_POLL_SECONDS="0",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("only after the 1s deadline", result.stdout)
        self.assertIn("still rolling or draining after 1s", result.stderr)
        self.assertNotIn("ecs run-task", calls)

    def test_a_slow_first_probe_does_not_pass_a_positive_timeout(self):
        result, calls = self.run_migrator(
            "success", WEB_SCENARIO="slow-steady",
            MIGRATION_DRAIN_TIMEOUT_SECONDS="1", MIGRATION_DRAIN_POLL_SECONDS="0",
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("only after the 1s deadline", result.stdout)
        self.assertNotIn("ecs run-task", calls)

    def test_a_zero_timeout_is_one_probe_that_counts_however_slow(self):
        result, calls = self.run_migrator(
            "success", WEB_SCENARIO="slow-steady",
            MIGRATION_DRAIN_TIMEOUT_SECONDS="0", MIGRATION_DRAIN_POLL_SECONDS="0",
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls.count("ecs describe-services"), 1)
        self.assertIn("Database migration completed", result.stdout)
    def test_invalid_drain_timeout_refuses_before_aws(self):
        result, calls = self.run_migrator("success", MIGRATION_DRAIN_TIMEOUT_SECONDS="ten")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("whole seconds", result.stderr)
        self.assertEqual(calls, "")

    def test_failure_never_signals_success(self):
        for scenario in ("db-unavailable", "denied", "launch-failure", "timeout", "nonzero", "no-exit", "wrong-revision"):
            with self.subTest(scenario=scenario):
                result, calls = self.run_migrator(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("Database migration completed", result.stdout)
                if scenario == "db-unavailable":
                    self.assertNotIn("ecs run-task", calls)
                if scenario == "timeout":
                    self.assertEqual(calls.count("ecs wait tasks-stopped"), 3)
                    self.assertNotIn("ecs describe-tasks", calls)
                    self.assertIn("ecs stop-task", calls)



class MigrationDrainGateTerraformWiringTests(unittest.TestCase):
    """CORE #341: traffic cannot move to a new web target group before the gate."""

    COMPUTE = ROOT / "infra" / "terraform" / "modules" / "compute"

    def block(self, file_name, header):
        text = (self.COMPUTE / file_name).read_text(encoding="utf-8")
        self.assertEqual(text.count(header), 1, header)
        body = text.split(header, 1)[1]
        return body[: body.index("\n}\n")]

    def test_the_listener_rule_and_both_services_wait_for_the_migrator(self):
        for header in (
            'resource "aws_lb_listener_rule" "origin_verify" {',
            'resource "aws_ecs_service" "web" {',
            'resource "aws_ecs_service" "api" {',
        ):
            with self.subTest(resource=header):
                depends = re.search(r"depends_on\s*=\s*\[([^\]]*)\]", self.block("main.tf", header))
                self.assertIsNotNone(depends)
                self.assertIn("terraform_data.migration", depends.group(1))
                # AWS #231: a BYO readiness refusal must not move traffic either.
                self.assertIn("terraform_data.byo_readiness", depends.group(1))

    def test_the_gate_receives_what_it_needs_to_find_an_outgoing_target_group(self):
        body = self.block("migrations.tf", 'resource "terraform_data" "migration" {')
        for line in (
            "MIGRATION_WEB_SERVICE           = local.web_service_name",
            "MIGRATION_NAME_PREFIX           = var.name_prefix",
            "MIGRATION_VPC_ID                = var.vpc_id",
        ):
            self.assertIn(line, body)


# ---------------------------------------------------------------------------
# Irreversible-migration floor (AWS #168, after CORE #166 / core PR #258).
#
# Core cf4d389 dropped three Account columns; an image built before it fails
# every sign-in against the migrated schema.
# scripts/ci/check_rollback_schema_floor.py (tested in
# test_check_rollback_schema_floor.py) decides; these tests prove that every
# path able to deploy an older digest calls it before any cloud credential is
# requested, and that a refusal stops the step. 210 runs it in BOTH deploy
# modes -- a release can also name an old image (pasted references, a stale
# update-available issue, a re-run of an old 230 run) -- and 220 runs it for
# every image it is given. Neither carries a condition on the floor steps.
# ---------------------------------------------------------------------------

FLOOR_SCRIPT = "scripts/ci/check_rollback_schema_floor.py"
FLOOR_STEP = "Refuse images older than an irreversible migration floor"
FLOOR_TOKEN_STEP = "Generate GitHub App token (core repository, read)"
FLOOR_SOURCE_STEP = "Validate upstream source for the migration floor check"


def job_step_names(file_name, job):
    workflow = yaml.safe_load((WORKFLOWS / file_name).read_text(encoding="utf-8"))
    return [step.get("name") for step in workflow["jobs"][job]["steps"]]


class MigrationFloorWiringTests(unittest.TestCase):
    def assert_floor_gate(self, file_name, job, before):
        names = job_step_names(file_name, job)
        for name in (FLOOR_SOURCE_STEP, FLOOR_TOKEN_STEP, FLOOR_STEP):
            self.assertIn(name, names, f"{file_name}: {job} lost the step {name!r} (AWS #168)")
            # None of the three carries a condition: any condition skips the
            # check on some path, and a skipped floor check is a pass. (AWS
            # #168 review F1: a rollback-only condition let a release with old
            # references through.)
            self.assertIsNone(
                workflow_step(file_name, job, name).get("if"),
                f"{file_name}: {name!r} must run whenever an older image can be deployed",
            )
        self.assertLess(names.index(FLOOR_SOURCE_STEP), names.index(FLOOR_TOKEN_STEP))
        self.assertLess(names.index(FLOOR_TOKEN_STEP), names.index(FLOOR_STEP))
        for later in before:
            self.assertLess(
                names.index(FLOOR_STEP),
                names.index(later),
                f"{file_name}: the floor check must run before {later!r}",
            )

        source_step = workflow_step(file_name, job, FLOOR_SOURCE_STEP)
        self.assertTrue(invokes_core_source_guard(source_step))

        token_step = workflow_step(file_name, job, FLOOR_TOKEN_STEP)
        self.assertTrue(token_step["uses"].startswith(APP_TOKEN_ACTION))
        self.assertEqual(token_step["with"].get("permission-contents"), "read")
        self.assertEqual(token_step["with"].get("repositories"), "${{ vars.CORE_REPO }}")
        self.assertEqual(token_step["with"].get("owner"), "${{ vars.CORE_OWNER }}")

        floor_step = workflow_step(file_name, job, FLOOR_STEP)
        code = strip_yaml_comments(floor_step["run"])
        self.assertIn(FLOOR_SCRIPT, code)
        self.assertIn("python3", code)
        self.assertNotIn("|| true", code, "a refusal must fail the step")
        self.assertEqual(
            floor_step["env"].get("GH_TOKEN"), f"${{{{ steps.{token_step['id']}.outputs.token }}}}"
        )
        return floor_step

    def test_210_checks_every_effective_image_in_both_modes_before_the_terraform_backend(self):
        # AWS #238: the floor runs after BOTH signature verifications, so it can
        # order the signed commit they record; it still precedes every
        # Terraform backend, plan and apply. The source check and the token
        # stay before Terraform and any AWS credential, so the gates that use
        # the token reject an incompatible image early.
        floor_step = self.assert_floor_gate(
            "210-deploy.yml",
            "policy-gates",
            before=("Resolve Terraform backend targets",),
        )
        names = job_step_names("210-deploy.yml", "policy-gates")
        self.assertLess(names.index("Resolve Docker Hub image defaults"), names.index(FLOOR_STEP))
        for early in ("Validate upstream source for the migration floor check", FLOOR_TOKEN_STEP):
            self.assertLess(names.index(early), names.index("Set up Terraform"))
            self.assertLess(names.index(early), names.index("Configure AWS credentials (OIDC)"))
        code = strip_yaml_comments(floor_step["run"])
        for variable in ("EFFECTIVE_API_IMAGE", "EFFECTIVE_WEB_IMAGE", "EFFECTIVE_MIGRATOR_IMAGE"):
            self.assertIn(f'"${variable}"', code)

    def test_210_plan_and_apply_cannot_run_past_policy_gates(self):
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        needs = workflow["jobs"]["plan"]["needs"]
        needs = [needs] if isinstance(needs, str) else needs
        self.assertIn("policy-gates", needs)

    def test_220_checks_its_images_before_rollout(self):
        floor_step = self.assert_floor_gate(
            "220-fast-redeploy.yml",
            "refresh",
            before=(
                "Update cna-api image",
                "Update cna-web image",
            ),
        )
        code = strip_yaml_comments(floor_step["run"])
        self.assertIn("INPUT_API_IMAGE", code)
        self.assertIn("INPUT_WEB_IMAGE", code)


class SignedCommitFloorWiringTests(unittest.TestCase):
    """AWS #238 (core #361): the floor orders the commit the signature names.

    With REQUIRE_SIGNED_IMAGE_COMMIT `true` each verification step appends
    `<role>=<sha>` to VERIFIED_COMMIT_FILE and the floor step reads the same
    file as SIGNED_COMMITS_FILE. So in 210 and 220 the floor runs after BOTH
    verification steps (Docker Hub and ECR), the two paths are one file, and
    the requirement comes only from the repository variable. 320 runs no floor
    and is unchanged.
    """

    EXPRESSION = "${{ vars.REQUIRE_SIGNED_IMAGE_COMMIT }}"
    COMMIT_FILE = "${{ runner.temp }}/verified-commits"
    VERIFY_STEPS = {
        ("210-deploy.yml", "policy-gates"): (
            "Verify image signatures and provenance",
            "Verify the ECR copies, SBOMs, signatures and provenance",
        ),
        ("220-fast-redeploy.yml", "refresh"): (
            "Verify image signatures and provenance",
            "Verify the ECR copies and resolve the pull references",
        ),
    }

    def test_the_requirement_comes_from_the_repository_variable_at_workflow_level(self):
        for file_name, _ in self.VERIFY_STEPS:
            document = yaml.safe_load((WORKFLOWS / file_name).read_text(encoding="utf-8"))
            self.assertEqual((document.get("env") or {}).get("REQUIRE_SIGNED_IMAGE_COMMIT"), self.EXPRESSION, file_name)

    def test_no_workflow_hardcodes_the_commit_requirement(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            for match in re.finditer(r"REQUIRE_SIGNED_IMAGE_COMMIT\s*[:=]\s*(.+)", text):
                with self.subTest(workflow=path.name, line=match.group(0)):
                    self.assertEqual(match.group(1).strip(), self.EXPRESSION)

    def test_320_is_unchanged(self):
        text = (WORKFLOWS / "320-publish-portal.yml").read_text(encoding="utf-8")
        for token in ("REQUIRE_SIGNED_IMAGE_COMMIT", "VERIFIED_COMMIT_FILE", "SIGNED_COMMITS_FILE"):
            self.assertNotIn(token, text)

    def test_the_floor_runs_after_both_verifications_and_reads_their_file(self):
        for (file_name, job), verify_steps in self.VERIFY_STEPS.items():
            names = job_step_names(file_name, job)
            for verify in verify_steps:
                with self.subTest(workflow=file_name, step=verify):
                    self.assertLess(
                        names.index(verify),
                        names.index(FLOOR_STEP),
                        f"{file_name}: the floor must run after {verify!r}",
                    )
                    step = workflow_step(file_name, job, verify)
                    self.assertEqual((step.get("env") or {}).get("VERIFIED_COMMIT_FILE"), self.COMMIT_FILE)
            floor = workflow_step(file_name, job, FLOOR_STEP)
            self.assertEqual(floor["env"].get("SIGNED_COMMITS_FILE"), self.COMMIT_FILE, file_name)
            self.assertNotIn("VERIFIED_COMMIT_FILE", floor["env"])


class MigrationFloorFastRedeployShellTests(_ShellStepTestCase):
    """Runs 220's floor step with a recording stand-in for the script."""

    def setUp(self):
        super().setUp()
        self.workspace = self.bin / "workspace"
        (self.workspace / "scripts" / "ci").mkdir(parents=True)
        self.argv_log = self.bin / "argv.log"
        # The step calls python3 on the workspace path; stub python3 so the
        # test sees exactly the arguments and controls the exit code.
        self.stub(
            "python3",
            'for a in "$@"; do printf "%s\\n" "$a"; done > "$ARGV_LOG"\nexit "${FLOOR_EXIT:-0}"\n',
        )
        self.script = workflow_step("220-fast-redeploy.yml", "refresh", FLOOR_STEP)["run"]

    def run_step(self, api, web, exit_code):
        return self.run_script(
            self.script,
            {
                "GITHUB_WORKSPACE": str(self.workspace),
                "INPUT_API_IMAGE": api,
                "INPUT_WEB_IMAGE": web,
                "ARGV_LOG": str(self.argv_log),
                "FLOOR_EXIT": str(exit_code),
                "GH_TOKEN": "synthetic-value-not-a-real-credential",
                "CORE_OWNER": "synthetic-owner",
                "CORE_REPO": "synthetic-repo",
            },
        )

    def logged(self):
        return self.argv_log.read_text(encoding="utf-8").splitlines()

    def test_only_the_images_being_rolled_are_checked(self):
        result = self.run_step("", pinned("web", "b"), 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        argv = self.logged()
        self.assertTrue(argv[0].endswith(FLOOR_SCRIPT), argv)
        self.assertEqual(argv[1:], [pinned("web", "b")])

    def test_both_images_are_checked_when_both_are_given(self):
        result = self.run_step(pinned("api", "a"), pinned("web", "b"), 0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.logged()[1:], [pinned("api", "a"), pinned("web", "b")])

    def test_a_refusal_fails_the_step(self):
        result = self.run_step(pinned("api", "a"), "", 1)
        self.assertNotEqual(result.returncode, 0)


class WebTLSFloorWiringTests(unittest.TestCase):
    def test_210_checks_both_modes_and_pins_what_reaches_apply(self):
        workflow = "210-deploy.yml"
        name = "Resolve web TLS mode and verify image compatibility"
        jobs = yaml.safe_load((WORKFLOWS / workflow).read_text(encoding="utf-8"))["jobs"]
        names = job_step_names(workflow, "policy-gates")
        self.assertLess(names.index(FLOOR_TOKEN_STEP), names.index(name))
        self.assertLess(names.index(name), names.index("Set up Terraform"))
        self.assertNotIn("if", workflow_step(workflow, "policy-gates", name))
        self.assertEqual(jobs["policy-gates"]["outputs"]["web_tls_mode"], "${{ steps.web_tls_floor.outputs.mode }}")
        resolve = workflow_step(workflow, "plan", "Resolve and validate image references")
        self.assertEqual(resolve["env"]["GATED_WEB_IMAGE"], "${{ needs.policy-gates.outputs.web_image }}")
        self.assertIn('[ "$WEB_IMG" != "$GATED_WEB_IMAGE" ]', resolve["run"])
        self.assertEqual(jobs["plan"]["outputs"]["web_tls_mode"], "${{ needs.policy-gates.outputs.web_tls_mode }}")
        for job, plan, upstream in (
            ("plan", "Terraform plan (workload)", "policy-gates"),
            ("apply_platform", "Terraform plan (workload) — post-platform", "plan"),
            ("apply", "Terraform plan (workload) — post-platform", "plan"),
        ):
            step = workflow_step(workflow, job, plan)
            self.assertEqual(step["env"]["VAR_WEB_TLS_MODE"], f"${{{{ needs.{upstream}.outputs.web_tls_mode }}}}")

    def test_220_checks_the_deployed_revision_before_either_service_update(self):
        workflow = "220-fast-redeploy.yml"
        name = "Verify the replacement web image against the deployed TLS mode"
        names = job_step_names(workflow, "refresh")
        self.assertLess(names.index("Derive ECS names from environment"), names.index(name))
        self.assertLess(names.index("Verify image signatures and provenance"), names.index(name))
        self.assertLess(names.index(name), names.index("Update cna-api image"))
        self.assertLess(names.index(name), names.index("Update cna-web image"))
        self.assertEqual(workflow_step(workflow, "refresh", name)["if"], "inputs.web_image != ''")
        step = workflow_step(workflow, "refresh", "Update cna-web image")
        self.assertEqual(step["env"]["EXPECTED_TASK_DEFINITION"], "${{ steps.web_tls_floor.outputs.task_definition }}")


class WebMigrationGuardTests(unittest.TestCase):
    def test_210_checks_the_catalog_pair_in_both_release_and_rollback(self):
        workflow = "210-deploy.yml"
        gate = "Verify web and migrator references were published together"
        names = job_step_names(workflow, "policy-gates")
        step = workflow_step(workflow, "policy-gates", gate)
        self.assertLess(names.index(FLOOR_TOKEN_STEP), names.index(gate))
        self.assertLess(names.index(gate), names.index("Set up Terraform"))
        self.assertNotIn("if", step)
        self.assertEqual(step["env"]["GH_TOKEN"], "${{ steps.core-token.outputs.token }}")
        self.assertEqual(
            step["run"],
            'python3 "$GITHUB_WORKSPACE/scripts/ci/check_web_tls_floor.py" --release-pair "$EFFECTIVE_WEB_IMAGE" "$EFFECTIVE_MIGRATOR_IMAGE"',
        )


class FastRedeployWebRefusalTests(_ShellStepTestCase):
    """AWS #240: 220 is api-only once the rollback floor is at CORE #356."""

    WORKFLOW = "220-fast-redeploy.yml"
    STEP = "Refuse web images (220 is api-only past the CORE 356 floor)"

    def test_the_refusal_is_the_first_step_and_runs_only_for_a_web_image(self):
        names = job_step_names(self.WORKFLOW, "refresh")
        self.assertEqual(names[0], self.STEP)
        step = workflow_step(self.WORKFLOW, "refresh", self.STEP)
        self.assertEqual(step["if"], "inputs.web_image != ''")
        self.assertNotIn("env", step)
        self.assertNotIn("${{", step["run"])

    def test_the_web_input_description_survives_yaml_parsing(self):
        # An unquoted " #" starts a YAML comment and truncates the dialog text.
        workflow = yaml.safe_load((WORKFLOWS / self.WORKFLOW).read_text(encoding="utf-8"))
        description = workflow[True]["workflow_dispatch"]["inputs"]["web_image"]["description"]
        self.assertIn("CORE #356 migration floor", description)
        self.assertTrue(description.endswith("replace web with 210"), description)
    def test_a_web_image_is_refused_with_the_recovery(self):
        result = self.run_script(workflow_step(self.WORKFLOW, "refresh", self.STEP)["run"], {})
        self.assertEqual(result.returncode, 1)
        for text in (
            "::error::220 cannot replace web",
            "CORE #356",
            "44003d0",
            "Nothing was changed",
            "api-only",
            "210 · Deploy",
            "force-new-deployment",
            "services-stable",
        ):
            self.assertIn(text, result.stdout)

    def test_the_pre_migration_web_allowance_is_gone(self):
        self.assertFalse((ROOT / "scripts" / "ci" / "check_fast_web_redeploy.py").exists())
        for path in WORKFLOWS.glob("*.yml"):
            self.assertNotIn("check_fast_web_redeploy", path.read_text(encoding="utf-8"), path.name)
        names = job_step_names(self.WORKFLOW, "refresh")
        self.assertNotIn("Refuse web images that may require the shared rate-limit migration", names)

class WebTLSFloorShellTests(_ShellStepTestCase):
    arn = "arn:aws:ecs:us-east-1:123456789012:task-definition/cna-web:42"

    def setUp(self):
        super().setUp()
        self.stub(
            "python3",
            '[[ "$1" == */scripts/ci/check_web_tls_floor.py && "$2" == "$WEB_REF" ]] || exit 99\n'
            'printf "called\\n" > floor.log\nexit "$FLOOR_EXIT"\n',
        )
        self.stub(
            "aws",
            'case "$2" in\n'
            'describe-services) printf "%s\\n" "$TASK_DEFINITION" ;;\n'
            'describe-task-definition) [[ "$4" == "$TASK_DEFINITION" ]] || exit 98\n'
            'printf "%s\\n" "$CONTAINERS" ;;\n'
            '*) printf "%s\\n" "$2" > mutation.log; exit 97 ;;\n'
            'esac\n',
        )

    def run_gate(self, script, mode="", containers=None, refusal=0):
        for path in (self.bin / "gate.out", self.bin / "floor.log"):
            path.unlink(missing_ok=True)
        reference = pinned("web", "b")
        return self.run_script(script, {
            "GITHUB_WORKSPACE": str(self.bin),
            "GITHUB_OUTPUT": "gate.out",
            "VAR_WEB_TLS_MODE": mode,
            "EFFECTIVE_WEB_IMAGE": reference,
            "INPUT_WEB_IMAGE": reference,
            "WEB_REF": reference,
            "FLOOR_EXIT": str(refusal),
            "CLUSTER": "test-cluster",
            "SERVICE": "test-web",
            "TASK_DEFINITION": self.arn,
            "CONTAINERS": json.dumps(containers),
        })

    def test_210_false_or_missing_compatibility_cannot_emit_a_gated_tls_plan(self):
        script = workflow_step("210-deploy.yml", "policy-gates", "Resolve web TLS mode and verify image compatibility")["run"]
        for mode, refusal, status in (("SELF-SIGNED", 7, 0), ("self-signed", 7, 7), ("self-signed", 0, 0)):
            with self.subTest(mode=mode, refusal=refusal):
                result = self.run_gate(script, mode, refusal=refusal)
                self.assertEqual(result.returncode, status, result.stderr)
                self.assertEqual((self.bin / "floor.log").exists(), mode == "self-signed")
                self.assertEqual((self.bin / "gate.out").exists(), status == 0)
        # Mutant: a case-insensitive comparison in the caller opts legacy installs in.
        mutant = "shopt -s nocasematch\n" + script.replace('[ "$VAR_WEB_TLS_MODE" = "self-signed" ]', '[[ "$VAR_WEB_TLS_MODE" = "self-signed" ]]')
        self.assertNotEqual(mutant, script)
        self.assertEqual(self.run_gate(mutant, "SELF-SIGNED", refusal=7).returncode, 7)

    def test_220_runs_the_gate_only_when_the_deployed_web_container_requires_tls(self):
        if not shutil.which("jq"):
            if os.environ.get("CI"):
                self.fail("jq is required in CI")
            self.skipTest("jq is not installed")
        script = workflow_step("220-fast-redeploy.yml", "refresh", "Verify the replacement web image against the deployed TLS mode")["run"]
        for values, expected, called in (([], 0, False), (["off"], 0, False), (["self-signed"], 7, True), (["off", "self-signed"], 1, False), (["unknown"], 1, False)):
            with self.subTest(values=values):
                env = [{"name": "CNA_WEB_TLS_MODE", "value": value} for value in values]
                result = self.run_gate(script, containers=[{"name": "cna-web", "environment": env}], refusal=7)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual((self.bin / "floor.log").exists(), called)
                self.assertEqual((self.bin / "gate.out").exists(), expected == 0)

    def test_220_changed_revision_is_refused_before_any_mutation(self):
        script = (ROOT / "scripts" / "ci" / "ecs_update_image.sh").read_text(encoding="utf-8")
        result = self.run_script(script, {
            "CLUSTER": "test-cluster", "SERVICE": "test-web", "CONTAINER": "cna-web",
            "IMAGE": pinned("web", "b"), "TASK_DEFINITION": self.arn,
            "EXPECTED_TASK_DEFINITION": self.arn.replace(":42", ":41"),
        })
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("changed after the compatibility checks", result.stderr)
        self.assertFalse((self.bin / "mutation.log").exists())


# ---------------------------------------------------------------------------
# 320-publish-portal hardening (board AWS ARCH-19 and ARCH-25).
#
# Self-contained section: its own helpers and constants, so a merge with work
# on another workflow touches nothing above this line.
#
# Three properties, each proved by running the workflow's own shell rather
# than by matching its text:
#   1. the GitHub App credential preflight (ARCH-25 gap 2)
#   2. the digest re-assertion before `docker run` (ARCH-25 gap 3)
#   3. the inline session policy that narrows the AWS session handed to the
#      container to this engagement's prefix (ARCH-19)
# ---------------------------------------------------------------------------

PUBLISH_WORKFLOW = "320-publish-portal.yml"
#: The exact S3 actions `cna publish run --cloud aws` makes, from the core's
#: cna/delivery_portal/s3_deployer.py. The session policy must grant these and
#: nothing else -- an added s3:DeleteObject, s3:* or a second service fails
#: `test_session_policy_grants_exactly_the_calls_the_cli_makes`.
PUBLISH_OBJECT_ACTIONS = frozenset(
    {
        "s3:PutObject",
        "s3:GetObject",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts",
    }
)
PUBLISH_BUCKET_ACTIONS = frozenset({"s3:PutBucketCORS"})
#: STS caps an inline session policy's plaintext length
#: (AssumeRoleWithWebIdentity, `Policy`). A policy over the cap is rejected at
#: AssumeRole time, which would break the workflow rather than loosen it --
#: but it would break it only on a live run, so check it here.
SESSION_POLICY_MAX_PLAINTEXT = 2 * 1024
#: Not a credential: a synthetic bucket name and engagement id for fixtures.
FIXTURE_BUCKET = "synthetic-portal-bucket"
FIXTURE_ENGAGEMENT = "acme-20260305-a3f2"
#: The preflight only tests emptiness, so the fixtures carry no credential-
#: shaped literal -- a quoted value beside GH_APP_PRIVATE_KEY trips
#: detect-secrets, and this repository does not enable the inline pragma.
FIXTURE_NONEMPTY = "nonempty"


def publish_workflow():
    """The parsed 320 workflow."""
    return yaml.safe_load((WORKFLOWS / PUBLISH_WORKFLOW).read_text(encoding="utf-8"))


def publish_steps():
    """320's single job's steps, in order."""
    jobs = publish_workflow()["jobs"]
    (job,) = jobs.values()
    return job["steps"]


def publish_step(predicate, description):
    """The one step matching `predicate`, or a clear failure naming what was sought."""
    matches = [step for step in publish_steps() if predicate(step)]
    if len(matches) != 1:
        raise AssertionError(
            f"expected exactly one {PUBLISH_WORKFLOW} step {description}, found {len(matches)}"
        )
    return matches[0]


def run_shell(script, env):
    """Run a workflow shell body under the probed bash, with a $GITHUB_OUTPUT."""
    with tempfile.TemporaryDirectory() as workdir:
        output = Path(workdir) / "github_output"
        output.write_text("", encoding="utf-8")
        script_path = Path(workdir) / "step.sh"
        script_path.write_text(script, encoding="utf-8", newline="\n")
        completed = subprocess.run(
            [BASH, str(script_path)],
            capture_output=True,
            text=True,
            timeout=30,
            cwd=workdir,
            env={**os.environ, "GITHUB_OUTPUT": str(output), **env},
        )
        return completed, output.read_text(encoding="utf-8")


@unittest.skipUnless(BASH, "no bash that can execute a script")
class PublishAppCredentialPreflightTests(unittest.TestCase):
    """320 hard-requires GH_APP_ID and GH_APP_PRIVATE_KEY (board AWS ARCH-25 gap 2).

    Without the preflight the run dies inside actions/create-github-app-token
    with a message that names neither secret nor the reason, and an operator
    has to read the workflow to find out what is missing.
    """

    @staticmethod
    def preflight_step():
        return publish_step(
            lambda step: "GH_APP_ID" in str(step.get("env") or {})
            and "run" in step,
            "that preflights the App credentials",
        )

    def test_the_preflight_runs_before_the_token_is_minted(self):
        """A check after the failing step would never execute."""
        steps = publish_steps()
        preflight = steps.index(self.preflight_step())
        token = next(
            index
            for index, step in enumerate(steps)
            if APP_TOKEN_ACTION in str(step.get("uses", ""))
        )
        self.assertLess(
            preflight,
            token,
            "the App-credential preflight must run before actions/create-github-app-token",
        )

    def test_both_secrets_present_passes(self):
        completed, _ = run_shell(
            self.preflight_step()["run"],
            {"GH_APP_ID": FIXTURE_NONEMPTY, "GH_APP_PRIVATE_KEY": FIXTURE_NONEMPTY},
        )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

    def test_each_missing_secret_fails_and_is_named(self):
        """Removing the preflight makes every case below exit 0 instead."""
        cases = {
            "GH_APP_ID": {"GH_APP_ID": "", "GH_APP_PRIVATE_KEY": FIXTURE_NONEMPTY},
            "GH_APP_PRIVATE_KEY": {"GH_APP_ID": FIXTURE_NONEMPTY, "GH_APP_PRIVATE_KEY": ""},
        }
        for named, env in cases.items():
            with self.subTest(missing=named):
                completed, _ = run_shell(self.preflight_step()["run"], env)
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn(f"::error::Secret {named} is not set.", completed.stdout)

    def test_the_failure_names_both_secrets_and_points_at_the_readme(self):
        completed, _ = run_shell(
            self.preflight_step()["run"], {"GH_APP_ID": "", "GH_APP_PRIVATE_KEY": ""}
        )
        self.assertNotEqual(completed.returncode, 0)
        for expected in ("GH_APP_ID", "GH_APP_PRIVATE_KEY", "README"):
            self.assertIn(expected, completed.stdout)


class PublishDigestReassertionTests(unittest.TestCase):
    """The reference that runs must still be the digest cosign verified (gap 3).

    Steps between `Verify image signature and provenance` and `Run cna publish`
    can append to $GITHUB_ENV, and CLI_IMAGE is read from the environment at
    every use. The run step re-asserts the digest form before it starts a
    container holding an AWS session.
    """

    @staticmethod
    def run_step():
        return publish_step(
            lambda step: step.get("name") == "Run cna publish",
            "that runs the CLI container",
        )

    def prelude(self):
        """Everything the run step does before it reads the session expiry."""
        body = self.run_step()["run"]
        lines = body.splitlines()
        cut = next(
            (
                index
                for index, line in enumerate(lines)
                if line.strip().startswith('session_expiration="')
            ),
            None,
        )
        self.assertIsNotNone(cut, "the run step no longer reads the session expiry")
        self.assertIn("ARGS=(", "\n".join(lines[cut:]), "the run step no longer builds ARGS=( ... )")
        self.assertIn(
            "CLI_IMAGE",
            "\n".join(lines[:cut]),
            "nothing checks CLI_IMAGE before the container is started",
        )
        return "\n".join(lines[:cut])

    def test_the_container_reference_comes_from_the_verified_variable(self):
        """A literal or a second source would sidestep the check entirely."""
        body = self.run_step()["run"]
        self.assertIn('"$CLI_IMAGE"', body)
        self.assertNotIn("${{ inputs.", body.split("docker run", 1)[1])

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_a_verified_digest_reference_is_accepted(self):
        digest = "a" * 64
        completed, _ = run_shell(
            self.prelude(),
            {"CLI_IMAGE": f"docker.io/ns/cna:sha-0123abc@sha256:{digest}"},
        )
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_anything_that_is_not_a_digest_reference_is_refused(self):
        """Each case exits 0 if the re-assertion is deleted."""
        rejected = {
            "a floating tag": "docker.io/ns/cna:latest",
            "an immutable tag with no digest": "docker.io/ns/cna:sha-0123abc",
            "a short digest": "docker.io/ns/cna@sha256:" + "a" * 63,
            "an upper-case digest": "docker.io/ns/cna@sha256:" + "A" * 64,
            "a digest with a suffix": "docker.io/ns/cna@sha256:" + "a" * 64 + "x",
            "empty": "",
        }
        prelude = self.prelude()
        for description, reference in rejected.items():
            with self.subTest(reference=description):
                completed, _ = run_shell(prelude, {"CLI_IMAGE": reference})
                self.assertNotEqual(
                    completed.returncode,
                    0,
                    f"{description} was accepted as a verified reference",
                )


class PublishSessionPolicyTests(unittest.TestCase):
    """The AWS session handed to the container is narrowed (board AWS ARCH-19).

    320 runs an image the core built, but it also hands that container live
    AWS session credentials. The client's publishing role is not managed from
    this repository, so the ceiling is set here instead: an inline session
    policy, which STS intersects with the role's own policy, cut to exactly
    the S3 calls `cna publish run --cloud aws` makes on this engagement's
    prefix. Reverting the policy, widening its actions or widening its
    resources each fails a test below.
    """

    @staticmethod
    def login_step():
        return publish_step(
            lambda step: "configure-aws-credentials" in str(step.get("uses", ""))
            and step.get("id") == "aws",
            "that assumes the AWS publishing role",
        )

    @staticmethod
    def scope_step():
        return publish_step(
            lambda step: step.get("id") == "scope",
            "that builds the session scope",
        )

    def test_the_role_is_assumed_with_an_inline_session_policy(self):
        """The narrowing is an input on the login step, not a comment."""
        inputs = self.login_step()["with"]
        self.assertIn(
            "inline-session-policy",
            inputs,
            "the AWS session handed to the publish container is no longer narrowed",
        )
        self.assertIn("steps.scope.outputs.session_policy", str(inputs["inline-session-policy"]))

    def test_the_scope_is_built_before_the_role_is_assumed(self):
        steps = publish_steps()
        self.assertLess(steps.index(self.scope_step()), steps.index(self.login_step()))

    def build_policy(self, engagement=FIXTURE_ENGAGEMENT, bucket=FIXTURE_BUCKET):
        completed, output = run_shell(
            self.scope_step()["run"],
            {"ENGAGEMENT_ID": engagement, "PUBLISH_BUCKET": bucket},
        )
        return completed, output

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_session_policy_grants_exactly_the_calls_the_cli_makes(self):
        completed, output = self.build_policy()
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)
        raw = github_output(output)["session_policy"]
        self.assertLessEqual(len(raw), SESSION_POLICY_MAX_PLAINTEXT)
        policy = json.loads(raw)

        bucket_arn = f"arn:aws:s3:::{FIXTURE_BUCKET}"
        granted = {}
        for statement in policy["Statement"]:
            self.assertEqual(statement["Effect"], "Allow", statement)
            actions = statement["Action"]
            resources = statement["Resource"]
            actions = [actions] if isinstance(actions, str) else actions
            resources = [resources] if isinstance(resources, str) else resources
            for resource in resources:
                granted.setdefault(resource, set()).update(actions)

        self.assertEqual(
            granted,
            {
                f"{bucket_arn}/{FIXTURE_ENGAGEMENT}/*": set(PUBLISH_OBJECT_ACTIONS),
                bucket_arn: set(PUBLISH_BUCKET_ACTIONS) | {"s3:ListBucket"},
            },
            "the publish session policy no longer matches the calls cna publish run makes",
        )

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_list_bucket_is_bound_to_the_engagement_prefix(self):
        """The marker check needs ListBucket for a 404; never the whole bucket (AWS #225)."""
        _, output = self.build_policy()
        policy = json.loads(github_output(output)["session_policy"])
        listing = [
            statement
            for statement in policy["Statement"]
            if "s3:ListBucket" in ([statement["Action"]] if isinstance(statement["Action"], str) else statement["Action"])
        ]
        self.assertEqual(len(listing), 1, "expected exactly one ListBucket statement")
        (statement,) = listing
        self.assertEqual(statement["Action"], "s3:ListBucket", "ListBucket must stand alone under its condition")
        self.assertEqual(
            statement.get("Condition"),
            {"StringLike": {"s3:prefix": [f"{FIXTURE_ENGAGEMENT}/", f"{FIXTURE_ENGAGEMENT}/*"]}},
            "ListBucket is no longer bound to this engagement's prefix",
        )
        for other in policy["Statement"]:
            if other is not statement:
                self.assertNotIn("Condition", other)

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_session_policy_reaches_no_other_bucket_prefix_or_service(self):
        """Belt and braces: no wildcard can creep in beside the exact grants."""
        _, output = self.build_policy()
        policy = json.loads(github_output(output)["session_policy"])
        for statement in policy["Statement"]:
            actions = statement["Action"]
            actions = [actions] if isinstance(actions, str) else actions
            for action in actions:
                self.assertTrue(action.startswith("s3:"), action)
                self.assertNotIn("*", action)
            resources = statement["Resource"]
            resources = [resources] if isinstance(resources, str) else resources
            for resource in resources:
                self.assertTrue(
                    resource.startswith(f"arn:aws:s3:::{FIXTURE_BUCKET}"), resource
                )
                self.assertNotIn("*", resource.rsplit("/", 1)[0])

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_the_prefix_follows_the_engagement(self):
        """A second engagement's objects are outside the session's reach."""
        _, output = self.build_policy(engagement="other-20260101-0000")
        self.assertIn("/other-20260101-0000/*", github_output(output)["session_policy"])
        self.assertNotIn(FIXTURE_ENGAGEMENT, github_output(output)["session_policy"])

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_a_hostile_engagement_id_cannot_reshape_the_policy(self):
        """engagement_id is a dispatch input interpolated into a JSON document."""
        hostile = {
            "closes the JSON string": 'a","Resource":"*',
            "a wildcard": "*",
            "a path escape": "../other",
            "a slash": "a/b",
            "a quote": 'a"b',
            "a newline": "a\nb",
            "empty": "",
        }
        for description, engagement in hostile.items():
            with self.subTest(engagement=description):
                completed, _ = self.build_policy(engagement=engagement)
                self.assertNotEqual(
                    completed.returncode, 0, f"{description} was accepted as an engagement_id"
                )

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_an_unset_or_malformed_bucket_fails_before_the_role_is_assumed(self):
        for description, bucket in {
            "unset": "",
            "an ARN": "arn:aws:s3:::bucket",
            "a wildcard": "*",
            "upper case": "Bucket",
        }.items():
            with self.subTest(bucket=description):
                completed, _ = self.build_policy(bucket=bucket)
                self.assertNotEqual(completed.returncode, 0, description)

    def test_the_credentials_still_reach_the_container_by_name_only(self):
        """CLAUDE.md: a secret value never travels on a command line."""
        body = PublishDigestReassertionTests.run_step()["run"]
        for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
            self.assertIn(f"-e {name}", body)
            self.assertNotIn(f"-e {name}=", body)


#: The dispatch inputs 320 shares with the Azure sibling's 320. The link
#: lifetime is a repository variable precisely so this contract does not move.
#: `registry_fallback` (AWS #174) is the per-run registry fallback 210,
#: 220 and 320 share; optional with a default, so it changes no existing call.
#: The Azure sibling has none yet; the mirror is tracked on the board.
PUBLISH_DISPATCH_INPUTS = {"environment", "engagement_id", "image_tag", "bundle_run_id", "registry_fallback"}
#: STS never grants a role session longer than this
#: (AssumeRoleWithWebIdentity, DurationSeconds).
STS_MAX_SESSION_HOURS = 12


class PublishLinkLifetimeTests(unittest.TestCase):
    """The printed portal link cannot outlive the session that signs it (AWS #165).

    "The presigned URL expires when the role session expires, even if you
    specify a longer expiration time" (Amazon S3 User Guide, Using presigned
    URLs). 320 used to pass `--ttl-hours 168` under the action's default
    one-hour session, so it printed a 7-day link that died within the hour.
    """

    @staticmethod
    def ttl_step():
        return publish_step(
            lambda step: step.get("id") == "link_ttl",
            "that resolves the portal link lifetime",
        )

    def resolve(self, requested):
        env = {} if requested is None else {"REQUESTED_TTL_HOURS": requested}
        # An inherited value would decide the outcome instead of the fixture.
        env.setdefault("REQUESTED_TTL_HOURS", "")
        return run_shell(self.ttl_step()["run"], env)

    def test_no_lifetime_is_written_at_the_call_site(self):
        body = PublishDigestReassertionTests.run_step()["run"]
        self.assertNotIn("168", body)
        self.assertIsNone(
            re.search(r"--ttl-hours\s+[0-9]", body),
            "the CLI is given a literal link lifetime again",
        )
        self.assertIn('--ttl-hours "$TTL_HOURS"', body)
        env = PublishDigestReassertionTests.run_step()["env"]
        self.assertEqual(env["TTL_HOURS"], "${{ steps.link_ttl.outputs.ttl_hours }}")

    def test_the_lifetime_comes_from_the_repository_variable(self):
        self.assertEqual(
            self.ttl_step()["env"]["REQUESTED_TTL_HOURS"],
            "${{ vars.CNA_PORTAL_LINK_TTL_HOURS }}",
        )
        self.assertNotIn("${{", self.ttl_step()["run"])

    def test_the_session_is_requested_for_as_long_as_the_link(self):
        login = PublishSessionPolicyTests.login_step()
        self.assertEqual(
            login["with"].get("role-duration-seconds"),
            "${{ steps.link_ttl.outputs.session_seconds }}",
            "the role session is not requested for the link's lifetime",
        )
        self.assertEqual(login.get("id"), "aws")
        steps = publish_steps()
        self.assertLess(steps.index(self.ttl_step()), steps.index(login))

    def test_the_dispatch_contract_shared_with_azure_is_unchanged(self):
        self.assertEqual(set(dispatch_inputs(PUBLISH_WORKFLOW)), PUBLISH_DISPATCH_INPUTS)

    def test_a_refused_session_length_is_explained(self):
        step = publish_step(
            lambda step: "steps.aws.outcome" in str(step.get("if", "")),
            "that explains a refused session length",
        )
        self.assertIn("failure()", step["if"])
        self.assertIn("MaxSessionDuration", step["run"])

    def test_the_cli_is_capped_at_the_real_session_expiry(self):
        """AWS #211: the cap is the STS session's own Expiration, read from
        the credentials action, not an issue time plus a duration."""
        login = PublishSessionPolicyTests.login_step()
        self.assertIs(
            login["with"].get("output-credentials"),
            True,
            "without output-credentials the action sets no aws-expiration output",
        )
        step = PublishDigestReassertionTests.run_step()
        self.assertEqual(
            step["env"].get("SESSION_EXPIRATION"), "${{ steps.aws.outputs.aws-expiration }}"
        )
        body = step["run"]
        self.assertIn('--expires-at "$session_expires_at"', body)
        self.assertNotIn("date -u +%s", body)
        self.assertNotIn("session_clock", [s.get("id") for s in publish_steps()])

    @staticmethod
    def expiry_snippet():
        """The run step's session-expiry normalisation, on its own."""
        lines = PublishDigestReassertionTests.run_step()["run"].splitlines()
        start = next(i for i, line in enumerate(lines) if line.strip().startswith('session_expiration="'))
        end = next(i for i, line in enumerate(lines) if "mktemp -d" in line)
        return "set -euo pipefail\n" + "\n".join(lines[start:end]) + '\nprintf "%s" "$session_expires_at"\n'

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_the_session_expiry_is_normalised_or_refused(self):
        cases = {
            '"2026-12-26T09:02:07.000Z"': "2026-12-26T09:02:07Z",
            "2026-12-26T09:02:07.999Z": "2026-12-26T09:02:07Z",
            "2026-12-26T09:02:07Z": "2026-12-26T09:02:07Z",
            "": None,
            "garbage": None,
            '"2026-02-31T09:02:07.000Z"': None,
            "2026-12-26T09:02:07+01:00": None,
            "2026-12-26T09:02:07Z\n2030-01-01T00:00:00Z": None,
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                completed, _ = run_shell(self.expiry_snippet(), {"SESSION_EXPIRATION": raw})
                if expected is None:
                    self.assertNotEqual(completed.returncode, 0, f"{raw!r} was accepted")
                    self.assertIn("::error::The role session's expiry", completed.stdout)
                else:
                    self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)
                    self.assertEqual(completed.stdout.strip(), expected)

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_unset_means_one_hour(self):
        completed, output = self.resolve(None)
        self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)
        values = github_output(output)
        self.assertEqual(values["ttl_hours"], "1")
        self.assertEqual(values["session_seconds"], "3600")

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_every_accepted_lifetime_gets_a_session_at_least_as_long(self):
        for hours in ("1", "2", "8", str(STS_MAX_SESSION_HOURS)):
            with self.subTest(hours=hours):
                completed, output = self.resolve(hours)
                self.assertEqual(completed.returncode, 0, completed.stderr or completed.stdout)
                values = github_output(output)
                self.assertEqual(values["ttl_hours"], hours)
                self.assertGreaterEqual(int(values["session_seconds"]), int(hours) * 3600)
                self.assertLessEqual(
                    int(values["session_seconds"]), STS_MAX_SESSION_HOURS * 3600
                )

    @unittest.skipUnless(BASH, "no bash that can execute a script")
    def test_a_lifetime_no_session_can_honour_is_refused(self):
        for value in ("0", "13", "168", "1.5", "01", "-1", "one", "1 ", "24h", "1\n2"):
            with self.subTest(value=value):
                completed, output = self.resolve(value)
                self.assertNotEqual(completed.returncode, 0, f"{value!r} was accepted")
                self.assertIn("::error::", completed.stdout)
                self.assertNotIn("session_seconds", output)


@unittest.skipUnless(BASH, "no bash that can execute a script")
class PublishPortalLinkDeliveryTests(unittest.TestCase):
    """The bearer link never reaches the log, an output or the summary (AWS #211).

    `cna publish run` prints the direct S3 link. 320 captures the CLI's
    output, masks the one link it finds, hands it on only as a private
    one-day artifact, and reports the expiry from the CLI's URL-free access
    record -- the mirror of Azure #169. These tests run the workflow's own
    shell against a stubbed `docker` with synthetic output.
    """

    URL = (
        f"https://{FIXTURE_BUCKET}.s3.us-east-1.amazonaws.com/{FIXTURE_ENGAGEMENT}/index.html"
        "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Expires=3600&X-Amz-Signature=fixture%3D"
    )
    PATH_STYLE_URL = (
        f"https://s3.us-east-1.amazonaws.com/{FIXTURE_BUCKET}/{FIXTURE_ENGAGEMENT}/index.html"
        "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=fixture"
    )
    RECORD = '{"expires_at":"2030-01-02T03:04:05+00:00","storage_location":"not-for-summary"}'

    def setUp(self):
        steps = publish_steps()
        names = [step.get("name") for step in steps]
        self.visibility = publish_step(
            lambda s: s.get("name") == "Require private link delivery", "that requires a private repository"
        )
        self.gate = publish_step(
            lambda s: s.get("name") == "Require a CLI with expiry and access-record support",
            "that checks the CLI's options",
        )
        self.publish = PublishDigestReassertionTests.run_step()
        self.upload = publish_step(
            lambda s: str(s.get("uses", "")).startswith("actions/upload-artifact@"), "that uploads the link"
        )
        self.cleanup = publish_step(
            lambda s: s.get("name") == "Remove local portal link file", "that removes the link file"
        )
        login = steps.index(PublishSessionPolicyTests.login_step())
        order = [steps.index(s) for s in (self.visibility, self.gate, self.publish, self.upload, self.cleanup)]
        self.assertLess(order[0], login, "a public repository must be refused before the session exists")
        self.assertLess(names.index("Pull CNA image"), order[1])
        self.assertEqual(order, sorted(order))

    def test_public_or_unknown_visibility_refuses_to_publish(self):
        self.assertEqual(
            self.visibility["env"]["REPOSITORY_IS_PRIVATE"], "${{ github.event.repository.private }}"
        )
        for value in ("true", "false", ""):
            with self.subTest(value=value):
                completed, _ = run_shell(
                    self.visibility["run"] + "\nprintf 'publish reached\\n'\n",
                    {"REPOSITORY_IS_PRIVATE": value},
                )
                self.assertEqual(completed.returncode == 0, value == "true")
                self.assertEqual("publish reached" in completed.stdout, value == "true")

    def test_the_link_artifact_is_private_short_lived_and_cleaned_up(self):
        self.assertEqual(self.upload["with"]["path"], "${{ runner.temp }}/cna-portal-link.txt")
        self.assertEqual(self.upload["with"]["retention-days"], 1)
        self.assertEqual(self.upload["with"]["if-no-files-found"], "error")
        self.assertEqual(self.upload["with"]["name"], "cna-portal-link-${{ github.run_attempt }}")
        self.assertEqual(self.cleanup["if"], "always()")
        self.assertIn("output-credentials", PublishSessionPolicyTests.login_step()["with"])

    def test_a_cli_without_the_options_is_refused_before_publishing(self):
        stub = textwrap.dedent(
            """\
            docker() {
              [[ " $* " == *" --network none "* && " $* " != *" -e "* ]] || return 3
              [[ "$FIXTURE_EXIT" == 0 ]] || return "$FIXTURE_EXIT"
              printf '%s\\n' "$FIXTURE_HELP"
            }
            """
        )
        full = "  --expires-at TEXT\n  --record-file FILE\n  --ttl-hours INTEGER"
        cases = (
            (full, "0", True),
            ("  --ttl-hours INTEGER\n  --record-file FILE", "0", False),
            ("  --ttl-hours INTEGER\n  --expires-at TEXT", "0", False),
            (full, "2", False),
        )
        for help_text, status, accepted in cases:
            with self.subTest(help=help_text, status=status):
                completed, _ = run_shell(
                    stub + self.gate["run"],
                    {"CLI_IMAGE": "fixture", "FIXTURE_HELP": help_text, "FIXTURE_EXIT": status},
                )
                self.assertEqual(completed.returncode == 0, accepted, completed.stdout + completed.stderr)
                if not accepted:
                    self.assertIn("::error::", completed.stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_only_one_valid_link_with_a_recorded_expiry_is_delivered(self):
        docker = textwrap.dedent(
            """\
            docker() {
              local arg state="" ttl="" data="" record="" expires="" source_mounted=0 no_docker_log=0
              while (( $# )); do
                arg=$1; shift
                case "$arg" in
                  -v)
                    case "$1" in
                      *:/portal-state:rw) state=${1%:/portal-state:rw} ;;
                      ./engagements:/app/engagements:ro) source_mounted=1 ;;
                    esac
                    shift ;;
                  --ttl-hours) ttl=$1; shift ;;
                  --expires-at) expires=$1; shift ;;
                  --data-dir) data=$1; shift ;;
                  --record-file) record=$1; shift ;;
                  --log-driver=none) no_docker_log=1 ;;
                esac
              done
              [[ "$ttl" == 1 && "$expires" == 2030-01-02T04:00:00Z &&
                 "$data" == /portal-state/engagements &&
                 "$record" == /portal-state/record.json && "$source_mounted" == 1 &&
                 "$no_docker_log" == 1 &&
                 -f "$state/engagements/$ENGAGEMENT_ID/deliverable.txt" ]] || return 2
              printf '{}\\n' > "$state/engagements/$ENGAGEMENT_ID/access_record.json"
              [[ "$FIXTURE_RECORD" == missing ]] ||
                printf '%s\\n' "$FIXTURE_RECORD" > "$state/record.json"
              printf '   Expires: 2030-01-02T03:04:05+00:00\\n'
              printf '   Portal URL: %s\\n' "$FIXTURE_URL"
              [[ -z "$FIXTURE_EXTRA" ]] || printf '   Portal URL: %s\\n' "$FIXTURE_EXTRA"
              printf 'CLI private diagnostic: %s\\n' "$FIXTURE_URL" >&2
              return "$FIXTURE_EXIT"
            }
            """
        )
        url, record = self.URL, self.RECORD
        good = ((record, "0", url, ""), (record, "0", self.PATH_STYLE_URL, ""))
        bad = (
            ("missing", "0", url, ""),
            ("{}", "0", url, ""),
            ('{"expires_at":"not-a-timestamp"}', "0", url, ""),
            ('{"expires_at":"2030-02-31T03:04:05+00:00"}', "0", url, ""),
            (record, "2", url, ""),
            (record, "3", url, ""),
            (record, "0", url.replace(FIXTURE_BUCKET, "other-bucket"), ""),
            (record, "0", url.replace(f"/{FIXTURE_ENGAGEMENT}/", "/other-engagement/"), ""),
            (record, "0", url.replace("https://", "http://"), ""),
            (record, "0", url.split("&X-Amz-Signature=")[0], ""),
            (record, "0", f"{url}&X-Amz-Signature=duplicate", ""),
            (record, "0", url, url),
        )
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            original = root / "engagements" / FIXTURE_ENGAGEMENT
            original.mkdir(parents=True)
            (original / "deliverable.txt").touch()
            (root / "temp").mkdir()
            summary = root / "summary"
            link_file = root / "temp" / "cna-portal-link.txt"
            for fixture, status, fixture_url, extra in good + bad:
                with self.subTest(record=fixture, status=status, url=fixture_url, extra=bool(extra)):
                    summary.write_text("", encoding="utf-8")
                    result = subprocess.run(
                        [BASH, "-c", docker + self.publish["run"]],
                        cwd=directory,
                        env={
                            **os.environ,
                            "GITHUB_WORKSPACE": ".",
                            "RUNNER_TEMP": "temp",
                            "ENGAGEMENTS_DIR": "./engagements",
                            "GITHUB_STEP_SUMMARY": summary.name,
                            "GITHUB_RUN_ATTEMPT": "1",
                            "ENGAGEMENT_ID": FIXTURE_ENGAGEMENT,
                            "CLOUD": "aws",
                            "PUBLISH_BUCKET": FIXTURE_BUCKET,
                            "TTL_HOURS": "1",
                            "SESSION_EXPIRATION": '"2030-01-02T04:00:00.000Z"',
                            "CLI_IMAGE": "docker.io/ns/cna:sha-0123abc@sha256:" + "a" * 64,
                            "FIXTURE_RECORD": fixture,
                            "FIXTURE_EXIT": status,
                            "FIXTURE_URL": fixture_url,
                            "FIXTURE_EXTRA": extra,
                        },
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )
                    contents = summary.read_text(encoding="utf-8")
                    mask = f"::add-mask::{fixture_url.replace('%', '%25')}"
                    if (fixture, status, fixture_url, extra) in good:
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertIn(mask, result.stdout.splitlines())
                        self.assertIn("::notice::", result.stdout)
                        self.assertIn("2030-01-02T03:04:05Z", result.stdout)
                        self.assertIn("2030-01-02T03:04:05Z", contents)
                        self.assertIn("/api/portal/<token>", contents)
                        self.assertNotIn("not-for-summary", contents)
                        self.assertEqual(link_file.read_text(encoding="utf-8"), f"{fixture_url}\n")
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertEqual(contents, "")
                        self.assertNotIn("::notice::", result.stdout)
                        self.assertNotIn("::add-mask::", result.stdout)
                        self.assertFalse(link_file.exists())
                        if status == "3":
                            # Core DD-019 retention refusal (AWS #225): passed
                            # through as exit 3 and named, not a CLI fault.
                            self.assertEqual(result.returncode, 3)
                            self.assertIn("Retention window closed", result.stdout)
                            self.assertNotIn("The portal CLI failed", result.stdout)
                        elif status != "0":
                            self.assertEqual(result.returncode, int(status))
                            self.assertIn("The portal CLI failed", result.stdout)
                            self.assertNotIn("Retention window closed", result.stdout)
                        elif fixture != record:
                            self.assertIn("no valid expiry", result.stdout)
                        else:
                            self.assertIn("no direct link was delivered", result.stdout)
                    transcript = "\n".join(line for line in result.stdout.splitlines() if line != mask)
                    self.assertNotIn(fixture_url, transcript + contents + result.stderr)
                    self.assertNotIn("CLI private diagnostic", result.stdout + result.stderr)
                    self.assertFalse((original / "access_record.json").exists())
                    self.assertEqual(
                        [p.name for p in (root / "temp").iterdir() if p.name != "cna-portal-link.txt"],
                        [],
                        "the staging directory survived the step",
                    )
                    cleanup = subprocess.run(
                        [BASH, "-c", self.cleanup["run"]],
                        cwd=directory,
                        env={**os.environ, "RUNNER_TEMP": "temp"},
                        capture_output=True,
                        text=True,
                        timeout=10,
                    )
                    self.assertEqual(cleanup.returncode, 0, cleanup.stderr)
                    self.assertEqual(list((root / "temp").iterdir()), [])


PRODUCER_WORKFLOW = ".github/workflows/310-build-engagement-bundle.yml"


@unittest.skipUnless(BASH and shutil.which("jq"), "bash and jq are required to exercise the bundle trust steps")
class PortalBundleTrustTests(unittest.TestCase):
    """AWS #225, the mirror of AZURE #167 / core #351 (contract item 6).

    320 publishes only an engagement bundle produced and attested by 310 on
    the default branch: it checks the producer run, downloads from that run
    only, verifies the build-provenance attestation, and extracts with the
    signed CLI -- all before any AWS login. 310 builds the bundle with no
    network and no cloud session, from main only, and attests what it uploads.
    """

    def setUp(self):
        self.publish = publish_workflow()
        self.steps = publish_steps()
        self.producer = yaml.safe_load((ROOT / PRODUCER_WORKFLOW).read_text(encoding="utf-8"))
        self.producer_steps = self.producer["jobs"]["build"]["steps"]

    def step(self, name, steps=None):
        return next(step for step in (steps or self.steps) if step.get("name") == name)

    def index(self, predicate):
        return next(i for i, step in enumerate(self.steps) if predicate(step))

    def test_320_takes_a_producer_run_not_a_free_artifact_name(self):
        inputs = self.publish[True]["workflow_dispatch"]["inputs"]
        self.assertNotIn("engagement_artifact", inputs)
        self.assertEqual(
            inputs["bundle_run_id"],
            {
                "description": "Run ID of the 310 · Build Engagement Bundle run for this engagement and environment",
                "required": True,
                "type": "string",
            },
            "bundle_run_id is a dispatch input shared with the Azure sibling's 320",
        )
        self.assertEqual(self.publish["permissions"]["actions"], "read")
        self.assertEqual(self.publish["permissions"]["attestations"], "read")
        download = self.step("Download the engagement bundle")
        self.assertEqual(download["with"]["run-id"], "${{ inputs.bundle_run_id }}")
        self.assertEqual(download["with"]["name"], "${{ steps.bundle_run.outputs.artifact_name }}")
        self.assertTrue((ROOT / PRODUCER_WORKFLOW).is_file())
        for name in ("Validate the bundle producer run", "Verify the bundle attestation"):
            self.assertEqual(self.step(name)["env"]["PRODUCER_WORKFLOW_PATH"], PRODUCER_WORKFLOW)

    def test_everything_is_verified_before_the_aws_login(self):
        order = [
            self.index(lambda s: s.get("id") == "bundle_run"),
            self.index(lambda s: s.get("name") == "Download the engagement bundle"),
            self.index(lambda s: s.get("name") == "Verify the bundle attestation"),
            self.index(lambda s: s.get("name") == "Refuse unsafe bundle members (offline)"),
            self.index(lambda s: s.get("id") == "ecr_session"),
            self.index(lambda s: "verify_image_signature.sh cli" in str(s.get("run", ""))),
            self.index(lambda s: s.get("name") == "End the ECR pull session"),
            self.index(lambda s: s.get("name") == "Extract the verified bundle"),
            self.index(lambda s: s.get("id") == "aws"),
            self.index(lambda s: s.get("name") == "Run cna publish"),
        ]
        self.assertEqual(order, sorted(order))
        verify = self.step("Verify the bundle attestation")["run"]
        for flag in ("--signer-workflow", "--source-ref refs/heads/main", "--deny-self-hosted-runners"):
            self.assertIn(flag, verify)
        extract = self.step("Extract the verified bundle")["run"]
        self.assertIn("--network=none", extract)
        self.assertIn('--expected-sha256 "$BUNDLE_SHA256"', extract)
        self.assertNotIn("AWS_", extract)
        publish = self.step("Run cna publish")["run"]
        self.assertIn('-v "$ENGAGEMENTS_DIR:/app/engagements:ro"', publish)
        self.assertNotIn("GITHUB_WORKSPACE/engagements", publish)

    def test_unsafe_members_are_refused_offline_before_any_session(self):
        """Core #351 item 3 before either credential step (AWS #174 review):
        the offline listing refuses links, devices, absolute paths and `..`."""
        body = self.step("Refuse unsafe bundle members (offline)")["run"]
        self.assertNotIn("AWS_", body)
        program = body.split("<<'PY'\n", 1)[1].rsplit("PY", 1)[0]
        def run(*members):
            with tempfile.TemporaryDirectory() as tmp:
                path = os.path.join(tmp, "bundle.tar.gz")
                with tarfile.open(path, "w:gz") as archive:
                    for info in members:
                        archive.addfile(info, io.BytesIO(b"x" * info.size) if info.isfile() else None)
                return subprocess.run([sys.executable, "-c", program], env={**os.environ, "BUNDLE_ARCHIVE": path},
                                      capture_output=True, text=True)

        def member(name, kind=tarfile.REGTYPE, link=""):
            info = tarfile.TarInfo(name)
            info.type, info.linkname, info.size = kind, link, 1 if kind == tarfile.REGTYPE else 0
            return info

        self.assertEqual(run(member("eng", tarfile.DIRTYPE), member("eng/manifest.json")).returncode, 0)
        for label, bad in (
            ("symlink", member("eng/link", tarfile.SYMTYPE, "/etc/passwd")),
            ("hard link", member("eng/hard", tarfile.LNKTYPE, "eng/manifest.json")),
            ("device", member("eng/dev", tarfile.CHRTYPE)),
            ("absolute", member("/etc/cron.d/x")),
            ("parent", member("eng/../../x")),
        ):
            with self.subTest(label):
                self.assertNotEqual(run(member("eng/manifest.json"), bad).returncode, 0)
        with self.subTest("empty"):
            self.assertNotEqual(run().returncode, 0)

    def test_the_ecr_session_is_bound_and_ended_before_extraction(self):
        session = next(s for s in self.steps if s.get("id") == "ecr_session")
        self.assertEqual(session["with"]["allowed-account-ids"], "${{ vars.AWS_TARGET_ACCOUNT_ID }}")
        end = self.step("End the ECR pull session")
        self.assertEqual(end["if"], "always() && steps.image_registry.outputs.repository != ''")
        self.assertIn('docker logout "$host"', end["run"])

    def test_the_session_reaches_the_container_only_as_three_variables(self):
        """The AWS reading of the sibling's credential-handoff criteria (AWS #225).

        No host credential cache or file is mounted into any container, no
        container but the publish one sees an AWS variable, and the session
        is minted only after the bundle and the image are verified.
        """
        for step in self.steps:
            body = str(step.get("run", ""))
            if "docker run" not in body:
                continue
            with self.subTest(step=step.get("name")):
                self.assertNotRegex(body, r"\.aws|/root/|\$HOME|~/")
                self.assertNotIn("AWS_SHARED_CREDENTIALS_FILE", body)
                self.assertNotIn("AWS_CONFIG_FILE", body)
                passed = re.findall(r"-e (AWS_[A-Z_]+)", body)
                if step.get("name") == "Run cna publish":
                    self.assertEqual(
                        passed, ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"]
                    )
                else:
                    self.assertEqual(passed, [], "only the publish container may hold the session")

    def run_script(self, script, env, directory):
        return subprocess.run(
            [BASH, "-c", script], cwd=directory, env=dict(os.environ, **env),
            capture_output=True, text=True, timeout=15,
        )

    def test_only_a_successful_310_run_on_the_default_branch_is_accepted(self):
        step = self.step("Validate the bundle producer run")
        good = {
            "repository": {"full_name": "o/r"}, "head_repository": {"full_name": "o/r"},
            "path": PRODUCER_WORKFLOW, "event": "workflow_dispatch", "head_branch": "main",
            "status": "completed", "conclusion": "success",
        }
        cases = [("good", good, "42", "acme-1", True)]
        for key, value in (
            ("path", ".github/workflows/320-publish-portal.yml"), ("head_branch", "feature"),
            ("conclusion", "failure"), ("status", "in_progress"), ("event", "push"),
            ("head_repository", {"full_name": "fork/r"}), ("repository", {"full_name": "x/y"}),
        ):
            cases.append((key, dict(good, **{key: value}), "42", "acme-1", False))
        cases += [("run-id", good, "42;x", "acme-1", False), ("eid", good, "42", "../acme", False)]
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            fixture = Path(directory) / "run.json"
            for label, run, run_id, eid, accepted in cases:
                with self.subTest(label=label):
                    output.write_text("", encoding="utf-8")
                    fixture.write_text(json.dumps(run), encoding="utf-8")
                    stub = 'gh() { [[ "$1 $2" == "api repos/o/r/actions/runs/42" ]] || return 1; cat run.json; }\n'
                    result = self.run_script(stub + step["run"], {
                        "GITHUB_OUTPUT": output.name, "GITHUB_REPOSITORY": "o/r",
                        "BUNDLE_RUN_ID": run_id, "ENGAGEMENT_ID": eid, "ENVIRONMENT": "dev",
                        "DEFAULT_BRANCH": "main", "PRODUCER_WORKFLOW_PATH": PRODUCER_WORKFLOW,
                    }, directory)
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
                    self.assertEqual(
                        output.read_text(encoding="utf-8"),
                        "artifact_name=engagement-bundle-acme-1-dev\n" if accepted else "",
                    )

    def test_an_unattested_or_padded_download_is_refused(self):
        step = self.step("Verify the bundle attestation")
        name = "engagement-bundle-acme-1-dev"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            download = root / "temp" / "cna-bundle-download"
            env_file = root / "env"
            for label, extra, attested, accepted in (
                ("good", None, True, True), ("unattested", None, False, False),
                ("extra file", "other.txt", True, False),
            ):
                with self.subTest(label=label):
                    shutil.rmtree(root / "temp", ignore_errors=True)
                    download.mkdir(parents=True)
                    (download / f"{name}.tar.gz").write_bytes(b"bundle")
                    if extra:
                        (download / extra).write_text("x", encoding="utf-8")
                    env_file.write_text("", encoding="utf-8")
                    stub = (
                        'gh() { [[ "$1 $2" == "attestation verify" && "$*" == *"--signer-workflow o/r/'
                        + PRODUCER_WORKFLOW + '"* ]] && [[ "$FIXTURE_ATTESTED" == 1 ]]; }\n'
                    )
                    result = self.run_script(stub + step["run"], {
                        "RUNNER_TEMP": "temp", "GITHUB_ENV": env_file.name, "GITHUB_REPOSITORY": "o/r",
                        "ARTIFACT_NAME": name, "PRODUCER_WORKFLOW_PATH": PRODUCER_WORKFLOW,
                        "FIXTURE_ATTESTED": "1" if attested else "0",
                    }, directory)
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
                    written = env_file.read_text(encoding="utf-8")
                    if accepted:
                        self.assertIn(f"BUNDLE_SHA256={hashlib.sha256(b'bundle').hexdigest()}\n", written)
                    else:
                        self.assertEqual(written, "")

    def test_310_builds_from_main_offline_and_attests_what_it_uploads(self):
        self.assertEqual(self.producer["name"], "310 · Build Engagement Bundle")
        self.assertEqual(self.producer["permissions"]["attestations"], "write")
        self.assertEqual(self.producer["permissions"]["id-token"], "write")
        uses = [str(step.get("uses", "")) for step in self.producer_steps]
        self.assertFalse(
            any(u.startswith("aws-actions/configure-aws-credentials") for u in uses),
            "310 must never hold a cloud session",
        )
        attest = next(s for s in self.producer_steps if str(s.get("uses", "")).startswith("actions/attest-build-provenance@"))
        upload = next(s for s in self.producer_steps if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
        self.assertEqual(attest["with"]["subject-path"], "${{ steps.bundle.outputs.archive }}")
        self.assertEqual(upload["with"]["path"], "${{ steps.bundle.outputs.archive }}")
        self.assertEqual(upload["with"]["name"], "${{ steps.inputs.outputs.artifact_name }}")
        self.assertLess(self.producer_steps.index(attest), self.producer_steps.index(upload))
        create = self.step("Create the bundle", self.producer_steps)["run"]
        self.assertIn("--network=none", create)
        self.assertIn("SOURCE_DATE_EPOCH", create)
        self.assertNotIn("AWS_", create)
        # The records name their files engagements/<id>/... relative to the
        # CLI's /app; any other mount leaves them unresolvable (AWS #225).
        self.assertIn('-v "$source_dir:/app/engagements:ro"', create)
        self.assertIn("--data-dir /app/engagements", create)
        validate = self.step("Validate producer inputs", self.producer_steps)
        image = "docker.io/ns/cna:sha-0123456@sha256:" + "0" * 64
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "out"
            for ref, accepted in (("refs/heads/main", True), ("refs/heads/feature", False)):
                with self.subTest(ref=ref):
                    output.write_text("", encoding="utf-8")
                    result = self.run_script(validate["run"], {
                        "GITHUB_OUTPUT": output.name, "GITHUB_REF": ref, "DEFAULT_BRANCH": "main",
                        "ENGAGEMENT_ID": "acme-1", "ENVIRONMENT": "prod", "CLI_IMAGE": image,
                        "DOCKERHUB_NAMESPACE": "ns", "IMAGE_REPOSITORY": "cna",
                        "SOURCE_RUN_ID": "7", "SOURCE_ARTIFACT": "engagement-source",
                    }, directory)
                    self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
                    self.assertEqual(
                        output.read_text(encoding="utf-8"),
                        "artifact_name=engagement-bundle-acme-1-prod\n" if accepted else "",
                    )

    def test_310_refuses_a_public_repository_first(self):
        """The bundle is client deliverables in an Actions artifact (AWS #225)."""
        first = self.producer_steps[0]
        self.assertEqual(first["name"], "Require a private repository")
        self.assertEqual(first["env"]["REPOSITORY_IS_PRIVATE"], "${{ github.event.repository.private }}")
        with tempfile.TemporaryDirectory() as directory:
            for value in ("true", "false", ""):
                with self.subTest(value=value):
                    result = self.run_script(first["run"], {"REPOSITORY_IS_PRIVATE": value}, directory)
                    self.assertEqual(result.returncode == 0, value == "true")


# ---------------------------------------------------------------------------
# 320's target environment is chosen, not written at a call site (board AWS
# ARCH-18, #89).
#
# What the input selects is the GITHUB environment and the account assertion,
# not the bucket or the publishing role: those are repository-level secrets
# until AWS #60. A `prod` dispatch fails closed at the target-account check.
#
# Self-contained section: its own constants, so a merge with work on another
# workflow touches nothing above this line.
#
# 320 used to carry `environment: dev` on the job and `ENVIRONMENT: dev` in
# its env -- a customer-facing delivery action hard-wired to the development
# account's publishing role and bucket, visible only to someone who read the
# file. CLAUDE.md forbids the shape directly ("never hardcode a value at a
# call site"), and AWS #60 will attach deployment reviewers to the very
# environment the pin was freezing.
#
# The pin is NOT dropped: a GitHub environment is where a reviewer gate
# attaches, so dropping it would remove the hook #60 exists to install. It is
# driven from a choice input instead, and `prod` maps to `hub` exactly as 210
# and 220 do, because no `prod` environment exists in either appliance and a
# dispatch naming a missing environment fails at job start.
# ---------------------------------------------------------------------------

#: The workflows whose dispatch offers a client environment. They must offer
#: the same choices: an operator who can pick `prod` in 210 and only `dev` in
#: 320 has a deploy with no matching publish.
ENVIRONMENT_CHOICE_WORKFLOWS = ("210-deploy.yml", "320-publish-portal.yml")
#: The logical environments, in the order the dispatch form shows them.
ENVIRONMENT_CHOICES = ["dev", "prod"]
#: The one safe default: the behaviour 320 had before the input existed.
ENVIRONMENT_DEFAULT = "dev"
#: `prod` work runs under `hub`, the environment production reviewers attach
#: to. Written exactly as 210 and 220 write it, so the three cannot drift.
ENVIRONMENT_EXPRESSION = (
    "${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}"
)


def dispatch_inputs(workflow_file):
    workflow = yaml.safe_load((WORKFLOWS / workflow_file).read_text(encoding="utf-8"))
    # `on` is YAML 1.1 true; PyYAML gives the key back as the boolean.
    triggers = workflow.get("on", workflow.get(True))
    return triggers["workflow_dispatch"]["inputs"]


class PublishEnvironmentIsChosenNotPinnedTests(unittest.TestCase):
    def test_320_offers_the_environment_as_a_choice_with_a_safe_default(self):
        spec = dispatch_inputs(PUBLISH_WORKFLOW)["environment"]
        self.assertEqual(spec["type"], "choice")
        self.assertEqual(spec["options"], ENVIRONMENT_CHOICES)
        self.assertEqual(
            spec.get("default"),
            ENVIRONMENT_DEFAULT,
            "320 behaved as `dev` before the input existed, and must keep "
            "behaving that way for anyone who does not choose. The default is "
            "written out rather than left to whatever GitHub does with an "
            "omitted choice input -- that fallback is not stated in the "
            "workflow_dispatch documentation and is not relied on here",
        )
        self.assertTrue(spec.get("required"))
        self.assertTrue(str(spec.get("description", "")).strip())

    def test_the_environment_choices_do_not_drift_between_workflows(self):
        offered = {
            name: dispatch_inputs(name)["environment"]["options"]
            for name in ENVIRONMENT_CHOICE_WORKFLOWS
        }
        self.assertEqual(
            len({tuple(options) for options in offered.values()}),
            1,
            "the dispatch workflows offer different environments: %s" % offered,
        )

    def test_the_job_resolves_both_the_environment_and_ENVIRONMENT_from_the_input(self):
        jobs = publish_workflow()["jobs"]
        (job,) = jobs.values()
        self.assertEqual(
            job["environment"],
            ENVIRONMENT_EXPRESSION,
            "320's job environment must be chosen, and `prod` must map to "
            "`hub`: no `prod` environment exists in this repository",
        )
        self.assertEqual(job["env"]["ENVIRONMENT"], "${{ inputs.environment }}")

    def test_the_prod_mapping_matches_the_deploy_workflows(self):
        """210 and 220 already carry it; 320 must not invent a third spelling.

        000 and 330 write the same mapping through `github.event.inputs`,
        which resolves identically for a `workflow_dispatch`; they are out of
        this section's scope and are not compared here.
        """
        spellings = set()
        for name in ("210-deploy.yml", "220-fast-redeploy.yml", PUBLISH_WORKFLOW):
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            spellings.update(
                line.split(":", 1)[1].strip()
                for line in text.splitlines()
                if "'prod' && 'hub'" in line and ":" in line
            )
        self.assertEqual(
            spellings,
            {ENVIRONMENT_EXPRESSION},
            "the prod-to-hub mapping is written more than one way: %s" % sorted(spellings),
        )

    def test_no_literal_environment_is_left_anywhere_in_320(self):
        text = (WORKFLOWS / PUBLISH_WORKFLOW).read_text(encoding="utf-8")
        code = "\n".join(
            line for line in text.splitlines() if not line.lstrip().startswith("#")
        )
        for literal in ("environment: dev", "environment: prod", "ENVIRONMENT: dev"):
            self.assertNotIn(
                literal,
                code,
                "%s is written at a call site in %s" % (literal, PUBLISH_WORKFLOW),
            )

    def test_the_concurrency_key_still_excludes_one_writer_per_prefix(self):
        """The environment must stay OUT of the key while one bucket serves
        both selections.

        `CNA_PUBLISH_BUCKET` is repository-level with no environment-scoped
        override, so a dev publish and a prod publish of one engagement write
        the same s3://<bucket>/<engagement_id>/ prefix. Keying on the
        environment would put them in different concurrency groups and let
        them run at once. Split the key when the bucket is environment-scoped,
        and change this test in the same breath.
        """
        group = publish_workflow()["concurrency"]["group"]
        self.assertIn("${{ inputs.engagement_id }}", group)
        self.assertNotIn("inputs.environment", group)



# ---------------------------------------------------------------------------
# Terraform toolchain pinning (AWS #138; converged on a composite action by
# AWS #146)
#
# Two things were unpinned: the Terraform CLI that CI installs, and the
# providers `terraform init` resolves. Both are drift that returns quietly.
#
# AWS #138 pinned the CLI with a workflow-level `env: TERRAFORM_VERSION`,
# declared in six workflows and read at all eight `setup-terraform` uses.
# That is correct for exactly as long as every call site remembers to read
# it, and nothing made a new one remember: a job added next year that omitted
# the reference would install `latest`, and a guard that can only inspect the
# uses actually present would have nothing to say. AWS #146 moved the version,
# the installer's SHA pin and `terraform_wrapper: false` into one composite
# action and forbade calling `hashicorp/setup-terraform` from anywhere else.
# The difference is a floor rather than an agreement: the only way to install
# Terraform here is now the way that is pinned. This repository had already
# paid for the agreement form once -- `COSIGN_VERSION` is pinned across eight
# files and 320's copy sat in a job's `env:` and drifted a release behind
# while every guard stayed green.
#
# Every assertion below is written to survive the ways guards in this
# repository, and in the Azure sibling, have already been walked past:
#
#   * Line endings. The index is LF, and since AWS #150 `.gitattributes`
#     pins the working tree to LF too -- before it, a Windows checkout was
#     CRLF. Every read here goes through
#     `Path.read_text`, which translates universal newlines, so no anchor in
#     this section can depend on `\r`. The mutation suite in
#     `scripts/ci/test_terraform_toolchain_pin_mutations.py` proves it by
#     rewriting a copy of the tree to one ending and then the other.
#   * Regex over HCL. Roots are *discovered* from the tree rather than listed:
#     a nested environment directory, or one declared only in `.tf.json`, is
#     found the same way `dev/platform` is. Blocks are read with a brace
#     scanner and comments are stripped first -- in the YAML as well as the
#     HCL -- so a commented-out decoy cannot supply a fact, in either
#     language, and commenting a real `module` call OUT cannot quietly
#     promote the called directory to an unlocked root.
#   * The use that is not where you looked. A `setup-terraform` step can live
#     in a composite action, in a `*.yaml` rather than a `*.yml` workflow, and
#     its owner can be spelled `HashiCorp`. All three were found by
#     adversarial review, and all three are now simply forbidden: the
#     prohibition is a text sweep over every workflow and every local action
#     except the one composite, so a shape the YAML walker does not model is
#     still caught.
# ---------------------------------------------------------------------------

#: The one file allowed to call `hashicorp/setup-terraform`, and the reference
#: every job uses instead of calling it.
COMPOSITE_PARTS = (".github", "actions", "setup-terraform", "action.yml")
COMPOSITE_SHOWN = "/".join(COMPOSITE_PARTS)
COMPOSITE_USES = "./.github/actions/setup-terraform"
COMPOSITE_USES_TEXT = re.compile(
    r"""uses:\s*['"]?\./\.github/actions/setup-terraform""", re.IGNORECASE
)
#: Case-insensitive throughout: GitHub resolves `HashiCorp/Setup-Terraform@sha`
#: to the same action, and a case-sensitive guard sees nothing at all. The
#: `@ref` is optional in the pattern because `uses: hashicorp/setup-terraform`
#: with no ref is a direct call too, and the least pinned one of all.
SETUP_TERRAFORM = "hashicorp/setup-terraform"
SETUP_TERRAFORM_TEXT = re.compile(
    r"""uses:\s*['"]?hashicorp/setup-terraform(?![A-Za-z0-9_-])""", re.IGNORECASE
)
#: The installer is SHA-pinned like every other action in this repository.
#: That pins the installer and not what it installs, which is the whole point
#: of `terraform_version` below -- but an unpinned installer is its own
#: problem, so both are asserted.
UPSTREAM_SHA = re.compile(r"hashicorp/setup-terraform@[0-9a-f]{40}\b", re.IGNORECASE)
#: What the composite must write into the log of every job that installs
#: Terraform, so a run's evidence says which CLI produced it rather than
#: which one was asked for.
RECORDS_THE_VERSION = re.compile(r"\bterraform\s+version\b")
EXACT_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")

LOCK_FILE = ".terraform.lock.hcl"
#: `terraform providers lock` records one `h1:` hash per platform it was asked
#: for, and `zh:` hashes that come from the registry's signed index and cover
#: every platform at once. The file never names a platform, so the only thing
#: a reader can assert is the *count* of `h1:` entries -- two, for the
#: linux_amd64 CI runs and the windows_amd64 local ones. Which two platforms
#: those hashes belong to is NOT readable here and is not claimed: a lock
#: generated for darwin_arm64 and windows_amd64 would satisfy this check and
#: still fail `terraform init` on ubuntu-latest. Regenerate with
#: `terraform providers lock -platform=linux_amd64 -platform=windows_amd64`.
LOCKED_PLATFORMS = ("linux_amd64", "windows_amd64")
LOCK_PROVIDER = re.compile(r'provider\s+"([^"]+)"\s*\{(.*?)\n\}', re.DOTALL)
H1_HASH = re.compile(r'"h1:[^"]+"')
HCL_REQUIRED_VERSION = re.compile(r'\brequired_version\s*=\s*"([^"]+)"')
HCL_SOURCE = re.compile(r'\bsource\s*=\s*"([^"]+)"')
MODULE_BLOCK = re.compile(r'\bmodule\s+"[^"]+"\s*\{')
REQUIRED_PROVIDERS_BLOCK = re.compile(r"\brequired_providers\s*\{")
PROVIDER_ENTRY = re.compile(r"([A-Za-z0-9_-]+)\s*=\s*\{")
#: A provider entry with no `source` still resolves -- to `hashicorp/<name>`.
#: Reading only `source` lets one line add an unlocked provider.
DEFAULT_PROVIDER_NAMESPACE = "hashicorp"
VERSION_CLAUSE = re.compile(r"^(>=|<=|!=|~>|>|<|=)?\s*v?([0-9]+(?:\.[0-9]+)*)$")
#: 300's Terraform job, and the two steps whose coverage of the roots is
#: asserted below. The validate step must ASK which roots exist rather than
#: keep an answer; the fmt step needs no list at all, but only while it stays
#: recursive over the whole tree (AWS #149).
VALIDATE_WORKFLOW = "300-validate.yml"
VALIDATE_TERRAFORM_JOB = "terraform"
VALIDATE_FMT_STEP = "Terraform fmt check (all roots and modules)"
VALIDATE_ROOTS_STEP = "Terraform validate (every discovered root)"
#: The one place a shell in this repository may ask which roots exist.
ROOT_DISCOVERY_SCRIPT = "scripts/ci/terraform_roots.py"
#: Any path under the environments tree written out in a shell body. A step
#: that names one has gone back to keeping its own list.
LITERAL_ENVIRONMENT_PATH = re.compile(r"infra/terraform/environments/\S")
#: `-chdir=<dir>`, which is how every `terraform` call in these steps names
#: the directory it acts on.
TERRAFORM_CHDIR = re.compile(r"-chdir=(\S+)")
#: Everything under this directory is run *in*; everything under `modules/`
#: is called. The tree says so, and nothing may quietly reclassify one as the
#: other -- a fabricated `module` call pointing at a root would otherwise
#: excuse that root from needing a lock file at all.
ENVIRONMENTS_DIRECTORY = "environments"


def strip_hcl_comments(text):
    """HCL with every comment removed, so a decoy cannot supply a fact.

    The stripper itself lives in `tf_source`, with every other way this
    repository reads Terraform (AWS #149). The local copy this replaces ran a
    `/* */` regex before it knew where the strings were, which is the exact
    direction AWS #140 proved a reader can be walked past; nothing here asks
    for less than it did.
    """
    return tf_source.strip_comments(text)


def strip_yaml_comments(text):
    """YAML with `#` comments removed.

    The first version of this section stripped HCL comments and not YAML
    ones, and an adversarial review walked past the 300 validate-loop check
    by writing the old loop into a comment above `jobs:`. Shell `#` comments
    inside a `run:` body are removed by the same pass, which is what that
    evasion actually needed.
    """
    return _strip_line_comments(text, ("#",))


def _strip_line_comments(text, markers):
    out = []
    for line in text.split("\n"):
        quoted = None
        cut = len(line)
        index = 0
        while index < len(line):
            char = line[index]
            if quoted:
                if char == "\\":
                    index += 2
                    continue
                if char == quoted:
                    quoted = None
            elif char in "\"'":
                quoted = char
            elif char == "#" and "#" in markers:
                cut = index
                break
            elif (
                char == "/"
                and "//" in markers
                and line[index + 1 : index + 2] == "/"
            ):
                cut = index
                break
            index += 1
        out.append(line[:cut])
    return "\n".join(out)


def hcl_blocks(text, header):
    """(match, body) for each block whose header matches, braces balanced.

    A brace scanner rather than a regex: `required_providers` and `module`
    bodies nest, and a non-greedy `\\{.*?\\}` stops at the first inner brace.
    """
    for match in header.finditer(text):
        start = text.rfind("{", match.start(), match.end())
        if start < 0:
            continue
        depth = 0
        quoted = False
        index = start
        while index < len(text):
            char = text[index]
            if quoted:
                if char == "\\":
                    index += 2
                    continue
                if char == '"':
                    quoted = False
            elif char == '"':
                quoted = True
            elif char == "{":
                depth += 1
            elif char == "}":
                depth -= 1
                if depth == 0:
                    yield match, text[start + 1 : index]
                    break
            index += 1


def terraform_config_files(directory):
    """Terraform source directly in `directory`, through the shared reader.

    `.tf.json` is included there, as Terraform includes it; knowing that in
    one place is the point (AWS #149).
    """
    return tf_source.terraform_source_files_in(directory)


def _as_list(value):
    if isinstance(value, list):
        return value
    if value is None:
        return []
    return [value]


def _json_facts(document):
    """(required_version constraints, module sources, provider sources)."""
    constraints = []
    providers = set()
    for block in _as_list(document.get("terraform")):
        if not isinstance(block, dict):
            continue
        if "required_version" in block:
            constraints.append(str(block["required_version"]))
        for required in _as_list(block.get("required_providers")):
            if isinstance(required, dict):
                providers |= _providers_from_mapping(required)
    sources = []
    for block in _as_list(document.get("module")):
        if not isinstance(block, dict):
            continue
        for call in block.values():
            for entry in _as_list(call):
                if isinstance(entry, dict) and "source" in entry:
                    sources.append(str(entry["source"]))
    return constraints, sources, providers


def _providers_from_mapping(mapping):
    found = set()
    for name, spec in mapping.items():
        if isinstance(spec, dict) and spec.get("source"):
            found.add(str(spec["source"]))
        else:
            found.add("%s/%s" % (DEFAULT_PROVIDER_NAMESPACE, name))
    return found


def config_facts(path):
    """(required_version constraints, module sources, provider sources).

    One reader for both languages. `.tf.json` is parsed as JSON rather than
    regexed: JSON writes `"source": "..."`, which no HCL pattern can match,
    and a reader that missed it classified a called module as a root.
    """
    text = path.read_text(encoding="utf-8")
    if path.name.endswith(".tf.json"):
        try:
            document = json.loads(text)
        except ValueError:
            return [], [], set()
        if not isinstance(document, dict):
            return [], [], set()
        return _json_facts(document)
    stripped = strip_hcl_comments(text)
    constraints = HCL_REQUIRED_VERSION.findall(stripped)
    sources = []
    for _match, body in hcl_blocks(stripped, MODULE_BLOCK):
        found = HCL_SOURCE.search(body)
        if found:
            sources.append(found.group(1))
    providers = set()
    for _match, body in hcl_blocks(stripped, REQUIRED_PROVIDERS_BLOCK):
        named = set()
        for entry, entry_body in hcl_blocks(body, PROVIDER_ENTRY):
            name = entry.group(1)
            named.add(name)
            source = HCL_SOURCE.search(entry_body)
            providers.add(
                source.group(1)
                if source
                else "%s/%s" % (DEFAULT_PROVIDER_NAMESPACE, name)
            )
        # The legacy `aws = "~> 5.0"` form, which also resolves to hashicorp/.
        # Depth-tracked, because a `version = "~> 3.0"` *inside* an entry is
        # the same shape and would otherwise invent a `hashicorp/version`.
        depth = 0
        for line in body.split("\n"):
            if depth == 0:
                legacy = re.match(r'\s*([A-Za-z0-9_-]+)\s*=\s*"', line)
                if legacy and legacy.group(1) not in named:
                    providers.add(
                        "%s/%s" % (DEFAULT_PROVIDER_NAMESPACE, legacy.group(1))
                    )
            depth += line.count("{") - line.count("}")
    return constraints, sources, providers


# Discovery -- which directories hold Terraform source, which of them are
# called as modules, and which are therefore ROOTS -- lives in
# `scripts/ci/tf_source.py` with every other way this repository reads
# Terraform. It was written here first, and `300-validate.yml` then wrote a
# second, incompatible answer in a shell `for` loop (AWS #149, the mirror of
# Azure #109): this guard discovered roots while the workflow listed four, so
# a new one was *required* to carry a lock file and never validated. Two lists
# of the same thing with nothing reconciling them is what AWS #138 was about,
# so there is one -- `tf_source.terraform_roots()`, which
# `scripts/ci/terraform_roots.py` also hands to the workflow.


def discover_terraform_directories(terraform_root):
    """Every directory under the tree that holds Terraform configuration."""
    return tf_source.terraform_source_directories(terraform_root)


def discover_roots(terraform_root):
    """Configuration directories that Terraform is run *in*.

    A root is a configuration directory that nothing calls as a module.
    Discovered, not listed, so a new nested environment directory is found
    the same way the four existing roots are -- and `300-validate.yml` asks
    this same question rather than keeping an answer of its own.
    """
    return tf_source.terraform_roots(terraform_root)


def required_version_constraints(directory):
    constraints = []
    for path in terraform_config_files(directory):
        found, _sources, _providers = config_facts(path)
        constraints.extend(found)
    return constraints


def _local_module_closure(directory):
    """`directory` plus every local module it reaches, transitively."""
    seen = set()
    pending = [directory.resolve()]
    while pending:
        current = pending.pop()
        if current in seen:
            continue
        seen.add(current)
        for path in terraform_config_files(current):
            _constraints, sources, _providers = config_facts(path)
            for source in sources:
                if source.startswith(("./", "../")):
                    pending.append((current / source).resolve())
    return seen


def required_provider_sources(directory):
    """Every provider the root needs, its local modules included.

    A provider required only by `modules/*` still has to be in the root's
    lock file -- the root is where `terraform init` runs.
    """
    sources = set()
    for current in _local_module_closure(directory):
        for path in terraform_config_files(current):
            _constraints, _module_sources, providers = config_facts(path)
            sources |= providers
    return sources


def _tuple(raw):
    return tuple(int(part) for part in raw.split("."))


def _pad(value, length):
    return value + (0,) * (length - len(value))


def version_satisfies(version, constraint):
    """True when `version` meets every comma-separated clause of `constraint`.

    Supports the operators these roots and modules actually use: `>=`, `<`,
    `<=`, `>`, `=`, `!=` and `~>`. An unparsable clause returns False rather
    than silently passing -- a guard that cannot read a constraint must not
    claim the constraint is met.
    """
    if not EXACT_VERSION.match(str(version)):
        return False
    got = _tuple(version)
    for clause in constraint.split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = VERSION_CLAUSE.match(clause)
        if not match:
            return False
        operator = match.group(1) or "="
        want_raw = _tuple(match.group(2))
        length = max(len(got), len(want_raw), 3)
        want = _pad(want_raw, length)
        here = _pad(got, length)
        if operator == "~>":
            if len(want_raw) < 2:
                upper = _pad((want_raw[0] + 1,), length)
            else:
                head = list(want_raw[: len(want_raw) - 1])
                head[-1] += 1
                upper = _pad(tuple(head), length)
            if not (want <= here < upper):
                return False
        elif operator == ">=" and not here >= want:
            return False
        elif operator == ">" and not here > want:
            return False
        elif operator == "<=" and not here <= want:
            return False
        elif operator == "<" and not here < want:
            return False
        elif operator == "=" and here != want:
            return False
        elif operator == "!=" and here == want:
            return False
    return True


def workflow_files(workflows):
    if not workflows.is_dir():
        return []
    return sorted(
        path
        for path in workflows.iterdir()
        if path.is_file() and path.suffix in (".yml", ".yaml")
    )


def action_files(base):
    """Composite and other local actions under `.github/`, outside workflows.

    A `setup-terraform` step inside one of these is invisible to a reader
    that only opens `.github/workflows/`, and the workflow-level pin does not
    reach it.
    """
    github = base / ".github"
    if not github.is_dir():
        return []
    workflows = (github / "workflows").resolve()
    return sorted(
        path
        for path in github.rglob("*")
        if path.is_file()
        and path.name in ("action.yml", "action.yaml")
        and workflows not in path.resolve().parents
    )


def _jobs(document):
    jobs = document.get("jobs") if isinstance(document, dict) else None
    if not isinstance(jobs, dict):
        return {}
    return {name: job for name, job in jobs.items() if isinstance(job, dict)}


def _steps(container):
    steps = container.get("steps") if isinstance(container, dict) else None
    if not isinstance(steps, list):
        return []
    return [step for step in steps if isinstance(step, dict)]


def _load(path):
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return {}
    return document if isinstance(document, dict) else {}


def _find_key(node, key):
    """Every (path, value) for `key` anywhere in a parsed workflow."""
    found = []

    def walk(node, path):
        if isinstance(node, dict):
            for name, value in node.items():
                if name == key:
                    found.append(("/".join(path + [str(name)]), value))
                walk(value, path + [str(name)])
        elif isinstance(node, list):
            for index, value in enumerate(node):
                walk(value, path + [str(index)])

    walk(node, [])
    return found


# --- the nine checks ------------------------------------------------------
# Each takes the base of a (possibly mutated) copy of the tree and returns a
# list of problems. Empty means the tree is sound. Keeping them pure is what
# lets TerraformToolchainMutationTests assert that a given break moves
# *exactly* the checks it should and no others.


def composite_action_path(base):
    return base.joinpath(*COMPOSITE_PARTS)


def check_nothing_calls_the_upstream_action_directly(base):
    """`hashicorp/setup-terraform` appears in the composite and nowhere else.

    A text sweep rather than a YAML walk, deliberately: this is a
    prohibition, so a use written in a shape the walker does not model must
    still be caught. Comments are stripped first, so a historical mention
    does not count, and both workflow suffixes and every local action file
    are swept -- the three places an earlier review hid a use.
    """
    composite = composite_action_path(base).resolve()
    problems = []
    candidates = list(workflow_files(base / ".github" / "workflows"))
    candidates += action_files(base)
    for path in candidates:
        if path.resolve() == composite:
            continue
        if not SETUP_TERRAFORM_TEXT.search(
            strip_yaml_comments(path.read_text(encoding="utf-8"))
        ):
            continue
        problems.append(
            "%s calls %s directly. Every call site must be `uses: %s`, so "
            "that the version, the installer's SHA pin and "
            "`terraform_wrapper: false` cannot be forgotten at a new one"
            % (_show(path, base), SETUP_TERRAFORM, COMPOSITE_USES)
        )
    return problems


def check_the_composite_pins_an_exact_version(base):
    """The one declaration: a SHA-pinned installer and an exact x.y.z."""
    path = composite_action_path(base)
    if not path.is_file():
        return [
            "%s is missing: there is nowhere the Terraform version is "
            "declared, so every call site installs nothing or `latest`"
            % COMPOSITE_SHOWN
        ]
    document = _load(path)
    runs = document.get("runs") if isinstance(document, dict) else None
    if not isinstance(runs, dict) or str(runs.get("using")) != "composite":
        return ["%s is not a composite action" % COMPOSITE_SHOWN]
    steps = _steps(runs)
    upstream = [
        step
        for step in steps
        if SETUP_TERRAFORM in str(step.get("uses", "")).lower()
    ]
    if len(upstream) != 1:
        return [
            "%s holds %d uses of %s; exactly one is expected"
            % (COMPOSITE_SHOWN, len(upstream), SETUP_TERRAFORM)
        ]
    step = upstream[0]
    problems = []
    if not UPSTREAM_SHA.search(str(step.get("uses", ""))):
        problems.append(
            "%s does not pin %s to a 40-character commit SHA"
            % (COMPOSITE_SHOWN, SETUP_TERRAFORM)
        )
    with_block = step.get("with")
    with_block = with_block if isinstance(with_block, dict) else {}
    version = with_block.get("terraform_version")
    if version is None:
        problems.append(
            "%s omits terraform_version, so every job installs whatever "
            "`latest` is on the day" % COMPOSITE_SHOWN
        )
    elif not EXACT_VERSION.match(str(version)):
        problems.append(
            "%s pins terraform_version to %r, which is not an exact x.y.z. A "
            "range is a floating pin wearing a pinned pin's clothes"
            % (COMPOSITE_SHOWN, version)
        )
    if with_block.get("terraform_wrapper") is not False:
        problems.append(
            "%s does not set terraform_wrapper: false. The wrapper rewrites "
            "stdout and swallows the exit status every plan-parsing step here "
            "depends on" % COMPOSITE_SHOWN
        )
    if not any(RECORDS_THE_VERSION.search(str(other.get("run", ""))) for other in steps):
        problems.append(
            "%s never runs `terraform version`, so a run's log does not say "
            "which CLI produced its evidence" % COMPOSITE_SHOWN
        )
    return problems


def _composite_call_sites(document):
    """(job name, index, step, steps) for every use of the composite."""
    for name, job in _jobs(document).items():
        steps = _steps(job)
        for index, step in enumerate(steps):
            if str(step.get("uses", "")).strip() == COMPOSITE_USES:
                yield name, index, step, steps


def check_every_call_site_passes_nothing(base):
    """A call site is one line, and a checkout comes before it.

    No `with:` at all: a call site that can pass a version is a call site
    that can pass the wrong one, which is the shape AWS #146 removed. And a
    local composite action is resolved from the checked-out tree, so a job
    that reaches one before `actions/checkout` fails at run time with a
    message about a missing action rather than a missing checkout.
    """
    problems = []
    parsed = 0
    in_text = 0
    for path in workflow_files(base / ".github" / "workflows"):
        in_text += len(
            COMPOSITE_USES_TEXT.findall(
                strip_yaml_comments(path.read_text(encoding="utf-8"))
            )
        )
        for job, index, step, steps in _composite_call_sites(_load(path)):
            parsed += 1
            where = "%s: job %s: %s" % (
                path.name,
                job,
                step.get("name") or step.get("uses"),
            )
            if "with" in step:
                problems.append(
                    "%s passes `with:` to the composite. The composite takes "
                    "no input: everything a call site could pass is exactly "
                    "what AWS #146 moved out of the call sites" % where
                )
            if not any(
                "actions/checkout" in str(earlier.get("uses", "")).lower()
                for earlier in steps[:index]
            ):
                problems.append(
                    "%s has no actions/checkout before it. A local composite "
                    "action is resolved from the checked-out tree, so this "
                    "job cannot find it" % where
                )
    if parsed != in_text:
        problems.append(
            "%d uses of the composite in the text but %d were parsed: a call "
            "site is in a shape this check does not walk" % (in_text, parsed)
        )
    if not parsed:
        problems.append("nothing calls %s at all" % COMPOSITE_USES)
    return problems


def pinned_terraform_version(base):
    """The version the composite installs, or None when it is not usable.

    An unusable value (`latest`, a range, a missing composite) is None, so
    the checks that read it report nothing rather than raising -- the
    composite check is where that news belongs.
    """
    path = composite_action_path(base)
    if not path.is_file():
        return None
    for step in _steps(_load(path).get("runs") or {}):
        if SETUP_TERRAFORM not in str(step.get("uses", "")).lower():
            continue
        with_block = step.get("with")
        value = with_block.get("terraform_version") if isinstance(with_block, dict) else None
        if value is None:
            return None
        return str(value) if EXACT_VERSION.match(str(value)) else None
    return None


def check_every_root_has_a_usable_lock_file(base):
    problems = []
    for root in discover_roots(base / "infra" / "terraform"):
        shown = root.relative_to(base).as_posix()
        lock = root / LOCK_FILE
        if not lock.is_file():
            problems.append(
                "%s is a Terraform root with no %s: `terraform init` resolves "
                "providers fresh from the registry on every run" % (shown, LOCK_FILE)
            )
            continue
        locked = dict(LOCK_PROVIDER.findall(lock.read_text(encoding="utf-8")))
        if not locked:
            problems.append("%s/%s locks no provider at all" % (shown, LOCK_FILE))
        for name, body in sorted(locked.items()):
            hashes = H1_HASH.findall(body)
            if len(hashes) < len(LOCKED_PLATFORMS):
                problems.append(
                    "%s/%s locks %s with %d h1 hash(es); %d are expected, one "
                    "per platform in %s, and a platform missing from the lock "
                    "fails that platform's run"
                    % (
                        shown,
                        LOCK_FILE,
                        name,
                        len(hashes),
                        len(LOCKED_PLATFORMS),
                        ", ".join(LOCKED_PLATFORMS),
                    )
                )
        short = {name.split("/", 1)[-1] for name in locked}
        for source in sorted(required_provider_sources(root)):
            if source not in short and source not in locked:
                problems.append(
                    "%s needs provider %s but %s does not lock it"
                    % (shown, source, LOCK_FILE)
                )
    return problems


def check_no_module_carries_a_lock_file(base):
    """Terraform honours a lock file only at the root it runs in.

    One inside a module directory is inert, and the Azure appliance has
    exactly that -- a file that reads like protection and pins nothing
    (AWS #138, Azure #97). Do not let one appear here.
    """
    terraform_root = base / "infra" / "terraform"
    if not terraform_root.is_dir():
        return []
    roots = set(discover_roots(terraform_root))
    problems = []
    for lock in sorted(terraform_root.rglob(LOCK_FILE)):
        if ".terraform" in lock.parts:
            continue
        if lock.parent.resolve() not in roots:
            problems.append(
                "%s is not a Terraform root, so Terraform ignores its %s; "
                "remove it rather than leave inert protection"
                % (lock.parent.relative_to(base).as_posix(), LOCK_FILE)
            )
    return problems


def check_the_pin_satisfies_every_required_version(base):
    pin = pinned_terraform_version(base)
    if pin is None:
        return []  # the declarations are the other check's news
    problems = []
    for directory in sorted(
        discover_terraform_directories(base / "infra" / "terraform")
    ):
        for constraint in required_version_constraints(directory):
            if not version_satisfies(pin, constraint):
                problems.append(
                    "%s requires Terraform %s, which the pinned %s does not meet"
                    % (directory.relative_to(base).as_posix(), constraint, pin)
                )
    return problems


# AWS #149. The validate step used to enumerate `dev/platform dev/workload
# prod/platform prod/workload` in a shell loop while the discovery above found
# the roots from the tree. Nothing reconciled the two, so the next
# `environments/<env>/<stack>` would have been required to carry a lock file
# (discovered) and never `fmt`-checked or `validate`d (not on the list) -- the
# weaker treatment, silently, with the build green.
#
# The check below does not read an intention out of the YAML. It RUNS the
# step's own shell body with a `terraform` that records its arguments instead
# of executing, and requires the set of directories the step actually reaches
# to EQUAL the discovered set. A purely textual check would be satisfied by a
# second hardcoded list that happened to agree today, which is precisely the
# state AWS #149 was filed about; the textual half that remains forbids a list
# from being written at all, and the measured half catches a step that calls
# discovery and then filters its answer.


def _terraform_job_step(base, step_name):
    """(step, problems) for one named step of 300's Terraform job."""
    path = base / ".github" / "workflows" / VALIDATE_WORKFLOW
    if not path.is_file():
        return None, ["%s is missing" % VALIDATE_WORKFLOW]
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    job = (workflow.get("jobs") or {}).get(VALIDATE_TERRAFORM_JOB)
    if not job:
        return None, ["%s has no %r job" % (VALIDATE_WORKFLOW, VALIDATE_TERRAFORM_JOB)]
    for step in job.get("steps") or []:
        if step.get("name") == step_name:
            return step, []
    return None, [
        "%s: the %r job has no step named %r"
        % (VALIDATE_WORKFLOW, VALIDATE_TERRAFORM_JOB, step_name)
    ]


def _recording_terraform(directory, record):
    """A PATH entry holding a recording `terraform` and a real `python3`.

    `terraform` is not installed on every host that runs these guards, and
    running the real one would need network and provider downloads. The stub
    records its arguments and exits 0, which is all the coverage measurement
    needs. `python3` is a shim onto this interpreter: the step calls `python3`
    because that is what `ubuntu-latest` provides, and a Windows development
    machine has only `python`.
    """
    directory.mkdir(parents=True, exist_ok=True)
    terraform = directory / "terraform"
    terraform.write_text(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"$TERRAFORM_CALL_RECORD\"\nexit 0\n",
        encoding="utf-8",
        newline="\n",
    )
    python3 = directory / "python3"
    python3.write_text(
        '#!/bin/sh\nexec "%s" "$@"\n' % sys.executable.replace("\\", "/"),
        encoding="utf-8",
        newline="\n",
    )
    for path in (terraform, python3):
        path.chmod(0o755)
    record.parent.mkdir(parents=True, exist_ok=True)
    record.write_text("", encoding="utf-8")
    return directory


def terraform_calls_of_step(step, cwd):
    """(completed process, calls, raw record) for the step's real shell body.

    Executes the body, so a root list built by a command, a glob, a variable
    or a here-string is measured the same way a literal one is. The raw record
    matters: the stub writes LF, so a carriage return in it came from the
    step's own data, and `terraform -chdir=<dir>\\r` fails outright. Python
    `splitlines()` would quietly absorb it and `\\S+` would quietly stop before
    it, which is how a Windows-only defect hides from a Linux-only CI.
    """
    body = str(step.get("run", ""))
    with tempfile.TemporaryDirectory() as directory:
        record = Path(directory) / "calls"
        stubs = _recording_terraform(Path(directory) / "bin", record)
        completed = subprocess.run(
            [BASH, "-c", body],
            capture_output=True,
            text=True,
            timeout=300,
            cwd=str(cwd),
            env={
                **os.environ,
                "PATH": str(stubs) + os.pathsep + os.environ.get("PATH", ""),
                "TERRAFORM_CALL_RECORD": str(record),
            },
        )
        raw = record.read_text(encoding="utf-8", newline="")
        calls = [line for line in raw.split("\n") if line]
    return completed, calls, raw


def chdir_targets(calls):
    """The `-chdir=` directories of `calls`, as posix paths."""
    targets = set()
    for call in calls:
        for match in TERRAFORM_CHDIR.finditer(call):
            targets.add(PurePosixPath(match.group(1).strip('"\'')).as_posix())
    return targets


def discovered_root_names(base):
    """The roots of the tree under `base`, as the discovery script prints them."""
    return {
        root.resolve().relative_to(base.resolve()).as_posix()
        for root in discover_roots(base / "infra" / "terraform")
    }


def check_the_validate_step_reaches_every_root(base):
    """300's validate step must ask for its roots, and reach all of them."""
    step, problems = _terraform_job_step(base, VALIDATE_ROOTS_STEP)
    if problems:
        return problems
    body = strip_yaml_comments(str(step.get("run", "")))
    if ROOT_DISCOVERY_SCRIPT not in body:
        problems.append(
            "%s: the %r step must get its roots from %s, the same discovery "
            "this guard uses. A list written in the workflow is a second "
            "source of truth and will drift from the tree (AWS #149)"
            % (VALIDATE_WORKFLOW, VALIDATE_ROOTS_STEP, ROOT_DISCOVERY_SCRIPT)
        )
    literals = sorted(set(LITERAL_ENVIRONMENT_PATH.findall(body)))
    if literals:
        problems.append(
            "%s: the %r step names a root path itself: %s. Discovery already "
            "knows which roots exist; naming one here is how the next one is "
            "missed (AWS #149)"
            % (VALIDATE_WORKFLOW, VALIDATE_ROOTS_STEP, literals)
        )
    return problems + _measured_root_coverage(base, step)


def _measured_root_coverage(base, step):
    """What the step's own shell body really hands `terraform -chdir=`.

    Skipped, not faked, when this host has no bash that can start a process --
    except under CI, where a silent skip would be the whole guard going quiet.
    """
    if BASH is None:
        if os.environ.get("CI"):
            return [
                "CI is set but no bash can execute, so the %r step's coverage "
                "of the roots was never measured" % VALIDATE_ROOTS_STEP
            ]
        return []
    completed, calls, raw = terraform_calls_of_step(step, base)
    if completed.returncode != 0:
        return [
            "%s: the %r step's own shell body failed with a stubbed "
            "terraform:\n%s\n%s"
            % (VALIDATE_WORKFLOW, VALIDATE_ROOTS_STEP, completed.stdout, completed.stderr)
        ]
    problems = []
    if "\r" in raw:
        problems.append(
            "a carriage return reached terraform's arguments. `read -r` keeps "
            "it and `-chdir=<dir>\\r` fails with 'The filename, directory name, "
            "or volume label syntax is incorrect': %r" % raw
        )
    reached = chdir_targets(calls)
    discovered = discovered_root_names(base)
    for root in sorted(discovered - reached):
        problems.append(
            "%s is a Terraform root that 300's validate step never reaches, "
            "so it is required to carry a lock file and is never validated -- "
            "the weaker treatment, applied silently (AWS #149)" % root
        )
    for root in sorted(reached - discovered):
        problems.append(
            "300's validate step runs terraform in %s, which discovery does "
            "not report as a Terraform root" % root
        )
    return problems


def check_the_fmt_step_covers_the_whole_tree(base):
    """fmt needs no root list -- but only while it stays recursive.

    Without `-recursive` it reads one directory and passes on everything
    below it, which is the same silent-weaker-treatment shape as the root
    list this section removed.
    """
    step, problems = _terraform_job_step(base, VALIDATE_FMT_STEP)
    if problems:
        return problems
    body = strip_yaml_comments(str(step.get("run", "")))
    for flag in ("-check", "-recursive"):
        if flag not in body:
            problems.append(
                "%s: the %r step no longer passes %s, so it format-checks "
                "less of the tree than it claims"
                % (VALIDATE_WORKFLOW, VALIDATE_FMT_STEP, flag)
            )
    discovered = discovered_root_names(base)
    if not problems and discovered:
        target = PurePosixPath("infra/terraform")
        for root in sorted(discovered):
            if not PurePosixPath(root).is_relative_to(target):
                problems.append(
                    "%s: %s is not under %s, so the fmt step never reaches it"
                    % (VALIDATE_WORKFLOW, root, target)
                )
    return problems


def _show(path, base):
    try:
        return path.relative_to(base).as_posix()
    except ValueError:
        return path.as_posix()


def check_every_environment_directory_is_a_root(base):
    """Nothing may demote a root by inventing a module call to it.

    `discover_roots` infers a root negatively -- a config directory nothing
    calls. That inference is walked past by appending a fabricated
    `module "x" { source = "../../prod/workload" }` to another root: the real
    root stops being one, and stops needing a lock file, while the deploy and
    drift workflows still `-chdir` into it. The tree's own shape settles it:
    everything under `environments/` is run in, everything under `modules/`
    is called.
    """
    terraform_root = base / "infra" / "terraform"
    roots = set(discover_roots(terraform_root))
    problems = []
    for directory in sorted(discover_terraform_directories(terraform_root)):
        if ENVIRONMENTS_DIRECTORY not in directory.parts:
            continue
        if directory not in roots:
            problems.append(
                "%s is under %s/ but something calls it as a module, so it is "
                "no longer treated as a root"
                % (directory.relative_to(base).as_posix(), ENVIRONMENTS_DIRECTORY)
            )
    return problems


TERRAFORM_TOOLCHAIN_CHECKS = {
    "no_direct_upstream_use": check_nothing_calls_the_upstream_action_directly,
    "composite_is_pinned": check_the_composite_pins_an_exact_version,
    "call_sites_pass_nothing": check_every_call_site_passes_nothing,
    "roots_are_locked": check_every_root_has_a_usable_lock_file,
    "no_module_lock": check_no_module_carries_a_lock_file,
    "pin_meets_constraints": check_the_pin_satisfies_every_required_version,
    "validate_reaches_every_root": check_the_validate_step_reaches_every_root,
    "fmt_covers_the_tree": check_the_fmt_step_covers_the_whole_tree,
    "environments_are_roots": check_every_environment_directory_is_a_root,
}


def failing_checks(base):
    return {
        name: problems
        for name, check in TERRAFORM_TOOLCHAIN_CHECKS.items()
        for problems in [check(base)]
        if problems
    }


# --- tests ----------------------------------------------------------------


class TerraformToolchainPinTests(unittest.TestCase):
    """The composite action is the only way to install Terraform (AWS #146).

    These are the properties the mutation suite breaks one at a time in
    `scripts/ci/test_terraform_toolchain_pin_mutations.py`; here they are
    asserted against the tree as committed.
    """

    def test_no_workflow_references_the_upstream_action_at_all(self):
        """The verification bar of AWS #146, read straight off the files."""
        offenders = [
            path.name
            for path in workflow_files(WORKFLOWS)
            if SETUP_TERRAFORM in path.read_text(encoding="utf-8").lower()
        ]
        self.assertEqual(
            offenders,
            [],
            "a workflow still names %s; it belongs only in %s"
            % (SETUP_TERRAFORM, COMPOSITE_SHOWN),
        )

    def test_the_composite_action_exists_and_pins_an_exact_version(self):
        self.assertEqual(check_the_composite_pins_an_exact_version(ROOT), [])
        self.assertRegex(pinned_terraform_version(ROOT) or "", EXACT_VERSION)

    def test_every_call_site_is_the_composite_and_passes_nothing(self):
        sites = []
        for path in workflow_files(WORKFLOWS):
            for job, _index, step, _steps in _composite_call_sites(_load(path)):
                sites.append((path.name, job, sorted(step)))
        self.assertEqual(len(sites), 9, "the count of call sites moved: %s" % sites)
        self.assertEqual(
            sorted({tuple(keys) for _name, _job, keys in sites}),
            [("name", "uses"), ("uses",)],
            "a call site carries a key other than name/uses: %s" % sites,
        )

    def test_a_checkout_precedes_every_call_site(self):
        """A local composite action is resolved from the checked-out tree."""
        missing = []
        for path in workflow_files(WORKFLOWS):
            for job, index, _step, steps in _composite_call_sites(_load(path)):
                if not any(
                    "actions/checkout" in str(earlier.get("uses", "")).lower()
                    for earlier in steps[:index]
                ):
                    missing.append("%s: %s" % (path.name, job))
        self.assertEqual(missing, [])

    def test_the_prohibition_probe_matches_the_shapes_it_must(self):
        """A sweep whose regex matched nothing would pass on every tree."""
        for spelling in (
            "      - uses: hashicorp/setup-terraform@abc\n",
            "      - uses: HashiCorp/Setup-Terraform@abc\n",
            "        uses: 'hashicorp/setup-terraform'\n",
            "      - uses: hashicorp/setup-terraform\n",
        ):
            self.assertTrue(SETUP_TERRAFORM_TEXT.search(spelling), spelling)
        self.assertFalse(
            SETUP_TERRAFORM_TEXT.search("      - uses: ./.github/actions/setup-terraform\n")
        )
        self.assertFalse(
            SETUP_TERRAFORM_TEXT.search("      - uses: hashicorp/setup-terraform-extra@abc\n")
        )
        self.assertTrue(
            COMPOSITE_USES_TEXT.search("      - uses: ./.github/actions/setup-terraform\n")
        )


class TerraformToolchainPinningTests(unittest.TestCase):
    """The real tree, as committed."""

    def test_every_check_passes_on_the_real_tree(self):
        self.assertEqual(
            failing_checks(ROOT),
            {},
            "the committed tree fails a Terraform toolchain check",
        )

    def test_the_checks_are_the_nine_this_section_documents(self):
        """Deleting a check and its mutations must not pass unnoticed."""
        self.assertEqual(
            sorted(TERRAFORM_TOOLCHAIN_CHECKS),
            [
                "call_sites_pass_nothing",
                "composite_is_pinned",
                "environments_are_roots",
                "fmt_covers_the_tree",
                "no_direct_upstream_use",
                "no_module_lock",
                "pin_meets_constraints",
                "roots_are_locked",
                "validate_reaches_every_root",
            ],
        )

    def test_claude_md_names_the_single_source_of_truth_for_roots(self):
        """The rule and the mechanism must not part company.

        The cosign pin is the precedent: CLAUDE.md described "pinned
        identically here and in the core", which reads as two places, while
        eight files carried the literal. A reader who cannot find where the
        root list lives writes one at a call site, which is the defect
        AWS #149 removed.
        """
        contract = (ROOT / "CLAUDE.md").read_text(encoding="utf-8")
        for phrase in (ROOT_DISCOVERY_SCRIPT, "discovered, never listed"):
            self.assertIn(
                phrase,
                contract,
                "CLAUDE.md no longer names %r; the convention is only as "
                "durable as the sentence that tells the next reader about it"
                % phrase,
            )

    def test_the_pin_is_one_exact_version(self):
        pin = pinned_terraform_version(ROOT)
        self.assertIsNotNone(pin, "the composite does not declare a usable pin")
        self.assertRegex(pin, EXACT_VERSION)

    def test_the_roots_are_the_four_environment_directories(self):
        """Discovered, not listed -- but the answer must still be the four.

        If this fails because a real new root was added, give it a lock file
        and an entry in 300's loop rather than editing the expectation alone.
        """
        self.assertEqual(
            [root.relative_to(ROOT).as_posix() for root in tf_source.terraform_roots(TERRAFORM)],
            [
                "infra/terraform/environments/dev/platform",
                "infra/terraform/environments/dev/workload",
                "infra/terraform/environments/prod/platform",
                "infra/terraform/environments/prod/workload",
            ],
        )

    def test_each_root_locks_every_provider_its_modules_need(self):
        for root in discover_roots(TERRAFORM):
            needed = required_provider_sources(root)
            self.assertTrue(needed, "%s declares no provider at all" % root)
            locked = {
                name.split("/", 1)[-1]
                for name, _body in LOCK_PROVIDER.findall(
                    (root / LOCK_FILE).read_text(encoding="utf-8")
                )
            }
            self.assertTrue(
                needed <= locked, "%s: %s not locked" % (root, sorted(needed - locked))
            )

    def test_the_pin_meets_the_constraint_the_roots_declare(self):
        pin = pinned_terraform_version(ROOT)
        for root in discover_roots(TERRAFORM):
            for constraint in required_version_constraints(root):
                self.assertTrue(
                    version_satisfies(pin, constraint),
                    "%s: %s does not meet %s" % (root, pin, constraint),
                )

    def test_the_version_constraint_reader_is_not_permissive(self):
        """A satisfies() that always returned True would make the check inert."""
        self.assertTrue(version_satisfies("1.17.3", ">= 1.9.0, < 2.0.0"))
        self.assertTrue(version_satisfies("1.17.3", "~> 1.9"))
        self.assertTrue(version_satisfies("1.17.3", ">=1.9.0,<2.0.0"))
        self.assertFalse(version_satisfies("1.17.3", "~> 1.9.0"))
        self.assertFalse(version_satisfies("2.0.0", ">= 1.9.0, < 2.0.0"))
        self.assertFalse(version_satisfies("1.8.5", ">= 1.9.0, < 2.0.0"))
        self.assertFalse(version_satisfies("1.17.3", ">= 1.20.0"))
        self.assertFalse(version_satisfies("1.17.3", "whatever hashicorp says"))
        self.assertFalse(version_satisfies("latest", ">= 1.9.0, < 2.0.0"))


class HclAndYamlReadingTests(unittest.TestCase):
    def test_a_block_comment_cannot_supply_a_fact(self):
        self.assertNotIn(
            "ghost", strip_hcl_comments('/* source = "../../modules/ghost" */\nx = 1')
        )

    def test_a_trailing_hcl_comment_cannot_supply_a_fact(self):
        self.assertNotIn(
            "ghost", strip_hcl_comments('x = 1 # source = "../../modules/ghost"')
        )

    def test_a_hash_inside_a_string_survives(self):
        self.assertIn('"#1 tag"', strip_hcl_comments('name = "#1 tag" // trailing'))

    def test_a_yaml_comment_cannot_supply_a_fact(self):
        self.assertNotIn(
            "root", strip_yaml_comments("jobs:\n  # for root in a b; do\n")
        )

    def test_a_provider_without_a_source_resolves_to_hashicorp(self):
        _constraints, _sources, providers = config_facts(
            _one_file('terraform {\n  required_providers {\n    random = {\n      version = "~> 3.0"\n    }\n  }\n}\n')
        )
        self.assertEqual(providers, {"hashicorp/random"})

    def test_a_registry_module_is_not_mistaken_for_a_provider(self):
        _constraints, sources, providers = config_facts(
            _one_file('module "vpc" {\n  source = "terraform-aws-modules/vpc/aws"\n}\n')
        )
        self.assertEqual(providers, set())
        self.assertEqual(sources, ["terraform-aws-modules/vpc/aws"])

    def test_a_module_called_from_tf_json_is_read(self):
        _constraints, sources, _providers = config_facts(
            _one_file(
                json.dumps({"module": {"m": {"source": "../../modules/ai"}}}),
                name="main.tf.json",
            )
        )
        self.assertEqual(sources, ["../../modules/ai"])


def _one_file(text, name="main.tf"):
    directory = Path(tempfile.mkdtemp(prefix="cna-tf-fact-"))
    path = directory / name
    path.write_text(text, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Binding the production approval to the plan that is applied
# (board AWS #68, AWS R-017).
#
# Self-contained section with its own helpers and constants, so a merge with
# work elsewhere in this file touches nothing above this line.
#
# The defect: a GitHub environment gate runs before a job STARTS. 210's single
# `apply` job therefore collected its production approval, and only then
# re-planned the platform, applied it, planned the workload and applied that
# too. The only plan a reviewer had seen was the speculative one from the
# `plan` job, taken before the platform apply; nothing tied it to what was
# applied, and `terraform apply -auto-approve tfplan` on the far side of the
# gate applied whatever the post-platform plan happened to produce.
#
# The fix: `apply_platform` applies the platform, produces the FINAL workload
# plan and publishes its fingerprint as a job output. `apply` is a second job
# on the same protected environment, so it waits for its own approval -- given
# with that fingerprint and a value-free table of addresses and actions in
# front of the reviewer -- then re-plans and refuses to apply anything that
# does not fingerprint to the published value.
#
# The plan file itself never travels: a workload plan holds every TF_VAR_*
# secret in plaintext and board AWS R-010 forbids uploading one. That is why
# the binding is a digest and not an artifact.
# ---------------------------------------------------------------------------

#: The job that applies the platform, produces the final workload plan and
#: publishes the fingerprint a reviewer approves.
PUBLISHING_JOB = "apply_platform"
#: The job whose approval is bound to that fingerprint.
APPLYING_JOB = "apply"
#: The step that refuses an unapproved plan.
BINDING_STEP = "Refuse a workload plan the approval did not cover"
#: Both jobs plan the workload with a step of this name, and the two must be
#: identical: a plan taken with different variables could never fingerprint to
#: the approved value, and a reviewer would be approving a different plan.
WORKLOAD_PLAN_STEP = "Terraform plan (workload) — post-platform"
#: The one script that turns a plan into the value an approval is bound to.
FINGERPRINT_SCRIPT = "scripts/ci/plan_fingerprint.py"
#: A step that applies a saved plan.
TERRAFORM_APPLY = re.compile(r"\bterraform\s+apply\b")
#: The workload root, wherever a step names it.
WORKLOAD_DIRECTORY = "/workload"
#: The root variables folded out of the digest because the publishing job and
#: the applying job cannot agree on them (AWS #169). `github_token` is a
#: per-job GitHub App installation token; nothing else in this appliance's
#: workload plan differs between the two jobs. Both steps must name exactly
#: this, byte for byte -- a longer list silently narrows what the approval
#: covers, and two different lists make the comparison meaningless.
BINDING_NEUTRALISED = "github_token"


def _deploy_workflow():
    return yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))


def _workload_applies(workflow):
    """(job, index, step) for every step that applies the workload root."""
    found = []
    for job_name, job in workflow["jobs"].items():
        for index, step in enumerate(job.get("steps") or []):
            run = step.get("run") or ""
            directory = step.get("working-directory") or ""
            if TERRAFORM_APPLY.search(run) and WORKLOAD_DIRECTORY in directory:
                found.append((job_name, index, step))
    return found


def _plan_fingerprint_module():
    # Imported here rather than at the top of the file: a module-level import
    # this far down is an E402, and this section is deliberately appended.
    import plan_fingerprint

    return plan_fingerprint


def _plan_document(resources=(), outputs=None, variables=None):
    """A minimal but structurally real `terraform show -json` plan document."""
    return {
        "format_version": "1.2",
        "terraform_version": "1.9.8",
        "planned_values": {"root_module": {}},
        "variables": variables or {"region": {"value": "us-east-2"}},
        "resource_changes": list(resources),
        "output_changes": outputs or {},
    }


def _resource(address, actions, after=None, rtype="aws_ecs_service"):
    return {
        "address": address,
        "mode": "managed",
        "type": rtype,
        "name": address.rsplit(".", 1)[-1],
        "provider_name": "registry.terraform.io/hashicorp/aws",
        "change": {
            "actions": list(actions),
            "before": None,
            "after": after if after is not None else {"name": address},
            "after_unknown": {},
            "before_sensitive": False,
            "after_sensitive": {},
        },
    }


class ApprovedPlanBindingStructureTests(unittest.TestCase):
    """The shape that makes the approval mean something (AWS #68)."""

    def test_the_publishing_job_exists_and_waits_on_the_protected_environment(self):
        job = _deploy_workflow()["jobs"][PUBLISHING_JOB]
        self.assertEqual(
            job["environment"],
            "${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}",
            "%s applies the platform with the deploy role; it must run under the "
            "same protected environment as every other job that does"
            % PUBLISHING_JOB,
        )

    def test_the_applying_job_waits_on_the_protected_environment_too(self):
        # This is the gate the fix moves the approval to. Without it the second
        # job starts unattended and the published fingerprint is approved by
        # nobody.
        job = _deploy_workflow()["jobs"][APPLYING_JOB]
        self.assertEqual(
            job["environment"],
            "${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}",
        )

    def test_the_applying_job_needs_the_job_that_published_the_fingerprint(self):
        needs = _deploy_workflow()["jobs"][APPLYING_JOB]["needs"]
        needs = [needs] if isinstance(needs, str) else list(needs)
        self.assertIn(
            PUBLISHING_JOB,
            needs,
            "without this `needs:` the approved fingerprint expression resolves "
            "to the empty string, and an apply bound to nothing is exactly what "
            "AWS #68 is about: %r" % needs,
        )

    def test_the_publishing_job_publishes_the_fingerprint_it_computed(self):
        job = _deploy_workflow()["jobs"][PUBLISHING_JOB]
        outputs = job["outputs"]
        self.assertEqual(
            outputs["workload_plan_fingerprint"],
            "${{ steps.workload_plan.outputs.fingerprint }}",
        )
        step = next(s for s in job["steps"] if s.get("id") == "workload_plan")
        self.assertIn(
            FINGERPRINT_SCRIPT,
            step["run"],
            "the published fingerprint must come from the real script, not from "
            "anything a step can compute for itself",
        )
        self.assertIn("state_lineage=", step["run"])
        self.assertIn("state_serial=", step["run"])

    def test_no_job_both_publishes_the_fingerprint_and_applies_the_workload(self):
        # The whole point of the split. A job that did both would be approved
        # before it planned, which is the defect.
        workflow = _deploy_workflow()
        publishing = {
            name
            for name, job in workflow["jobs"].items()
            if any(FINGERPRINT_SCRIPT in (step.get("run") or "") and step.get("id")
                   for step in (job.get("steps") or []))
            and "workload_plan_fingerprint" in (job.get("outputs") or {})
        }
        applying = {job for job, _index, _step in _workload_applies(workflow)}
        self.assertEqual(
            publishing & applying,
            set(),
            "a job that publishes the approved plan fingerprint and also applies "
            "the workload has collapsed the two-stage gate back into one: its "
            "approval is collected before it plans (AWS #68)",
        )

    def test_every_workload_apply_is_preceded_by_the_approved_plan_check(self):
        # The guard that fires if someone reintroduces an unbound apply --
        # in this job or in a new one.
        workflow = _deploy_workflow()
        applies = _workload_applies(workflow)
        self.assertTrue(applies, "210 no longer applies the workload at all")
        for job_name, index, step in applies:
            with self.subTest(job=job_name, step=step.get("name")):
                earlier = (workflow["jobs"][job_name]["steps"])[:index]
                bound = [
                    s
                    for s in earlier
                    if FINGERPRINT_SCRIPT in (s.get("run") or "")
                    and "APPROVED_FINGERPRINT" in (s.get("run") or "")
                ]
                self.assertTrue(
                    bound,
                    "%s applies the workload with no earlier step that compares "
                    "its plan against the fingerprint a human approved. An apply "
                    "that is not bound to the approved plan is AWS #68 "
                    "reintroduced." % (step.get("name"),),
                )

    def test_the_check_reads_the_publishing_jobs_outputs_and_nothing_else(self):
        step = workflow_step("210-deploy.yml", APPLYING_JOB, BINDING_STEP)
        self.assertEqual(
            step["env"]["APPROVED_FINGERPRINT"],
            "${{ needs.%s.outputs.workload_plan_fingerprint }}" % PUBLISHING_JOB,
        )
        self.assertEqual(
            step["env"]["APPROVED_STATE_LINEAGE"],
            "${{ needs.%s.outputs.workload_state_lineage }}" % PUBLISHING_JOB,
        )
        self.assertEqual(
            step["env"]["APPROVED_STATE_SERIAL"],
            "${{ needs.%s.outputs.workload_state_serial }}" % PUBLISHING_JOB,
        )

    def test_both_jobs_fold_out_exactly_the_same_variables(self):
        # AWS #169. `github_token` is minted per job, so hashing it failed
        # every production deploy closed. Folding it out is only safe while
        # both steps fold out the identical list: if they named different
        # sets, the two digests would be taken over different material and the
        # gate would compare nothing while still reporting green.
        workflow = _deploy_workflow()
        publishing = next(
            s
            for s in workflow["jobs"][PUBLISHING_JOB]["steps"]
            if s.get("id") == "workload_plan"
        )
        applying = workflow_step("210-deploy.yml", APPLYING_JOB, BINDING_STEP)
        published_list = (publishing.get("env") or {}).get("PLAN_NEUTRALISED_VARIABLES")
        applied_list = (applying.get("env") or {}).get("PLAN_NEUTRALISED_VARIABLES")
        self.assertEqual(
            published_list,
            BINDING_NEUTRALISED,
            "the publishing step must fold out exactly %r: dropping it brings "
            "AWS #169 back (the gate fails every run), and adding to it "
            "narrows what the approval covers without saying so"
            % BINDING_NEUTRALISED,
        )
        self.assertEqual(
            applied_list,
            published_list,
            "the publishing job and the applying job hash different material: "
            "%r versus %r" % (published_list, applied_list),
        )

    def test_nothing_else_is_folded_out_of_the_digest(self):
        # The list is a real weakening of the binding, so it stays as short as
        # the facts allow. Anything that *can* agree between the two jobs must
        # agree instead -- a time- or runner-derived input is pinned once by
        # the publishing job and adopted through a job output, never added
        # here. Read from the workflow, not from BINDING_NEUTRALISED: a
        # constant compared against a literal in the same file asserts nothing
        # about the system.
        publishing = next(
            s
            for s in _deploy_workflow()["jobs"][PUBLISHING_JOB]["steps"]
            if s.get("id") == "workload_plan"
        )
        folded = [
            name.strip()
            for name in (publishing["env"]["PLAN_NEUTRALISED_VARIABLES"]).split(",")
            if name.strip()
        ]
        self.assertEqual(
            folded,
            ["github_token"],
            "a second folded-out variable narrows what a production approval "
            "covers. Pin a time- or runner-derived input once in %s and adopt "
            "it through a job output instead; if folding really is the only "
            "option, justify it here and in the summary a reviewer reads."
            % PUBLISHING_JOB,
        )

    def test_the_two_jobs_are_given_the_same_job_level_environment(self):
        # The step bodies are byte-identical, but several `-var` values are
        # read from the job-level `env:` and from the workflow-level `env:`
        # the two jobs share. Drift there would hand the two plans different
        # inputs with every other guard green -- exactly AWS #169 again, from
        # a place the step comparison cannot see.
        workflow = _deploy_workflow()
        self.assertEqual(
            workflow["jobs"][PUBLISHING_JOB].get("env"),
            workflow["jobs"][APPLYING_JOB].get("env"),
            "the two jobs carry different job-level environments, so the two "
            "workload plans are taken with different variables",
        )

    def test_the_two_jobs_resolve_the_backend_targets_identically(self):
        # TFSTATE_BUCKET and TFSTATE_LOCK_TABLE reach the workload plan as
        # `-var` values through $GITHUB_ENV, written by a separate step in
        # each job. That step is outside the byte-identical plan step, so it
        # needs its own comparison.
        workflow = _deploy_workflow()
        bodies = {}
        for job in (PUBLISHING_JOB, APPLYING_JOB):
            matches = [
                s
                for s in workflow["jobs"][job]["steps"]
                if s.get("name") == "Resolve Terraform backend targets"
            ]
            self.assertEqual(
                len(matches), 1, "%s must resolve the backend targets once" % job
            )
            bodies[job] = (matches[0].get("run"), matches[0].get("env"))
        self.assertEqual(
            bodies[PUBLISHING_JOB],
            bodies[APPLYING_JOB],
            "the two jobs resolve the Terraform backend differently, so the "
            "workload plan is taken against different state or with different "
            "tfstate_* variables",
        )

    def test_both_jobs_plan_the_workload_with_the_identical_step(self):
        # Two copies of a 90-line plan invocation is a drift hazard, and drift
        # here is not cosmetic: a variable passed in one job and not the other
        # makes every production deploy fail the fingerprint check, and a
        # variable changed in the applying job alone would mean the reviewer
        # approved a plan of something else. Byte-identical or the build fails.
        workflow = _deploy_workflow()
        steps = {}
        for job in (PUBLISHING_JOB, APPLYING_JOB):
            matches = [
                s
                for s in workflow["jobs"][job]["steps"]
                if s.get("name") == WORKLOAD_PLAN_STEP
            ]
            self.assertEqual(
                len(matches), 1, "%s must plan the workload exactly once" % job
            )
            steps[job] = matches[0]
        self.assertEqual(
            steps[PUBLISHING_JOB]["run"],
            steps[APPLYING_JOB]["run"],
            "the two workload plan bodies have drifted: the plan a reviewer "
            "approves and the plan that is applied would no longer be the same "
            "computation",
        )
        self.assertEqual(
            steps[PUBLISHING_JOB]["env"],
            steps[APPLYING_JOB]["env"],
            "the two workload plan steps are given different variables",
        )
        self.assertEqual(
            steps[PUBLISHING_JOB]["working-directory"],
            steps[APPLYING_JOB]["working-directory"],
        )

    def test_no_plan_file_leaves_the_runner(self):
        # Board AWS R-010. The binding is a digest precisely so that this stays
        # true: a workload plan holds every secret variable in plaintext.
        workflow = _deploy_workflow()
        for job_name, job in workflow["jobs"].items():
            for step in job.get("steps") or []:
                uses = step.get("uses") or ""
                if "actions/upload-artifact" not in uses:
                    continue
                path = str((step.get("with") or {}).get("path", ""))
                with self.subTest(job=job_name, path=path):
                    self.assertNotIn("tfplan", path)
                    self.assertNotIn(".tfplan", path)


class ApprovedPlanBindingBehaviourTests(_ShellStepTestCase):
    """The binding step's real shell, run against stubbed tools.

    Reading the step for the characters `exit 1` proves nothing about whether
    it exits. These run it.
    """

    def setUp(self):
        super().setUp()
        self.plan_path = self.bin / "plan.json"
        self.state_path = self.bin / "state.json"
        self.state_path.write_text(
            json.dumps({"lineage": "abc-123", "serial": 7}), encoding="utf-8"
        )
        # `terraform show -json tfplan` and `terraform state pull`, and nothing
        # else: an unexpected subcommand is an error, not a silent pass.
        self.stub(
            "terraform",
            'case "$1 $2" in\n'
            '  "show -json") cat "$TF_PLAN_JSON" ;;\n'
            '  "state pull") if [ -s "$TF_STATE_JSON" ]; then cat "$TF_STATE_JSON"; fi ;;\n'
            '  *) echo "unexpected terraform $*" >&2; exit 9 ;;\n'
            "esac\n",
        )
        # The real fingerprint script, under the interpreter running the tests.
        self.stub("python3", 'exec "%s" "$@"\n' % sys.executable.replace("\\", "/"))
        # `jq -r '.lineage // "none"'` over stdin, for a host without jq.
        jq_helper = self.bin / "jq_stub.py"
        jq_helper.write_text(
            "import json, re, sys\n"
            "filter_text = sys.argv[-1]\n"
            "raw = sys.stdin.read()\n"
            "if not raw.strip():\n"
            "    raise SystemExit(0)\n"
            "key = re.search(r'\\.(\\w+)', filter_text).group(1)\n"
            "value = json.loads(raw).get(key)\n"
            "if value is None:\n"
            "    fallback = re.search(r'//\\s*\"([^\"]*)\"', filter_text)\n"
            "    value = fallback.group(1) if fallback else ''\n"
            "print(value)\n",
            encoding="utf-8",
            newline="\n",
        )
        self.stub(
            "jq",
            'exec "%s" "%s" "$@"\n'
            % (sys.executable.replace("\\", "/"), str(jq_helper).replace("\\", "/")),
        )
        self.script = workflow_step("210-deploy.yml", APPLYING_JOB, BINDING_STEP)["run"]

    def write_plan(self, plan):
        self.plan_path.write_text(json.dumps(plan), encoding="utf-8", newline="\n")
        return _plan_fingerprint_module().fingerprint(
            plan, BINDING_NEUTRALISED.split(",")
        )

    def check(self, plan, **overrides):
        env = {
            "TF_PLAN_JSON": str(self.plan_path).replace("\\", "/"),
            "TF_STATE_JSON": str(self.state_path).replace("\\", "/"),
            "GITHUB_WORKSPACE": str(ROOT).replace("\\", "/"),
            "APPROVED_FINGERPRINT": self.write_plan(plan),
            "APPROVED_STATE_LINEAGE": "abc-123",
            "APPROVED_STATE_SERIAL": "7",
            "PLAN_NEUTRALISED_VARIABLES": BINDING_NEUTRALISED,
        }
        env.update(overrides)
        return self.run_script(self.script, env)

    def test_the_approved_plan_is_applied(self):
        plan = _plan_document([_resource("aws_ecs_service.api", ["update"])])
        result = self.check(plan)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("matches the approved plan", result.stdout)

    def test_a_plan_that_changed_after_approval_is_refused(self):
        approved = _plan_document([_resource("aws_ecs_service.api", ["update"])])
        fingerprint = _plan_fingerprint_module().fingerprint(
            approved, BINDING_NEUTRALISED.split(",")
        )
        # The plan on disk now destroys and recreates instead of updating.
        changed = _plan_document(
            [_resource("aws_ecs_service.api", ["delete", "create"])]
        )
        result = self.check(changed, APPROVED_FINGERPRINT=fingerprint)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("changed after it was approved", result.stdout)

    def test_a_value_only_change_is_refused_too(self):
        # The published table shows addresses and actions, so a reviewer could
        # not see this one. The digest covers the values, so the gate does.
        approved = _plan_document(
            [_resource("aws_ecs_service.api", ["update"], after={"desired_count": 2})]
        )
        fingerprint = _plan_fingerprint_module().fingerprint(
            approved, BINDING_NEUTRALISED.split(",")
        )
        changed = _plan_document(
            [_resource("aws_ecs_service.api", ["update"], after={"desired_count": 40})]
        )
        result = self.check(changed, APPROVED_FINGERPRINT=fingerprint)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("changed after it was approved", result.stdout)

    def test_an_empty_approved_fingerprint_is_refused(self):
        # What a dropped `needs:` or a renamed job output leaves behind.
        plan = _plan_document([_resource("aws_ecs_service.api", ["update"])])
        result = self.check(plan, APPROVED_FINGERPRINT="")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("nothing binds this apply", result.stdout)

    def test_a_drifted_neutralised_variable_list_is_refused(self):
        # The failure the structural guard cannot see at runtime: the applying
        # step folding out nothing, so its digest covers a variable the
        # approved one did not. It must refuse, not quietly pass.
        plan = _plan_document(
            [_resource("aws_ecs_service.api", ["update"])],
            variables={
                "region": {"value": "us-east-2"},
                "github_token": {"value": "synthetic-token-value-aaaaaaaaaaaa"},
            },
        )
        result = self.check(plan, PLAN_NEUTRALISED_VARIABLES="")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("changed after it was approved", result.stdout)

    def test_a_state_that_moved_after_approval_is_refused(self):
        plan = _plan_document([_resource("aws_ecs_service.api", ["update"])])
        result = self.check(plan, APPROVED_STATE_SERIAL="6")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("state moved after the plan was approved", result.stdout)

    def test_a_replaced_state_lineage_is_refused(self):
        plan = _plan_document([_resource("aws_ecs_service.api", ["update"])])
        result = self.check(plan, APPROVED_STATE_LINEAGE="something-else")
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn("state moved after the plan was approved", result.stdout)

    def test_a_greenfield_workload_with_no_state_still_agrees(self):
        self.state_path.write_text("", encoding="utf-8")
        plan = _plan_document([_resource("aws_ecs_service.api", ["create"])])
        result = self.check(plan, APPROVED_STATE_LINEAGE="none", APPROVED_STATE_SERIAL="none")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_terraform_show_that_fails_does_not_pass_the_gate(self):
        # `set -o pipefail` is the whole of this: without it a failed
        # `terraform show` feeds an empty document to the fingerprint script
        # and the comparison runs on nothing.
        plan = _plan_document([_resource("aws_ecs_service.api", ["update"])])
        result = self.check(
            plan, TF_PLAN_JSON=str(self.bin / "no-such-plan.json").replace("\\", "/")
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("matches the approved plan", result.stdout)


class PlanFingerprintTests(unittest.TestCase):
    """The digest an approval is bound to (scripts/ci/plan_fingerprint.py)."""

    def fingerprint(self, plan, names=()):
        return _plan_fingerprint_module().fingerprint(plan, names)

    def test_the_same_plan_fingerprints_the_same_way(self):
        plan = _plan_document([_resource("aws_ecs_service.api", ["update"])])
        self.assertEqual(self.fingerprint(plan), self.fingerprint(_plan_document(
            [_resource("aws_ecs_service.api", ["update"])]
        )))

    def test_the_order_terraform_walked_the_graph_in_does_not_matter(self):
        a = _resource("aws_ecs_service.api", ["update"])
        b = _resource("aws_ecs_service.web", ["update"])
        self.assertEqual(
            self.fingerprint(_plan_document([a, b])),
            self.fingerprint(_plan_document([b, a])),
        )

    def test_a_different_action_changes_the_fingerprint(self):
        self.assertNotEqual(
            self.fingerprint(_plan_document([_resource("x.y", ["update"])])),
            self.fingerprint(_plan_document([_resource("x.y", ["delete", "create"])])),
        )

    def test_a_different_value_changes_the_fingerprint(self):
        self.assertNotEqual(
            self.fingerprint(_plan_document([_resource("x.y", ["update"], after={"n": 1})])),
            self.fingerprint(_plan_document([_resource("x.y", ["update"], after={"n": 2})])),
        )

    def test_a_different_variable_changes_the_fingerprint(self):
        base = _plan_document([_resource("x.y", ["update"])])
        other = _plan_document(
            [_resource("x.y", ["update"])], variables={"region": {"value": "eu-west-1"}}
        )
        self.assertNotEqual(self.fingerprint(base), self.fingerprint(other))

    def test_an_extra_resource_changes_the_fingerprint(self):
        self.assertNotEqual(
            self.fingerprint(_plan_document([_resource("x.y", ["update"])])),
            self.fingerprint(
                _plan_document(
                    [_resource("x.y", ["update"]), _resource("x.z", ["create"])]
                )
            ),
        )

    def test_a_no_op_entry_is_ignored(self):
        # Hashing no-ops would hash the prior state of every unchanged
        # resource, so unrelated drift would break a gate it must not break.
        with_noop = _plan_document(
            [_resource("x.y", ["update"]), _resource("x.idle", ["no-op"])]
        )
        without = _plan_document([_resource("x.y", ["update"])])
        self.assertEqual(self.fingerprint(with_noop), self.fingerprint(without))

    def test_a_resource_that_stops_being_a_no_op_is_not_ignored(self):
        before = _plan_document([_resource("x.idle", ["no-op"])])
        after = _plan_document([_resource("x.idle", ["update"])])
        self.assertNotEqual(self.fingerprint(before), self.fingerprint(after))

    def test_an_output_change_is_part_of_the_fingerprint(self):
        base = _plan_document([_resource("x.y", ["update"])])
        with_output = _plan_document(
            [_resource("x.y", ["update"])],
            outputs={"url": {"actions": ["update"], "before": "a", "after": "b"}},
        )
        self.assertNotEqual(self.fingerprint(base), self.fingerprint(with_output))

    def run_script(self, text, env=None):
        return subprocess.run(
            [sys.executable, str(ROOT / FINGERPRINT_SCRIPT)],
            input=text,
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, **(env or {})},
        )

    def test_stdout_carries_the_fingerprint_and_nothing_else(self):
        plan = _plan_document([_resource("x.y", ["update"])])
        result = self.run_script(json.dumps(plan))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), self.fingerprint(plan))
        self.assertEqual(len(result.stdout.strip().splitlines()), 1)

    def test_a_document_that_is_not_a_plan_is_refused(self):
        # Each of these would otherwise produce a stable fingerprint of
        # nothing, and two such fingerprints would match each other.
        state_document = {
            "format_version": "1.0",
            "terraform_version": "1.9.8",
            "values": {"root_module": {}},
        }
        for label, text in (
            ("empty object", "{}"),
            ("array", "[]"),
            ("scalar", "null"),
            ("not json", "terraform: command not found"),
            ("empty", ""),
            ("a state document", json.dumps(state_document)),
        ):
            with self.subTest(input=label):
                result = self.run_script(text)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertEqual(result.stdout.strip(), "")

    def test_the_published_summary_carries_no_values(self):
        # Board AWS R-010 in one assertion: the table a reviewer reads must
        # name addresses and actions, never what anything changes to.
        # A canary, not a credential: the point is only that whatever a plan
        # carries as a value is absent from what the job publishes. Spelled so
        # it is not itself a detect-secrets finding.
        canary = "CANARY-THIS-STRING-MUST-NOT-BE-PUBLISHED"
        plan = _plan_document(
            [_resource("aws_secretsmanager_secret_version.db", ["update"],
                       after={"secret_string": canary})],
            variables={"db_admin_password": {"value": canary}},
        )
        directory = Path(tempfile.mkdtemp(prefix="cna-plan-fp-"))
        self.addCleanup(shutil.rmtree, directory, True)
        summary = directory / "summary.md"
        summary.write_text("", encoding="utf-8")
        result = self.run_script(
            json.dumps(plan),
            env={
                "GITHUB_STEP_SUMMARY": str(summary),
                "PLAN_LABEL": "prod/workload",
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        published = summary.read_text(encoding="utf-8")
        self.assertNotIn(canary, published)
        self.assertNotIn(canary, result.stdout)
        self.assertNotIn(canary, result.stderr)
        self.assertIn("aws_secretsmanager_secret_version.db", published)
        self.assertIn("update", published)
        self.assertIn(self.fingerprint(plan), published)


class NeutralisedPlanVariableTests(unittest.TestCase):
    """Folding out the inputs the two jobs cannot agree on (AWS #169).

    PR #166 hashed `plan["variables"]` wholesale. `terraform show -json`
    records a `sensitive = true` root variable's value verbatim there, and
    `github_token` is minted per job, so `ACTUAL` could never equal
    `APPROVED_FINGERPRINT` and every production deploy failed the gate closed.
    These tests prove both halves: the per-job token no longer moves the
    digest, and a real change still does.
    """

    #: Obviously synthetic. A GitHub App installation token is `ghs_` plus a
    #: random tail; nothing here is or resembles a credential.
    TOKEN_A = "synthetic-token-value-aaaaaaaaaaaaaaaa"
    TOKEN_B = "synthetic-token-value-bbbbbbbbbbbbbbbb"

    def fingerprint(self, plan, names=()):
        return _plan_fingerprint_module().fingerprint(plan, names)

    def _token_plan(self, token, desired_count=2):
        return _plan_document(
            [
                _resource(
                    "aws_ecs_service.api",
                    ["update"],
                    after={"desired_count": desired_count},
                )
            ],
            variables={
                "region": {"value": "us-east-2"},
                "github_token": {"value": token},
            },
        )

    def test_two_jobs_with_different_tokens_fingerprint_the_same_plan_alike(self):
        names = BINDING_NEUTRALISED.split(",")
        a = self._token_plan(self.TOKEN_A)
        b = self._token_plan(self.TOKEN_B)
        # The defect, reproduced: without folding, the two differ.
        self.assertNotEqual(
            self.fingerprint(a),
            self.fingerprint(b),
            "this is the AWS #169 defect; if these agree the test proves nothing",
        )
        self.assertEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_a_real_change_still_breaks_the_gate(self):
        # A gate that passes everything is worse than the bug it replaced.
        names = BINDING_NEUTRALISED.split(",")
        a = self._token_plan(self.TOKEN_A, desired_count=2)
        b = self._token_plan(self.TOKEN_B, desired_count=40)
        self.assertNotEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_a_different_action_still_breaks_the_gate(self):
        names = BINDING_NEUTRALISED.split(",")
        a = _plan_document(
            [_resource("aws_ecs_service.api", ["update"])],
            variables={"github_token": {"value": self.TOKEN_A}},
        )
        b = _plan_document(
            [_resource("aws_ecs_service.api", ["delete", "create"])],
            variables={"github_token": {"value": self.TOKEN_B}},
        )
        self.assertNotEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_another_variable_still_breaks_the_gate(self):
        names = BINDING_NEUTRALISED.split(",")
        a = self._token_plan(self.TOKEN_A)
        b = self._token_plan(self.TOKEN_B)
        b["variables"]["region"] = {"value": "eu-west-1"}
        self.assertNotEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_the_token_is_folded_out_wherever_it_appears(self):
        # It reaches no resource attribute today, but if a `github_*` resource
        # is ever added the substring substitution is what keeps the gate
        # working rather than silently failing every deploy again.
        names = BINDING_NEUTRALISED.split(",")
        a = self._token_plan(self.TOKEN_A)
        b = self._token_plan(self.TOKEN_B)
        a["resource_changes"][0]["change"]["after"]["note"] = "auth " + self.TOKEN_A
        b["resource_changes"][0]["change"]["after"]["note"] = "auth " + self.TOKEN_B
        self.assertEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_an_empty_list_folds_out_nothing(self):
        # Belt and braces for the structural guard: an emptied
        # PLAN_NEUTRALISED_VARIABLES must restore the broken behaviour rather
        # than keep working by accident.
        a = self._token_plan(self.TOKEN_A)
        b = self._token_plan(self.TOKEN_B)
        self.assertNotEqual(self.fingerprint(a, []), self.fingerprint(b, []))

    def test_a_short_value_is_never_substituted_across_the_document(self):
        # A one-character value replaced everywhere would erase unrelated
        # material from the digest and quietly destroy the binding.
        names = ["tiny"]
        a = _plan_document(
            [_resource("x.y", ["update"], after={"name": "a-b-c"})],
            variables={"tiny": {"value": "b"}},
        )
        b = _plan_document(
            [_resource("x.y", ["update"], after={"name": "a-Z-c"})],
            variables={"tiny": {"value": "b"}},
        )
        self.assertNotEqual(self.fingerprint(a, names), self.fingerprint(b, names))

    def test_a_variable_named_for_folding_is_folded_even_when_absent(self):
        # A plan that gained the variable and one that never had it must not
        # agree by accident.
        names = BINDING_NEUTRALISED.split(",")
        absent = _plan_document(
            [_resource("x.y", ["update"])], variables={"region": {"value": "us-east-2"}}
        )
        present = _plan_document(
            [_resource("x.y", ["update"])],
            variables={
                "region": {"value": "us-east-2"},
                "github_token": {"value": self.TOKEN_A},
            },
        )
        self.assertEqual(self.fingerprint(absent, names), self.fingerprint(present, names))

    def test_a_plan_carrying_the_sentinel_itself_is_refused(self):
        # The token is an unescaped string. A planned attribute whose value is
        # literally the token would fingerprint the same as one carrying the
        # real token -- two different plans, one digest, a way past the gate.
        names = BINDING_NEUTRALISED.split(",")
        module = _plan_fingerprint_module()
        plan = self._token_plan(self.TOKEN_A)
        plan["resource_changes"][0]["change"]["after"]["note"] = (
            "<neutralised:github_token>"
        )
        with self.assertRaises(module.SentinelCollision):
            self.fingerprint(plan, names)

    def test_the_sentinel_refusal_reaches_the_command_line(self):
        plan = self._token_plan(self.TOKEN_A)
        plan["resource_changes"][0]["change"]["after"]["note"] = (
            "<neutralised:github_token>"
        )
        result = subprocess.run(
            [sys.executable, str(ROOT / FINGERPRINT_SCRIPT)],
            input=json.dumps(plan),
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "PLAN_NEUTRALISED_VARIABLES": BINDING_NEUTRALISED},
        )
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertEqual(result.stdout.strip(), "")
        self.assertTrue(
            result.stderr.startswith("::error::"),
            "the refusal must reach the runner as an ::error:: annotation, "
            "not only as a traceback: %s" % result.stderr,
        )
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("fingerprint alike", result.stderr)

    def test_the_sentinel_guard_fails_when_the_handler_is_removed(self):
        """The guard must go red when `main()` stops handling SentinelCollision.

        An uncaught `SentinelCollision` also exits 1 with empty stdout, and
        its traceback contains the same words `fingerprint alike`, so the
        command-line test passed vacuously until it asserted the `::error::`
        annotation prefix and the absence of a traceback. Each copy below
        breaks one thing in the tree and runs that single guard test against
        it: the unmutated control proves the sandbox is sound, and the copy
        without the `except SentinelCollision` handler proves the guard sees
        the difference.
        """
        test = (
            "NeutralisedPlanVariableTests."
            "test_the_sentinel_refusal_reaches_the_command_line"
        )
        ignore = shutil.ignore_patterns(
            ".terraform", "worktrees", "__pycache__", ".git"
        )

        def copy_tree(destination):
            for relative in (".github", "infra", "scripts"):
                shutil.copytree(
                    ROOT / relative, destination / relative, ignore=ignore
                )
            for path in ROOT.iterdir():
                if path.is_file():
                    shutil.copy2(path, destination / path.name)
            return destination

        def run_guard(base):
            return subprocess.run(
                [
                    sys.executable,
                    str(Path("scripts/ci/test_workflow_regressions.py")),
                    test,
                ],
                cwd=base,
                capture_output=True,
                text=True,
                timeout=120,
            )

        control = copy_tree(
            Path(tempfile.mkdtemp(prefix="cna-sentinel-control-"))
        )
        self.addCleanup(shutil.rmtree, control, True)
        result = run_guard(control)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        mutated = copy_tree(
            Path(tempfile.mkdtemp(prefix="cna-sentinel-mutated-"))
        )
        self.addCleanup(shutil.rmtree, mutated, True)
        script = mutated / FINGERPRINT_SCRIPT
        source = script.read_text(encoding="utf-8")
        handler = (
            "    try:\n"
            "        digest = fingerprint(plan, names)\n"
            "    except SentinelCollision as error:\n"
            "        print(\n"
            '            f"::error::{label}: {error}. Refusing rather than publishing a "\n'
            '            "digest that two different plans could share.",\n'
            "            file=sys.stderr,\n"
            "        )\n"
            "        return 1\n"
        )
        self.assertEqual(
            source.count(handler),
            1,
            "mutation anchor missing in %s" % FINGERPRINT_SCRIPT,
        )
        script.write_text(
            source.replace(handler, "    digest = fingerprint(plan, names)\n"),
            encoding="utf-8",
        )
        result = run_guard(mutated)
        self.assertNotEqual(
            result.returncode,
            0,
            "the sentinel refusal guard passed with the handler removed: "
            + result.stdout
            + result.stderr,
        )

    def test_the_summary_names_the_variables_it_did_not_cover(self):
        # A reviewer is entitled to know which inputs the digest leaves out.
        plan = self._token_plan(self.TOKEN_A)
        directory = Path(tempfile.mkdtemp(prefix="cna-plan-fp-"))
        self.addCleanup(shutil.rmtree, directory, True)
        summary = directory / "summary.md"
        summary.write_text("", encoding="utf-8", newline="\n")
        result = subprocess.run(
            [sys.executable, str(ROOT / FINGERPRINT_SCRIPT)],
            input=json.dumps(plan),
            capture_output=True,
            text=True,
            timeout=60,
            env={
                **os.environ,
                "GITHUB_STEP_SUMMARY": str(summary),
                "PLAN_LABEL": "prod/workload",
                "PLAN_NEUTRALISED_VARIABLES": BINDING_NEUTRALISED,
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        published = summary.read_text(encoding="utf-8")
        self.assertIn("github_token", published)
        self.assertNotIn(self.TOKEN_A, published)
        self.assertEqual(
            result.stdout.strip(),
            self.fingerprint(plan, BINDING_NEUTRALISED.split(",")),
        )


#: AWS #171 / AZURE #132. The approval-gate digest algorithm is duplicated in
#: the Azure appliance, and the two copies are not whole-file identical (each
#: docstring argues from its own inputs), so `sibling_shared_files.py` cannot
#: hold the script. What both copies must agree on is behaviour, so the guard
#: pins behaviour: a corpus of plans and the digest each must produce. The
#: corpus itself IS whole-file identical in both repositories, so it is a row
#: in `sibling_shared_files.py`: editing one side's vectors is a red check.
FINGERPRINT_VECTORS = Path(__file__).resolve().parent / "plan_fingerprint_vectors.json"
#: The revisions whose two copies were both run over the current corpus and
#: agreed. Provenance for a reviewer, not something this test can re-check
#: offline. The first twenty vectors also agreed at Azure 3441e7e / AWS 56a4f8f.
FINGERPRINT_VECTORS_AGREED_AT = {
    "Work-Cloud_Network_Azure_Appliance": "cb4948d",
    "Work-Cloud_Network_AWS_Appliance": "edf3a05",
}
FINGERPRINT_SENTINEL = "raises:SentinelCollision"

#: (description, source text, replacement). Each is a real way the algorithm
#: could drift, and the corpus must notice every one of them; otherwise it is a
#: corpus that agrees with anything. Each `source text` must occur exactly once
#: in plan_fingerprint.py, so an edit there that moves one fails loudly here.
FINGERPRINT_MUTATIONS = (
    ("substring threshold raised", "\nMIN_NEUTRALISED_LENGTH = 7\n", "\nMIN_NEUTRALISED_LENGTH = 8\n"),
    ("substring threshold lowered", "\nMIN_NEUTRALISED_LENGTH = 7\n", "\nMIN_NEUTRALISED_LENGTH = 6\n"),
    ("token format changed", 'return f"<neutralised:{name}>"', 'return f"<folded:{name}>"'),
    (
        "deposed value no longer hashed",
        "record = {field: entry.get(field) for field in RESOURCE_FIELDS}",
        'record = {field: None if field == "deposed" else entry.get(field)'
        " for field in RESOURCE_FIELDS}",
    ),
    ("import target no longer hashed", '    "importing",\n', ""),
    # This copy spells the no-op test as `_is_noop(change)` where the Azure
    # copy inlines it; the mutation is the same, only its anchor differs.
    (
        "no-op resources hashed",
        "if _is_noop(change):\n            continue",
        "pass",
    ),
    (
        "no-op outputs hashed",
        "if not _is_noop(change)",
        "",
    ),
    (
        "replacement order ignored",
        "replacements.sort(key=lambda pair: len(pair[0]), reverse=True)",
        "replacements.sort(key=lambda pair: len(pair[0]))",
    ),
    (
        "mapping keys rewritten",
        "return {key: _substitute(item, replacements) for key, item in node.items()}",
        "return {_substitute(key, replacements): _substitute(item, replacements)"
        " for key, item in node.items()}",
    ),
    (
        "sentinel keys not checked",
        "_contains_token(key, tokens) or _contains_token(item, tokens)",
        "_contains_token(item, tokens)",
    ),
    (
        "sentinel refusal removed",
        "    if _contains_token(change_set, tokens):\n        raise",
        "    if False:\n        raise",
    ),
    ("non-ASCII escaped", "ensure_ascii=False", "ensure_ascii=True"),
    ("variables not hashed", '"variables": plan.get("variables") or {},', '"variables": {},'),
    ("graph order hashed", "resources.sort(key=", "sorted(resources, key="),
    (
        "deposed no longer orders a replace",
        'resources.sort(key=lambda record: (str(record["address"]), str(record["deposed"])))',
        'resources.sort(key=lambda record: str(record["address"]))',
    ),
    (
        "only the first folded name is checked for a sentinel",
        "tokens = [_token(name) for name in names]",
        "tokens = [_token(name) for name in names[:1]]",
    ),
)


def _fingerprint_vectors():
    return json.loads(FINGERPRINT_VECTORS.read_text(encoding="utf-8"))["vectors"]


def _fingerprint_outcome(module, vector, any_error=False):
    try:
        return module.fingerprint(vector["plan"], vector["names"]).replace("-", "")
    except module.SentinelCollision:
        return FINGERPRINT_SENTINEL
    except Exception as error:
        # Only a mutant may crash: a crash is a different outcome, so drift.
        if not any_error:
            raise
        return "raises:%s" % type(error).__name__


class PlanFingerprintVectorTests(unittest.TestCase):
    """The approval-gate digest still computes the agreed values (AWS #171).

    Proves: this repository's `plan_fingerprint.fingerprint` produces, for
    every plan in `plan_fingerprint_vectors.json`, the digest both appliances'
    copies produced when the corpus was recorded -- and that the corpus is
    sharp enough to notice each drift in `FINGERPRINT_MUTATIONS`.

    Does NOT prove: that the Azure copy still agrees today (nothing offline can
    read it; that copy carries the same file and test), agreement on plans
    outside the corpus, or anything about `main()`, the summary table or the
    docstrings, which differ between the appliances by design.
    """

    def test_every_vector_produces_its_recorded_outcome(self):
        module = _plan_fingerprint_module()
        for vector in _fingerprint_vectors():
            with self.subTest(vector=vector["id"]):
                self.assertEqual(
                    _fingerprint_outcome(module, vector),
                    vector["expect"].replace("-", ""),
                    "the approval-gate digest changed for %r. That is a change "
                    "to an algorithm the Azure appliance duplicates: change both "
                    "copies and both vector files together, never re-record "
                    "one side (AWS #171)." % vector["id"],
                )

    def test_the_corpus_states_its_equivalences_and_nothing_else_collides(self):
        vectors = {vector["id"]: vector for vector in _fingerprint_vectors()}
        self.assertEqual(len(vectors), len(_fingerprint_vectors()), "duplicate vector id")
        outcomes = {}
        for vector_id, vector in vectors.items():
            # Compared without dashes: the grouping is presentation, so two
            # records of one digest grouped differently are still one digest.
            expect = vector["expect"].replace("-", "")
            if "same_as" in vector:
                self.assertEqual(expect, vectors[vector["same_as"]]["expect"].replace("-", ""))
            elif expect != FINGERPRINT_SENTINEL:
                self.assertNotIn(expect, outcomes, (vector_id, outcomes))
                outcomes[expect] = vector_id
        self.assertTrue(any(v["expect"] == FINGERPRINT_SENTINEL for v in vectors.values()))
        self.assertTrue(any(v["names"] for v in vectors.values()))

    def test_the_corpus_notices_every_listed_drift(self):
        source = (ROOT / FINGERPRINT_SCRIPT).read_text(encoding="utf-8")
        source = source.replace("\r\n", "\n")
        vectors = _fingerprint_vectors()
        with tempfile.TemporaryDirectory() as scratch:
            for index, (label, original, replacement) in enumerate(FINGERPRINT_MUTATIONS):
                with self.subTest(mutation=label):
                    self.assertEqual(source.count(original), 1, original)
                    mutant = Path(scratch) / ("plan_fingerprint_mutant_%d.py" % index)
                    mutant.write_text(source.replace(original, replacement), encoding="utf-8")
                    spec = importlib.util.spec_from_file_location(mutant.stem, mutant)
                    module = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(module)
                    caught = {}
                    for vector in vectors:
                        outcome = _fingerprint_outcome(module, vector, any_error=True)
                        if outcome != vector["expect"].replace("-", ""):
                            caught[vector["id"]] = outcome
                    self.assertTrue(caught, "no vector notices: %s" % label)
                    # A mutant that only crashes proves the crash, not the corpus.
                    self.assertTrue(
                        any(
                            outcome.startswith("sha256:") or outcome == FINGERPRINT_SENTINEL
                            for outcome in caught.values()
                        ),
                        "%s is noticed only by crashing: %s" % (label, caught),
                    )


class FastRedeployFollowUpNoticeTests(_ShellStepTestCase):
    """AWS #200, mirroring Azure #139 (Azure decisions #37/#40).

    220 bypasses Terraform and `.deployment-catalog/`, so every run that got
    past dispatch must tell the dispatcher they own a follow-up 210 with the
    intended digests -- including a run whose health check failed AFTER the
    image swap, which is exactly when the live tier and Terraform disagree.
    """

    FILE = "220-fast-redeploy.yml"
    STEP = "Follow-up 210 release required"
    API = pinned("api", "a")
    WEB = pinned("web", "b")

    def step(self):
        return workflow_step(self.FILE, "refresh", self.STEP)

    def notice(self, api="", web="", cluster="cna-dev-use1-cluster"):
        summary = self.bin / "summary.md"
        summary.write_text("", encoding="utf-8", newline="\n")
        result = self.run_script(
            self.step()["run"],
            {
                "ENVIRONMENT": "dev",
                "GITHUB_ACTOR": "synthetic-operator",
                "GITHUB_STEP_SUMMARY": str(summary),
                "INPUT_API_IMAGE": api,
                "INPUT_WEB_IMAGE": web,
                "CLUSTER": cluster,
                "API_SERVICE": "cna-dev-use1-api",
                "WEB_SERVICE": "cna-dev-use1-web",
            },
        )
        return result, summary.read_text(encoding="utf-8")

    def test_the_notice_is_the_last_step_and_survives_failure(self):
        self.assertEqual(job_step_names(self.FILE, "refresh")[-1], self.STEP)
        step = self.step()
        self.assertEqual(step.get("if"), "${{ !cancelled() }}")
        self.assertNotIn("${{", step["run"])
        self.assertEqual(
            step["env"],
            {
                "INPUT_API_IMAGE": "${{ inputs.api_image }}",
                "INPUT_WEB_IMAGE": "${{ inputs.web_image }}",
                "CLUSTER": "${{ steps.names.outputs.cluster || '<cluster>' }}",
                "API_SERVICE": "${{ steps.names.outputs.api_service || '<prefix>-api' }}",
                "WEB_SERVICE": "${{ steps.names.outputs.web_service || '<prefix>-web' }}",
            },
        )

    def test_a_failed_health_check_after_the_swap_still_reaches_the_notice(self):
        # GitHub skips a step whose `if` is absent or success-only once an
        # earlier step failed. The health step runs after both swaps; model
        # its failure and check which later steps would still run.
        names = job_step_names(self.FILE, "refresh")
        steps = yaml.safe_load((WORKFLOWS / self.FILE).read_text(encoding="utf-8"))["jobs"]["refresh"]["steps"]
        failed_at = names.index("Verify cna-web health after update")
        self.assertLess(names.index("Update cna-web image"), failed_at)
        survivors = [
            s.get("name")
            for s in steps[failed_at + 1 :]
            if any(word in str(s.get("if", "")) for word in ("always()", "!cancelled()", "failure()"))
        ]
        self.assertEqual(survivors, [self.STEP])
        result, summary = self.notice(web=self.WEB)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("::warning::Emergency image swap requested", result.stdout)
        self.assertIn("synthetic-operator owns the follow-up 210-deploy with the intended digests", result.stdout)
        self.assertIn(self.WEB, summary)
        self.assertIn("| api | `unchanged` |", summary)

    def test_a_failure_before_any_update_is_not_reported_as_a_swap(self):
        # A run can fail in validation, before either service changed; the
        # notice must not claim a swap and must send the owner to the live
        # task definitions before they keep or roll back anything.
        result, summary = self.notice(api=self.API, web=self.WEB)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("check the images in the RUNNING tasks first", result.stdout)
        self.assertIn("| Image | Requested by this run |", summary)
        self.assertNotIn("Swapped by this run", summary)
        self.assertIn("for SVC in cna-dev-use1-api cna-dev-use1-web; do", summary)
        # The desired revision is not what runs: a stalled rollout never starts it.
        self.assertNotIn("describe-services", summary)
        self.assertNotIn("describe-task-definition", summary)

    def run_live_check(self, tasks, containers, status=("0", "0"), cluster="cna-dev-use1-cluster"):
        """Run the summary's live-image script against a stub `aws`.

        `status` is the (list-tasks, describe-tasks) exit code for both services.
        """
        _, summary = self.notice(api=self.API, web=self.WEB, cluster=cluster)
        script = summary.split("```bash\n", 1)[1].split("```", 1)[0]
        self.assertIn("--desired-status RUNNING", script)
        self.assertIn(
            "tasks[?lastStatus=='RUNNING'].containers[] | [?name=='cna-api' || name=='cna-web'].[name, image]",
            script,
        )
        self.stub(
            "aws",
            'printf "%s\\n" "$*" >> "$MOCK_AWS_ARGV"\n'
            'svc=api; [[ "$*" == *"use1-web "* || "$*" == *task/web-* ]] && svc=web\n'
            'case "$1 $2" in\n'
            '  "ecs list-tasks") v="MOCK_TASKS_$svc"; printf "%s\\n" "${!v}"; exit "$MOCK_LIST_STATUS" ;;\n'
            '  "ecs describe-tasks") v="MOCK_CONTAINERS_$svc"; printf "%b\\n" "${!v}"; exit "$MOCK_DESCRIBE_STATUS" ;;\n'
            "  *) exit 64 ;;\n"
            "esac\n",
        )
        argv = self.bin / "aws-argv"
        argv.write_text("", encoding="utf-8", newline="\n")
        env = {"MOCK_TASKS_api": tasks[0], "MOCK_TASKS_web": tasks[1]}
        env.update({"MOCK_CONTAINERS_api": containers[0], "MOCK_CONTAINERS_web": containers[1]})
        env.update({"MOCK_LIST_STATUS": status[0], "MOCK_DESCRIBE_STATUS": status[1], "MOCK_AWS_ARGV": str(argv)})
        result = self.run_script(script, env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.live_argv = argv.read_text(encoding="utf-8")
        return [line.split() for line in result.stdout.splitlines() if line.strip()]

    def test_the_live_check_reads_running_tasks_and_shows_mixed_or_empty_services(self):
        old = "cna-api\\tdocker.io/ns/cna:api-sha-1111111@sha256:aaa"
        new = "cna-api\\tdocker.io/ns/cna:api-sha-2222222@sha256:bbb"
        rows = self.run_live_check(
            ("task/api-1 task/api-2 task/api-3", "None"),
            (f"{old}\\n{old}\\n{new}", ""),
        )
        # Mixed: two distinct api images, counted; web has nothing running.
        self.assertIn(["2", "cna-api", "docker.io/ns/cna:api-sha-1111111@sha256:aaa"], rows)
        self.assertIn(["1", "cna-api", "docker.io/ns/cna:api-sha-2222222@sha256:bbb"], rows)
        self.assertIn(["cna-dev-use1-web:", "no", "RUNNING", "tasks"], rows)
        _, summary = self.notice(api=self.API, web=self.WEB)
        self.assertIn("**More than one line** means a mixed or stalled rollout", summary)
        self.assertIn("**no RUNNING tasks** means nothing is serving", summary)

    def test_the_live_check_reports_a_settled_service_once(self):
        web = "cna-web\\tdocker.io/ns/cna:web-sha-3333333@sha256:ccc"
        api = "cna-api\\tdocker.io/ns/cna:api-sha-3333333@sha256:ddd"
        rows = self.run_live_check(("task/api-1", "task/web-1 task/web-2"), (api, f"{web}\\n{web}"))
        self.assertEqual(
            rows,
            [
                ["1", "cna-api", "docker.io/ns/cna:api-sha-3333333@sha256:ddd"],
                ["2", "cna-web", "docker.io/ns/cna:web-sha-3333333@sha256:ccc"],
            ],
        )

    def test_the_live_check_tells_failures_and_pending_tasks_from_an_empty_service(self):
        # A failed call or tasks still starting say nothing about the image,
        # and must never read as "no RUNNING tasks".
        listed = ("task/api-1", "task/web-1")
        for status, containers, expected in (
            (("1", "0"), ("", ""), "list-tasks FAILED"),
            (("0", "1"), ("", ""), "describe-tasks FAILED"),
            (("0", "0"), ("", "None"), "none is RUNNING yet"),
        ):
            with self.subTest(expected=expected):
                rows = self.run_live_check(listed, containers, status=status)
                lines = [" ".join(row) for row in rows]
                self.assertEqual(len(lines), 2, lines)
                for line in lines:
                    self.assertIn(expected, line)
                    self.assertNotIn("no RUNNING tasks", line)
        _, summary = self.notice(api=self.API, web=self.WEB)
        self.assertIn("A **FAILED** line means the check itself did not work", summary)

    def test_a_hostile_cluster_override_stays_one_argument(self):
        # `cluster` is a free-text dispatch input pasted into the owner's shell.
        hostile = "x'; touch PWNED; echo '$(touch PWNED2)`touch PWNED3`"
        self.run_live_check(("", ""), ("", ""), cluster=hostile)
        for marker in ("PWNED", "PWNED2", "PWNED3"):
            self.assertFalse((self.bin / marker).exists())
        first = self.live_argv.splitlines()[0]
        self.assertEqual(first.split(" --cluster ", 1)[1].split(" --service-name ", 1)[0], hostile)

    def test_the_owner_is_told_to_use_the_full_pinned_image_reference(self):
        _, summary = self.notice(web=self.WEB)
        self.assertIn("the full pinned reference", summary)
        self.assertIn("never a bare `sha256:` digest", summary)
        script = summary.split("```bash\n", 1)[1].split("```", 1)[0]
        self.assertNotIn("imageDigest", script)

    def test_the_summary_names_both_digests_and_the_release(self):
        result, summary = self.notice(api=self.API, web=self.WEB)
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in ("### Follow-up required", "`210-deploy`", "@synthetic-operator", self.API, self.WEB):
            self.assertIn(expected, summary)

    def test_the_notice_says_how_to_build_a_complete_210(self):
        # 210 takes api, web AND migrator plus ai_mode; a notice that names
        # only the swapped image invites a mixed build or a flipped ai_mode.
        result, summary = self.notice(web=self.WEB)
        self.assertEqual(result.returncode, 0, result.stderr)
        for expected in (
            "**Keep what is live:**",
            "**Roll it back:**",
            "| migrator | unchanged (220 never swaps it) |",
            "**all three** digests",
            # 210 refuses a migrator from another build than the web image.
            "same build as the intended web image",
            "The api digest is chosen on its own.",
            "`.deployment-catalog/latest-build.json`",
            "`ai_mode` to the value recorded in the release catalog",
        ):
            self.assertIn(expected, summary)
        self.assertNotIn("matches the api", summary)
        self.assertIn("the migrator from the same build as the intended web image", result.stdout)
        self.assertIn("ai_mode recorded in the release catalog", result.stdout)


class TeardownRecoverabilityTests(_ShellStepTestCase):
    """AWS #200, the AWS half of Azure #139 / #162.

    Teardown refuses a deletion-protected database instead of lifting the
    protection, refuses a state bucket that could not keep cleared state,
    clears only the current state object (prior versions stay recoverable),
    purges scheduled secrets only in dev, and never purges the state backend
    under the deploy role: that is handed to the owner.
    """

    FILE = "330-teardown.yml"
    REFUSE = "Refuse a deletion-protected database"
    BUCKET_GUARD = "Refuse an unrecoverable state bucket"
    BACKEND = "Delete Terraform state backend resources"

    def jobs(self):
        return yaml.safe_load((WORKFLOWS / self.FILE).read_text(encoding="utf-8"))["jobs"]

    def all_run_text(self):
        return "\n".join(
            s.get("run", "") for job in self.jobs().values() for s in job.get("steps", [])
        )

    def _aws_stub(self, cases):
        """Stub `aws` dispatching on its first two words; record every call."""
        body = 'printf "%s\\n" "$*" >> "$MOCK_AWS_ARGV"\ncase "$1 $2" in\n'
        for words, (out_var, status_var) in cases.items():
            body += f'  "{words}") printf "%s\\n" "${out_var}"; exit "${status_var}" ;;\n'
        body += "  *) exit 64 ;;\nesac\n"
        self.stub("aws", body)
        argv = self.bin / "aws-argv"
        argv.write_text("", encoding="utf-8", newline="\n")
        return argv

    def refuse(self, describe_output, describe_status):
        argv = self._aws_stub({"rds describe-db-instances": ("MOCK_OUT", "MOCK_STATUS")})
        step = workflow_step(self.FILE, "terraform-destroy", self.REFUSE)
        self.assertNotIn("${{", step["run"])
        result = self.run_script(
            step["run"],
            {
                "ENVIRONMENT": "dev",
                "MOCK_OUT": describe_output,
                "MOCK_STATUS": str(describe_status),
                "MOCK_AWS_ARGV": str(argv),
            },
        )
        calls = [line for line in argv.read_text(encoding="utf-8").splitlines() if line]
        self.assertTrue(all(c.startswith("rds describe-db-instances") for c in calls), calls)
        return result, calls

    def bucket_guard(self, versioning, lifecycle="0", lifecycle_status=0, bucket="cna-tfstate-synthetic"):
        argv = self._aws_stub(
            {
                "s3api get-bucket-versioning": ("MOCK_VERSIONING", "MOCK_ZERO"),
                "s3api get-bucket-lifecycle-configuration": ("MOCK_LIFECYCLE", "MOCK_LC_STATUS"),
            }
        )
        step = workflow_step(self.FILE, "terraform-destroy", self.BUCKET_GUARD)
        self.assertNotIn("${{", step["run"])
        result = self.run_script(
            step["run"],
            {
                "TFSTATE_BUCKET": bucket,
                "NAME_PREFIX": "cna-dev-use1",
                "MOCK_VERSIONING": versioning,
                "MOCK_ZERO": "0",
                "MOCK_LIFECYCLE": lifecycle,
                "MOCK_LC_STATUS": str(lifecycle_status),
                "MOCK_AWS_ARGV": str(argv),
            },
        )
        calls = [line for line in argv.read_text(encoding="utf-8").splitlines() if line]
        self.assertTrue(all(c.startswith("s3api get-bucket-") for c in calls), calls)
        return result

    def test_protection_is_never_lifted_by_the_workflow(self):
        for line in self.all_run_text().splitlines():
            self.assertFalse(
                line.strip().startswith("aws rds modify-db-instance"),
                f"330 lifts a deletion guard instead of refusing: {line.strip()}",
            )
        names = job_step_names(self.FILE, "terraform-destroy")
        for guard in (self.REFUSE, self.BUCKET_GUARD):
            self.assertLess(names.index(guard), names.index("Lift deletion guards (bucket contents)"))
            self.assertLess(names.index(guard), names.index("Terraform plan -destroy (workload)"))

    def test_a_protected_database_stops_the_teardown(self):
        result, calls = self.refuse("cna-dev-use1-psql", 0)
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::RDS cna-dev-use1-psql has deletion protection enabled", result.stdout)
        # The scan is by environment prefix, not one derived identifier, so a
        # wrong region_short override cannot hide the database.
        self.assertEqual(len(calls), 1)
        self.assertNotIn("--db-instance-identifier", calls[0])
        self.assertIn("starts_with(DBInstanceIdentifier, 'cna-dev-')", calls[0])

    def test_an_unprotected_or_absent_database_continues(self):
        for output in ("", "None"):
            result, _ = self.refuse(output, 0)
            self.assertEqual(result.returncode, 0, result.stdout)

    def test_an_unreadable_protection_flag_fails_closed(self):
        result, _ = self.refuse("An error occurred (AccessDenied)", 254)
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::Could not read deletion protection", result.stdout)

    def test_a_versioned_bucket_without_expiry_continues(self):
        missing = "An error occurred (NoSuchLifecycleConfiguration) when calling GetBucketLifecycleConfiguration"
        for lifecycle, status in (("0", 0), (missing, 254)):
            result = self.bucket_guard("Enabled", lifecycle, status)
            self.assertEqual(result.returncode, 0, result.stdout)

    def test_expiring_rules_are_counted_not_listed_by_id(self):
        # An ID projection drops a rule without an ID, and a rule named
        # `None` read like an empty result; a count has neither hole.
        step = workflow_step(self.FILE, "terraform-destroy", self.BUCKET_GUARD)["run"]
        self.assertIn("--query \"length(Rules[?Status=='Enabled' && (Expiration || NoncurrentVersionExpiration)])\"", step)
        self.assertNotIn("].ID", step)
        for unreadable in ("", "None", "expire-old-state"):
            with self.subTest(output=unreadable):
                result = self.bucket_guard("Enabled", unreadable)
                self.assertEqual(result.returncode, 1)
                self.assertIn("::error::Could not count the expiring lifecycle rules", result.stdout)

    def test_a_backend_inside_a_swept_bucket_family_stops_the_teardown(self):
        # An install older than the bootstrap's name check could keep state in
        # a bucket the sweep below empties of every version.
        for family in ("static", "artifacts", "logs"):
            with self.subTest(family=family):
                result = self.bucket_guard("Enabled", bucket=f"cna-dev-use1-{family}-state")
                self.assertEqual(result.returncode, 1)
                self.assertIn(f"sits inside the application-bucket family cna-dev-use1-{family}-*", result.stdout)
        run = workflow_step(self.FILE, "terraform-destroy", "Lift deletion guards (bucket contents)")["run"]
        self.assertIn('if [ "$BUCKET" = "$TFSTATE_BUCKET" ]; then', run)

    def test_an_unversioned_or_suspended_bucket_stops_the_teardown(self):
        for versioning in ("Suspended", "None"):
            result = self.bucket_guard(versioning)
            self.assertEqual(result.returncode, 1)
            self.assertIn("not Enabled, so clearing state would not be recoverable", result.stdout)

    def test_an_expiring_lifecycle_rule_stops_the_teardown(self):
        result = self.bucket_guard("Enabled", "2")
        self.assertEqual(result.returncode, 1)
        self.assertIn("has 2 enabled lifecycle rule(s) that expire state versions", result.stdout)

    def test_an_unreadable_lifecycle_fails_closed(self):
        result = self.bucket_guard("Enabled", "An error occurred (AccessDenied)", 254)
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::Could not read the lifecycle configuration", result.stdout)

    def test_routine_teardown_keeps_every_prior_state_version(self):
        run = workflow_step(
            self.FILE, "terraform-destroy", "Clear Terraform state objects (platform + workload)"
        )["run"]
        commands = "\n".join(
            line for line in run.splitlines() if not line.strip().startswith("#")
        )
        self.assertIn("aws s3api delete-object --bucket", commands)
        for forbidden in ("list-object-versions", "delete-objects", "--version-id"):
            self.assertNotIn(forbidden, commands)

    def test_scheduled_secrets_are_force_deleted_only_in_dev(self):
        purge = workflow_step(
            self.FILE,
            "purge-scheduled-secrets",
            "Force-delete secrets under the environment prefix (dev only)",
        )
        self.assertEqual(
            purge.get("if"),
            "github.event.inputs.environment == 'dev' && needs.terraform-destroy.result == 'success'",
        )
        report = workflow_step(
            self.FILE,
            "purge-scheduled-secrets",
            "Report secrets kept in their recovery window (prod)",
        )
        self.assertEqual(report.get("if"), "github.event.inputs.environment != 'dev'")
        # The prod path only names the purge and key commands in its guidance text.
        for line in report["run"].splitlines():
            self.assertFalse(line.strip().startswith("aws secretsmanager delete-secret"), line)
            self.assertFalse(line.strip().startswith("aws kms schedule-key-deletion"), line)
        self.assertIn("aws kms cancel-key-deletion", report["run"])
        self.assertIn("aws kms enable-key", report["run"])
        # Restoring a secret container alone loses the generated values:
        # 210 would mint a new credential key the restored database cannot use.
        for expected in (
            "aws_secretsmanager_secret_version",
            "CNA_CREDENTIAL_ENCRYPTION_KEY",
            "random_password",
        ):
            self.assertIn(expected, report["run"])

    def test_the_prod_report_runs_after_a_failed_destroy_but_the_dev_purge_does_not(self):
        job = self.jobs()["purge-scheduled-secrets"]
        condition = job["if"].removeprefix("${{").removesuffix("}}").strip()
        # A prod refusal before any destroy step destroyed nothing; the hub-gated
        # report must not ask for another approval then.
        for env, result, started, runs in (
            ("prod", "success", "", True),
            ("prod", "failure", "true", True),
            ("prod", "failure", "", False),
            ("prod", "skipped", "", False),
            ("dev", "success", "true", True),
            ("dev", "failure", "true", False),
        ):
            expression = (
                condition.replace("!cancelled()", "True")
                .replace("needs.terraform-destroy.outputs.destroy_started", repr(started))
                .replace("needs.terraform-destroy.result", repr(result))
                .replace("github.event.inputs.environment", repr(env))
                .replace("&&", " and ")
                .replace("||", " or ")
            )
            with self.subTest(env=env, result=result, started=started):
                self.assertEqual(eval(expression), runs)  # noqa: S307 - fixed, local expression
        steps = job_step_names(self.FILE, "terraform-destroy")
        self.assertEqual(
            steps[steps.index("Mark the destroy as started") + 1], "Terraform apply the workload destroy plan"
        )
        flag = workflow_step(self.FILE, "terraform-destroy", "Mark the destroy as started")
        self.assertNotIn("if", flag)
        self.assertEqual(
            self.jobs()["terraform-destroy"]["outputs"]["destroy_started"],
            "${{ steps.destroy_started.outputs.started }}",
        )

    RECORD = "Record the deployed names from workload state"
    KEY_ARN = "arn:aws:kms:us-east-1:000000000000:key/0000aaaa-0000-0000-0000-000000000000"

    def record_deployed(self, outputs, name_prefix):
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        out = self.bin / "github-output"
        out.write_text("", encoding="utf-8", newline="\n")
        step = workflow_step(self.FILE, "terraform-destroy", self.RECORD)
        result = self.run_script(
            step["run"],
            {
                "ENVIRONMENT": "prod",
                "NAME_PREFIX": name_prefix,
                "GITHUB_OUTPUT": str(out),
                "MOCK_TF_OUTPUT": json.dumps({"outputs": outputs, "resources": []}),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        values = dict(line.split("=", 1) for line in out.read_text(encoding="utf-8").splitlines() if line)
        return result, values

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_the_recovery_report_uses_the_prefix_and_key_from_workload_state(self):
        # A valid but wrong region_short override must not send the report to
        # another prefix while the real key and secrets are scheduled.
        result, values = self.record_deployed(
            {
                "ecs_cluster_name": {"value": "cna-prod-use1-cluster"},
                "kms_key_arn": {"value": self.KEY_ARN},
            },
            name_prefix="cna-prod-usw2",
        )
        self.assertEqual(values, {"prefix": "cna-prod-use1", "kms_key_arn": self.KEY_ARN})
        self.assertIn("deployed as cna-prod-use1, not cna-prod-usw2", result.stdout)
        # Unreadable or foreign values are dropped, never passed on.
        result, values = self.record_deployed(
            {"ecs_cluster_name": {"value": "cna-dev-use1-cluster"}, "kms_key_arn": {"value": "x; y"}},
            name_prefix="cna-prod-use1",
        )
        self.assertEqual(values, {"prefix": "", "kms_key_arn": ""})
        self.assertIn("falls back to cna-prod-use1", result.stdout)

    def test_the_deployed_names_are_read_before_the_destroy_and_used_by_the_report(self):
        steps = job_step_names(self.FILE, "terraform-destroy")
        self.assertLess(steps.index(self.RECORD), steps.index("Mark the destroy as started"))
        self.assertGreater(steps.index(self.RECORD), steps.index("Terraform init (platform + workload)"))
        seed = steps.index("Seed the lasting BYO marker before the destroy")
        self.assertLess(steps.index(self.RECORD), seed)
        self.assertLess(seed, steps.index("Lift deletion guards (bucket contents)"))
        self.assertLess(seed, steps.index("Keep the deploy identity out of the destroy"))
        record = workflow_step(self.FILE, "terraform-destroy", self.RECORD)
        self.assertNotIn("if", record)
        self.assertIn("terraform state pull", record["run"])
        outputs = self.jobs()["terraform-destroy"]["outputs"]
        self.assertEqual(outputs["deployed_prefix"], "${{ steps.seed_byo.outputs.prefix || steps.deployed.outputs.prefix }}")
        self.assertEqual(outputs["kms_key_arn"], "${{ steps.deployed.outputs.kms_key_arn }}")
        prefix = (
            "${{ needs.terraform-destroy.outputs.deployed_prefix || needs.terraform-destroy.outputs.name_prefix }}"
        )
        for name in (
            "Force-delete secrets under the environment prefix (dev only)",
            "Report secrets kept in their recovery window (prod)",
        ):
            self.assertEqual(workflow_step(self.FILE, "purge-scheduled-secrets", name)["env"]["PREFIX"], prefix)
        report = workflow_step(self.FILE, "purge-scheduled-secrets", "Report secrets kept in their recovery window (prod)")
        self.assertEqual(report["env"]["KMS_KEY_ARN"], "${{ needs.terraform-destroy.outputs.kms_key_arn }}")

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_output_only_state_seeds_the_deployed_prefix_and_warns_on_denial(self):
        outputs = {"ai_mode": {"value": "byo-api"}, "ecs_cluster_name": {"value": "cna-prod-use1-cluster"}}
        _, values = self.record_deployed(outputs, "cna-prod-usw2")
        self.assertEqual(values["prefix"], "cna-prod-use1")
        self.stub("aws", 'printf "%s\\n" "$*" >> "$MOCK_AWS_ARGV"\n'
                 'if [[ "$1 $2" == "ssm put-parameter" ]]; then echo AccessDeniedException >&2; exit 254; fi\n'
                 'echo \'{"services": [], "failures": []}\'\n')
        argv = self.bin / "aws-argv"
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {
                "MOCK_TF_OUTPUT": json.dumps({"outputs": outputs, "resources": []}),
                "MOCK_AWS_ARGV": str(argv),
                "NAME_PREFIX": "cna-prod-usw2",
                "DEPLOYED_PREFIX": values["prefix"],
                "DEPLOY_REGION_SHORT": "use1",
                "GITHUB_OUTPUT": str(self.bin / "github-output"),
                "ENVIRONMENT": "prod",
                "GITHUB_WORKSPACE": str(ROOT),
                "CATALOG_FILE": "",
                "STATE_LABEL": "teardown",
            },
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("--name /cna-prod-use1/byo-api-active", argv.read_text(encoding="utf-8"))
        self.assertIn("::warning::teardown: the BYO marker could not be seeded", result.stdout)
        self.assertIn("Re-run the bootstrap", result.stdout)

    def test_failed_state_pull_preserves_state_when_prefix_is_unknown(self):
        self.stub("terraform", "exit 1\n")
        self.stub("aws", 'printf "%s\\n" "$*" >> "$MOCK_AWS_ARGV"\n'
                 'echo \'{"services": [], "failures": []}\'\n')
        argv = self.bin / "aws-argv"
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {
                "MOCK_AWS_ARGV": str(argv),
                "NAME_PREFIX": "cna-prod-use1",
                "DEPLOYED_PREFIX": "",
                "DEPLOY_REGION_SHORT": "usw2",
                "GITHUB_OUTPUT": str(self.bin / "github-output"),
                "ENVIRONMENT": "prod",
                "GITHUB_WORKSPACE": str(ROOT),
                "CATALOG_FILE": "",
                "STATE_LABEL": "teardown",
            },
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("workload state could not be read", result.stdout)
        self.assertIn("stopping before clearing it for operator recovery", result.stdout)
        self.assertFalse(argv.exists())

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_unknown_prefix_does_not_treat_malformed_state_as_greenfield(self):
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        for state in ({}, {"outputs": {}, "resources": None}, {"outputs": {}, "resources": [{}]}):
            with self.subTest(state=state):
                result = self.run_script(
                    workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
                    {"MOCK_TF_OUTPUT": json.dumps(state), "NAME_PREFIX": "cna-prod-usw2",
                     "DEPLOYED_PREFIX": "", "DEPLOY_REGION_SHORT": "usw2", "ENVIRONMENT": "prod"},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("stopping before clearing it for operator recovery", result.stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_explicit_empty_state_can_use_the_deploy_prefix(self):
        self.stub("terraform", 'echo \'{"outputs": {}, "resources": []}\'\n')
        self.stub("aws", 'echo \'{"services": [], "failures": []}\'\n')
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {"NAME_PREFIX": "cna-prod-use1", "DEPLOYED_PREFIX": "", "DEPLOY_REGION_SHORT": "use1",
             "ENVIRONMENT": "prod", "GITHUB_WORKSPACE": str(ROOT), "CATALOG_FILE": "",
             "GITHUB_OUTPUT": str(self.bin / "github-output")},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("prefix=cna-prod-use1", (self.bin / "github-output").read_text(encoding="utf-8"))

    def test_successful_empty_state_pull_can_use_the_deploy_prefix(self):
        self.stub("terraform", "exit 0\n")
        self.stub("aws", 'echo \'{"services": [], "failures": []}\'\n')
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {"NAME_PREFIX": "cna-prod-use1", "DEPLOYED_PREFIX": "", "DEPLOY_REGION_SHORT": "use1",
             "ENVIRONMENT": "prod", "GITHUB_WORKSPACE": str(ROOT), "CATALOG_FILE": "",
             "GITHUB_OUTPUT": str(self.bin / "github-output")},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("prefix=cna-prod-use1", (self.bin / "github-output").read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_output_only_state_uses_web_service_prefix(self):
        state = {"outputs": {"web_service_name": {"value": "cna-prod-use1-web"}}, "resources": []}
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        self.stub("aws", 'printf "%s\\n" "$*" >> "$MOCK_AWS_ARGV"\n'
                 'if [[ "$1 $2" == "ssm get-parameter" ]]; then echo ParameterNotFound >&2; exit 254; fi\n'
                 'echo \'{"services": [], "failures": []}\'\n')
        out = self.bin / "github-output"
        argv = self.bin / "aws-argv"
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {"MOCK_TF_OUTPUT": json.dumps(state), "MOCK_AWS_ARGV": str(argv), "NAME_PREFIX": "cna-prod-usw2",
             "DEPLOYED_PREFIX": "", "DEPLOY_REGION_SHORT": "usw2", "ENVIRONMENT": "prod",
             "GITHUB_WORKSPACE": str(ROOT), "CATALOG_FILE": "", "GITHUB_OUTPUT": str(out)},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("prefix=cna-prod-use1", out.read_text(encoding="utf-8"))
        self.assertIn("--cluster cna-prod-use1-cluster", argv.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_unknown_output_only_state_is_not_greenfield(self):
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        for outputs in ({"other": {"value": "x"}}, {"web_service_name": {"value": "invalid"}}):
            with self.subTest(outputs=outputs):
                result = self.run_script(
                    workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
                    {"MOCK_TF_OUTPUT": json.dumps({"outputs": outputs, "resources": []}),
                     "NAME_PREFIX": "cna-prod-usw2", "DEPLOYED_PREFIX": "",
                     "DEPLOY_REGION_SHORT": "usw2", "ENVIRONMENT": "prod"},
                )
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("stopping before clearing it for operator recovery", result.stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_conflicting_output_prefixes_refuse_before_destroy(self):
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        state = {"outputs": {"ecs_cluster_name": {"value": "cna-prod-usw2-cluster"},
                             "web_service_name": {"value": "cna-prod-use1-web"}}, "resources": []}
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {"MOCK_TF_OUTPUT": json.dumps(state), "NAME_PREFIX": "cna-prod-usw2", "DEPLOYED_PREFIX": "",
             "DEPLOY_REGION_SHORT": "usw2", "ENVIRONMENT": "prod"},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting deployed prefixes", result.stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_seed_recovers_prefix_from_remaining_compute_resources(self):
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        self.stub("aws", 'echo \'{"services": [], "failures": []}\'\n')
        for resource_type, resource_name, attribute, value in (
            ("aws_ecs_cluster", "this", "name", "cna-prod-use1-cluster"),
            ("aws_ecs_service", "api", "name", "cna-prod-use1-api"),
            ("aws_ecs_service", "web", "name", "cna-prod-use1-web"),
            ("aws_ecs_task_definition", "api", "family", "cna-prod-use1-api"),
        ):
            with self.subTest(resource=resource_type, name=resource_name):
                out = self.bin / "github-output"
                out.write_text("", encoding="utf-8")
                state = {"outputs": {}, "resources": [
                    {"module": "module.compute", "mode": "managed", "type": resource_type, "name": resource_name,
                     "instances": [{"attributes": {attribute: value}}]}
                ]}
                result = self.run_script(
                    workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
                    {"MOCK_TF_OUTPUT": json.dumps(state), "NAME_PREFIX": "cna-prod-use1", "DEPLOYED_PREFIX": "",
                     "DEPLOY_REGION_SHORT": "use1", "ENVIRONMENT": "prod", "GITHUB_WORKSPACE": str(ROOT),
                     "CATALOG_FILE": "", "GITHUB_OUTPUT": str(out)},
                )
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("prefix=cna-prod-use1", out.read_text(encoding="utf-8"))

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_conflicting_state_resource_prefixes_refuse_before_destroy(self):
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        state = {"outputs": {}, "resources": [
            {"module": "module.compute", "mode": "managed", "type": "aws_ecs_service", "name": name,
             "instances": [{"attributes": {"name": value}}]}
            for name, value in (("web", "cna-prod-use1-web"), ("api", "cna-prod-usw2-api"))
        ]}
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {"MOCK_TF_OUTPUT": json.dumps(state), "NAME_PREFIX": "cna-prod-use1", "DEPLOYED_PREFIX": "",
             "DEPLOY_REGION_SHORT": "use1", "ENVIRONMENT": "prod"},
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("conflicting deployed prefixes", result.stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_seed_uses_its_own_state_when_the_earlier_read_failed(self):
        state = {"outputs": {"ai_mode": {"value": "byo-api"}, "ecs_cluster_name": {"value": "cna-prod-use1-cluster"}},
                 "resources": []}
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        self.stub("aws", 'printf "%s\\n" "$*" >> "$MOCK_AWS_ARGV"\n'
                 'echo \'{"services": [], "failures": []}\'\n')
        argv = self.bin / "aws-argv"
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {
                "MOCK_TF_OUTPUT": json.dumps(state),
                "MOCK_AWS_ARGV": str(argv),
                "NAME_PREFIX": "cna-prod-usw2",
                "DEPLOYED_PREFIX": "",
                "DEPLOY_REGION_SHORT": "usw2",
                "GITHUB_OUTPUT": str(self.bin / "github-output"),
                "ENVIRONMENT": "prod",
                "GITHUB_WORKSPACE": str(ROOT),
                "CATALOG_FILE": "",
                "STATE_LABEL": "teardown",
            },
        )
        self.assertEqual(result.returncode, 0)
        calls = argv.read_text(encoding="utf-8")
        self.assertIn("ssm put-parameter --name /cna-prod-use1/byo-api-active", calls)
        self.assertIn("ssm put-parameter --name /cna-prod-usw2/byo-api-active", calls)
        self.assertIn("prefix=cna-prod-use1", (self.bin / "github-output").read_text(encoding="utf-8"))
        report = workflow_step(self.FILE, "terraform-destroy", "Report the lasting BYO marker (kept on teardown)")
        self.assertEqual(report["env"]["DEPLOYED_PREFIX"], "${{ steps.seed_byo.outputs.prefix || steps.deployed.outputs.prefix }}")
        reported = self.run_script(report["run"], {
            "MOCK_AWS_ARGV": str(argv), "NAME_PREFIX": "cna-prod-usw2", "DEPLOYED_PREFIX": "cna-prod-use1",
            "DEPLOY_REGION_SHORT": "usw2", "ENVIRONMENT": "prod", "GITHUB_WORKSPACE": str(ROOT),
        })
        self.assertEqual(reported.returncode, 0)
        self.assertIn("/cna-prod-use1/byo-api-active", reported.stdout)
        self.assertIn("/cna-prod-usw2/byo-api-active", reported.stdout)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_mismatched_deploy_prefix_refuses_when_new_marker_cannot_be_written(self):
        state = {"outputs": {"ecs_cluster_name": {"value": "cna-prod-use1-cluster"}}, "resources": []}
        self.stub("terraform", 'printf "%s\\n" "$MOCK_TF_OUTPUT"\n')
        self.stub("aws", "exit 254\n")
        result = self.run_script(
            workflow_step(self.FILE, "terraform-destroy", "Seed the lasting BYO marker before the destroy")["run"],
            {
                "MOCK_TF_OUTPUT": json.dumps(state),
                "NAME_PREFIX": "cna-prod-use1",
                "DEPLOYED_PREFIX": "cna-prod-use1",
                "DEPLOY_REGION_SHORT": "usw2",
                "GITHUB_OUTPUT": str(self.bin / "github-output"),
                "ENVIRONMENT": "prod",
                "GITHUB_WORKSPACE": str(ROOT),
                "CATALOG_FILE": "",
            },
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("could not preserve the BYO marker at the next deployment prefix", result.stderr)

    def test_the_report_checks_the_key_from_state_even_when_its_tag_lookup_finds_nothing(self):
        argv = self._aws_stub(
            {
                "resourcegroupstaggingapi get-resources": ("MOCK_NONE", "MOCK_ZERO"),
                "kms describe-key": ("MOCK_WHEN", "MOCK_ZERO"),
                "secretsmanager list-secrets": ("MOCK_PENDING", "MOCK_ZERO"),
            }
        )
        summary = self.bin / "summary.md"
        summary.write_text("", encoding="utf-8", newline="\n")
        report = workflow_step(self.FILE, "purge-scheduled-secrets", "Report secrets kept in their recovery window (prod)")
        result = self.run_script(
            report["run"],
            {
                "PREFIX": "cna-prod-use1",
                "KMS_KEY_ARN": self.KEY_ARN,
                "GITHUB_STEP_SUMMARY": str(summary),
                "MOCK_NONE": "None",
                "MOCK_WHEN": "2027-01-30T00:00:00+00:00",
                "MOCK_PENDING": "cna-prod-use1/nextauth-secret",
                "MOCK_ZERO": "0",
                "MOCK_AWS_ARGV": str(argv),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        text = summary.read_text(encoding="utf-8")
        self.assertIn(f"`{self.KEY_ARN}` — deleted on 2027-01-30T00:00:00+00:00", text)
        self.assertIn("`cna-prod-use1/nextauth-secret`", text)
        calls = argv.read_text(encoding="utf-8")
        self.assertIn(f"kms describe-key --key-id {self.KEY_ARN}", calls)
        self.assertIn("Values=cna-prod-use1/", calls)

    def test_the_deploy_role_never_purges_the_state_backend(self):
        # The boundary denies the version-destroying actions to the deploy
        # role, so the job hands the owner the commands and fails instead.
        argv = self._aws_stub(
            {
                "s3api list-object-versions": ("MOCK_COUNT", "MOCK_ZERO"),
                "sts get-caller-identity": ("MOCK_ACCOUNT", "MOCK_ZERO"),
            }
        )
        summary = self.bin / "summary.md"
        summary.write_text("", encoding="utf-8", newline="\n")
        step = workflow_step(self.FILE, "destroy-backend", self.BACKEND)
        self.assertNotIn("${{", step["run"])
        result = self.run_script(
            step["run"],
            {
                "ENVIRONMENT": "dev",
                "AWS_REGION": "us-east-1",
                "TFSTATE_BUCKET": "cna-tfstate-synthetic",
                "TFSTATE_LOCK_TABLE": "cna-tflock-synthetic",
                "GITHUB_STEP_SUMMARY": str(summary),
                "MOCK_COUNT": "7",
                "MOCK_ACCOUNT": "000000000000",
                "MOCK_ZERO": "0",
                "MOCK_AWS_ARGV": str(argv),
            },
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::Not deleted: purging the state backend is an owner action", result.stdout)
        calls = [line for line in argv.read_text(encoding="utf-8").splitlines() if line]
        for call in calls:
            self.assertTrue(
                call.startswith(("s3api list-object-versions", "sts get-caller-identity")), call
            )
        text = summary.read_text(encoding="utf-8")
        for expected in (
            # Cleanup is limited to this environment's prefix, as the count is.
            "aws s3api list-object-versions --bucket 'cna-tfstate-synthetic' --prefix 'dev/'",
            # 1000 entries across versions AND delete markers, not versions only.
            "[(.Versions // [])[], (.DeleteMarkers // [])[]] | .[:1000]",
            # A separate whole-bucket inventory must be empty before delete-bucket.
            "aws s3api list-object-versions --bucket 'cna-tfstate-synthetic' --output json | jq",
            "this must print 0",
            # The lock table goes only once the bucket is gone.
            "aws s3api delete-bucket --bucket 'cna-tfstate-synthetic' && "
            "aws dynamodb delete-table --table-name 'cna-tflock-synthetic'",
            "000-bootstrap-backend",
            "owner's own credentials",
        ):
            self.assertIn(expected, text)
        self.assertNotIn("--max-items", text)

    def test_backend_handoff_requires_both_names(self):
        argv = self._aws_stub({})
        step = workflow_step(self.FILE, "destroy-backend", self.BACKEND)
        result = self.run_script(
            step["run"],
            {"TFSTATE_BUCKET": "cna-tfstate-synthetic", "TFSTATE_LOCK_TABLE": "", "MOCK_AWS_ARGV": str(argv)},
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("must both be configured", result.stdout)
        self.assertEqual(argv.read_text(encoding="utf-8"), "")
KEYRING_GUARD_SCRIPT = "scripts/ci/refuse_credential_keyring_plan.py"
MODE_GUARD_SCRIPT = "scripts/ci/refuse_credential_keyring_mode_change.py"
DESTRUCTIVE_GUARD_SCRIPT = "scripts/ci/refuse_destructive_plan.py"


class CredentialKeyringWiringTests(unittest.TestCase):
    """AWS #181: the previous-keys list reaches every workload plan, and every
    workload plan 210 can apply passes the keyring guard first."""

    def test_every_job_that_plans_the_workload_also_gets_the_previous_keys(self):
        for name in ("210-deploy.yml", "330-teardown.yml", "350-drift-dev.yml", "360-drift-prod.yml"):
            text = (WORKFLOWS / name).read_text(encoding="utf-8")
            current = text.count("TF_VAR_credential_encryption_key:")
            previous = text.count(
                "TF_VAR_credential_encryption_keys_previous: "
                "${{ secrets.CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS }}"
            )
            self.assertGreater(current, 0, name)
            self.assertEqual(
                current,
                previous,
                "%s: a workload plan without the previous-keys list plans the "
                "list empty, which drops every staged key" % name,
            )

    def test_the_keyring_guard_follows_each_workload_destructive_guard(self):
        workflow = _deploy_workflow()
        for job_name in (PUBLISHING_JOB, APPLYING_JOB):
            steps = _steps(workflow["jobs"][job_name])
            destructive = [
                index
                for index, step in enumerate(steps)
                if DESTRUCTIVE_GUARD_SCRIPT in (step.get("run") or "")
                and "/workload" in str(step.get("working-directory"))
            ]
            self.assertEqual(len(destructive), 1, job_name)
            guard = steps[destructive[0] + 1]
            self.assertIn(KEYRING_GUARD_SCRIPT, guard.get("run") or "", job_name)
            self.assertIn("terraform show -json tfplan |", guard["run"])
            self.assertEqual(
                guard.get("working-directory"),
                steps[destructive[0]].get("working-directory"),
            )
            self.assertEqual(
                guard["env"].get("CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION"),
                "${{ vars.CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION }}",
                "the retire confirmation is a per-environment variable, never "
                "a dispatch input or a secret",
            )
            later = [
                index
                for index, step in enumerate(steps)
                if "terraform apply" in (step.get("run") or "")
                and "/workload" in str(step.get("working-directory"))
            ]
            for index in later:
                self.assertGreater(index, destructive[0] + 1, job_name)

    def test_the_guard_regression_tests_run_in_300_validate(self):
        text = (WORKFLOWS / "300-validate.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/ci/test_refuse_credential_keyring_plan.py", text)
        self.assertIn("python3 scripts/ci/test_refuse_credential_keyring_mode_change.py", text)

    def test_the_teardown_plan_gets_the_previous_keys(self):
        step = workflow_step("330-teardown.yml", "terraform-destroy", "Terraform plan -destroy (workload)")
        self.assertEqual(
            step["env"].get("TF_VAR_credential_encryption_keys_previous"),
            "${{ secrets.CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS }}",
        )

    def test_100_lists_the_previous_keys_secret_as_optional(self):
        text = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        self.assertIn(
            "V_CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS: ${{ secrets.CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS }}", text
        )
        line = next(row for row in text.splitlines() if 'check_secret "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS"' in row)
        self.assertNotIn("all workflows", line, "the previous-keys secret is optional")
        self.assertRegex(line, r'"\$V_CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS"\s+"[^"]+"')

    def test_the_mode_guard_reads_workload_state_before_the_platform_apply(self):
        steps = _steps(_deploy_workflow()["jobs"][PUBLISHING_JOB])
        guards = [i for i, s in enumerate(steps) if MODE_GUARD_SCRIPT in (s.get("run") or "")]
        self.assertEqual(len(guards), 1)
        guard = steps[guards[0]]
        self.assertIn("terraform state pull |", guard["run"])
        self.assertIn("pipefail", guard["run"], "a failed state pull must fail the step, not read as greenfield")
        self.assertTrue(str(guard.get("working-directory")).endswith("/workload"))
        self.assertEqual(guard["env"].get("AI_MODE"), "${{ inputs.ai_mode }}")
        self.assertNotIn("continue-on-error", guard)
        platform_apply = next(
            i for i, s in enumerate(steps)
            if "terraform apply" in (s.get("run") or "") and "/workload" not in str(s.get("working-directory"))
        )
        self.assertLess(guards[0], platform_apply, "the mode guard must run before anything is applied")

    def test_the_speculative_plan_previews_the_keyring_guard(self):
        steps = _steps(_deploy_workflow()["jobs"]["plan"])
        plan_index = next(i for i, s in enumerate(steps) if s.get("name") == "Terraform plan (workload)")
        self.assertEqual(steps[plan_index].get("id"), "workload_plan")
        previews = [i for i, s in enumerate(steps) if KEYRING_GUARD_SCRIPT in (s.get("run") or "")]
        self.assertEqual(len(previews), 1)
        preview = steps[previews[0]]
        self.assertGreater(previews[0], plan_index)
        self.assertEqual(preview.get("if"), "steps.workload_plan.outcome == 'success'")
        self.assertIs(preview.get("continue-on-error"), True, "the speculative plan is non-fatal; so is its preview")
        self.assertEqual(preview.get("working-directory"), steps[plan_index].get("working-directory"))
        self.assertEqual(
            preview["env"].get("CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION"),
            "${{ vars.CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION }}",
        )


class ByoKeyringWiringTests(unittest.TestCase):
    """AWS #231 (core #346): an independent BYO key ring for web and api in
    byo-api mode, the cloud credential keyring for web only, and the web
    image's --check-keyrings gate inside the 210 apply."""

    def test_every_workload_plan_gets_both_byo_variables(self):
        for name in ("210-deploy.yml", "350-drift-dev.yml", "360-drift-prod.yml"):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                current = text.count("TF_VAR_credential_encryption_key:")
                self.assertEqual(
                    text.count("TF_VAR_byo_key_encryption_key: ${{ secrets.CNA_BYO_KEY_ENCRYPTION_KEY }}"), current
                )
                self.assertEqual(
                    text.count(
                        "TF_VAR_byo_key_encryption_keys_previous: "
                        "${{ secrets.CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS }}"
                    ),
                    current,
                )

    def test_the_api_gets_the_byo_ring_and_never_the_cloud_ring(self):
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                root = (TERRAFORM / "environments" / environment / "workload" / "main.tf").read_text(encoding="utf-8")
                api = re.search(r"(?s)\bapi_secrets\s*=\s*merge\((.*?)\n  \)", root)
                web = re.search(r"(?s)\bweb_secrets\s*=\s*merge\((.*?)\n  \)", root)
                self.assertIsNotNone(api)
                self.assertIsNotNone(web)
                self.assertNotIn("CREDENTIAL_ENCRYPTION_KEY", api.group(1))
                self.assertNotIn("credential_keyring_secrets", api.group(1))
                self.assertIn("local.byo_keyring_secrets", api.group(1))
                self.assertIn("local.credential_keyring_secrets", web.group(1))
                self.assertIn("local.byo_keyring_secrets", web.group(1))
                self.assertRegex(root, r"byo_keyring_secrets\s*=\s*local\.ai_saas \? \{\} :")
                self.assertRegex(root, r"byo_keyring_enabled\s*=\s*!local\.ai_saas\b")

    def test_the_api_roles_cannot_read_the_cloud_ring(self):
        identity = TERRAFORM / "modules" / "identity"
        main = (identity / "main.tf").read_text(encoding="utf-8")
        discovery = (identity / "aws_discovery.tf").read_text(encoding="utf-8")
        (_, role), = hcl_blocks(main, re.compile(r'resource "aws_iam_role_policy" "ecs_api_task_execution_secrets"\s*\{'))
        self.assertIn('data.aws_iam_policy_document.ecs_task_execution_secrets["api"].json', role)
        self.assertIn('data.aws_iam_policy_document.ecs_task_app["api"]', discovery)
        self.assertNotIn('ecs_task_app["web"]', discovery)
        compute = (TERRAFORM / "modules" / "compute" / "main.tf").read_text(encoding="utf-8")
        (_, api_task), = hcl_blocks(compute, re.compile(r'resource "aws_ecs_task_definition" "api"\s*\{'))
        self.assertRegex(api_task, r"\bexecution_role_arn\s*=\s*var\.api_task_execution_role_arn\b")

    def test_check_keyrings_runs_before_the_migration_and_both_services(self):
        directory = TERRAFORM / "modules" / "compute"
        gate_tf = (directory / "keyring_check.tf").read_text(encoding="utf-8")
        compute = (directory / "main.tf").read_text(encoding="utf-8")
        migration = (directory / "migrations.tf").read_text(encoding="utf-8")
        self.assertIn('"--check-keyrings"', gate_tf)
        self.assertIn('"credential-tools/scripts/reencrypt-credentials.mjs"', gate_tf)
        self.assertRegex(gate_tf, r"keyring_check_enabled\s*=\s*length\(var\.keyring_check_secrets\) > 0")
        (_, task), = hcl_blocks(gate_tf, re.compile(r'resource "aws_ecs_task_definition" "keyring_check"\s*\{'))
        self.assertRegex(task, r"\bimage\s*=\s*local\.pull_web_image\b")
        self.assertRegex(task, r"\bexecution_role_arn\s*=\s*var\.task_execution_role_arn\b")
        self.assertNotRegex(task, r"\btask_role_arn\s*=")
        (_, gate), = hcl_blocks(gate_tf, re.compile(r'resource "terraform_data" "keyring_check"\s*\{'))
        self.assertIn('provisioner "local-exec"', gate)
        self.assertNotIn("on_failure", gate)
        self.assertNotIn("when = destroy", gate)
        (_, triggers), = hcl_blocks(gate, re.compile(r"triggers_replace\s*=\s*\{"))
        for ref in ("var.migration_run_id", "var.web_image", "var.api_image", "var.keyring_versions",
                    "aws_ecs_task_definition.keyring_check[0].arn"):
            self.assertIn(ref, triggers)
        for role in ("api", "web"):
            with self.subTest(role=role):
                (_, service), = hcl_blocks(compute, re.compile(rf'resource "aws_ecs_service" "{role}"\s*\{{'))
                self.assertRegex(service, r"depends_on\s*=\s*\[[^]]*\bterraform_data\.keyring_check\b")
        (_, migration_gate), = hcl_blocks(migration, re.compile(r'resource "terraform_data" "migration"\s*\{'))
        self.assertRegex(migration_gate, r"depends_on\s*=\s*\[[^]]*\bterraform_data\.keyring_check\b")
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                root = (TERRAFORM / "environments" / environment / "workload" / "main.tf").read_text(encoding="utf-8")
                self.assertRegex(
                    root, r"keyring_check_secrets\s*=\s*merge\(local\.credential_keyring_secrets, local\.byo_keyring_ring\)"
                )

    def test_the_runner_script_fails_closed_and_prints_no_values(self):
        script = (ROOT / "scripts" / "ci" / "run_ecs_keyring_check.sh").read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", script)
        self.assertIn("GITHUB_RUN_ID", script)
        self.assertIn("ecs run-task", script)
        self.assertIn("exitCode", script)
        self.assertNotRegex(script, r"secretsmanager\s+get-secret-value")
        self.assertIn('"${KEYRING_CHECK_LABEL:?}"', script)

    def test_byo_readiness_runs_after_the_migration_and_before_both_services(self):
        directory = TERRAFORM / "modules" / "compute"
        gate_tf = (directory / "keyring_check.tf").read_text(encoding="utf-8")
        compute = (directory / "main.tf").read_text(encoding="utf-8")
        self.assertRegex(
            gate_tf,
            r'byo_readiness_command\s*=\s*\["node", "credential-tools/scripts/reencrypt-credentials\.mjs", "--byo"\]',
        )
        (_, task), = hcl_blocks(gate_tf, re.compile(r'resource "aws_ecs_task_definition" "byo_readiness"\s*\{'))
        self.assertRegex(task, r"\bimage\s*=\s*local\.pull_web_image\b")
        self.assertRegex(task, r"\bexecution_role_arn\s*=\s*var\.task_execution_role_arn\b")
        self.assertNotRegex(task, r"\btask_role_arn\s*=")
        self.assertIn("local.byo_readiness_secrets", task)
        secrets = re.search(r"(?s)byo_readiness_secrets\s*=\s*merge\((.*?)\n  \)", gate_tf).group(1)
        # The dry run proves the BYO ring alone decrypts: never the cloud ring.
        self.assertNotIn("CREDENTIAL_", secrets)
        self.assertIn("DATABASE_URL", secrets)
        self.assertIn('startswith(k, "CNA_BYO_KEY_ENCRYPTION_KEY")', secrets)
        (_, gate), = hcl_blocks(gate_tf, re.compile(r'resource "terraform_data" "byo_readiness"\s*\{'))
        self.assertRegex(gate, r"depends_on\s*=\s*\[terraform_data\.migration\]")
        self.assertIn('KEYRING_CHECK_LABEL           = "byo-readiness"', gate)
        # The keyring check (which the migration, and so this gate, follows)
        # waits for the new web and api revisions, so a refused apply leaves
        # the cutover's web revision registered.
        (_, check), = hcl_blocks(gate_tf, re.compile(r'resource "terraform_data" "keyring_check"\s*\{'))
        self.assertRegex(
            check,
            r"depends_on\s*=\s*\[aws_ecs_task_definition\.web, aws_ecs_task_definition\.api\]",
        )
        migration = (directory / "migrations.tf").read_text(encoding="utf-8")
        self.assertRegex(migration, r"depends_on\s*=\s*\[terraform_data\.keyring_check\]")
        self.assertNotIn("on_failure", gate)
        (_, triggers), = hcl_blocks(gate, re.compile(r"triggers_replace\s*=\s*\{"))
        for ref in ("var.migration_run_id", "var.web_image", "var.keyring_versions",
                    "aws_ecs_task_definition.byo_readiness[0].arn"):
            self.assertIn(ref, triggers)
        for role in ("api", "web"):
            with self.subTest(role=role):
                (_, service), = hcl_blocks(compute, re.compile(rf'resource "aws_ecs_service" "{role}"\s*\{{'))
                self.assertRegex(service, r"depends_on\s*=\s*\[[^]]*\bterraform_data\.byo_readiness\b")

    def test_keyring_gate_reruns_on_a_new_registry_credential_and_needs_one_build(self):
        gate_tf = (TERRAFORM / "modules" / "compute" / "keyring_check.tf").read_text(encoding="utf-8")
        (_, gate), = hcl_blocks(gate_tf, re.compile(r'resource "terraform_data" "keyring_check"\s*\{'))
        self.assertRegex(gate, r"\bdockerhub\s*=\s*var\.migration_secret_versions\.dockerhub\b")
        # The same-build rule sits on the gate, which an api or web image change
        # replaces, not on the web-only task definition an api-only change
        # leaves untouched.
        self.assertRegex(gate, r"\bapi_image\s*=\s*var\.api_image\b")
        self.assertRegex(gate, r"\bweb_image\s*=\s*var\.web_image\b")
        (_, lifecycle), = hcl_blocks(gate, re.compile(r"lifecycle\s*\{"))
        self.assertIn(
            "!var.byo_keyring_injected || (local.api_image_build != null && "
            "local.api_image_build == local.web_image_build)",
            lifecycle,
        )
        (_, task), = hcl_blocks(gate_tf, re.compile(r'resource "aws_ecs_task_definition" "keyring_check"\s*\{'))
        self.assertNotIn("api_image", task)

    def test_both_gates_guard_byo_key_changes_in_every_ai_mode(self):
        # Owner decision on AWS #231: a saas environment may still hold BYO
        # rows, so a BYO key change made in saas is checked, never unchecked.
        gate_tf = (TERRAFORM / "modules" / "compute" / "keyring_check.tf").read_text(encoding="utf-8")
        for name in ("keyring_check", "byo_readiness"):
            with self.subTest(gate=name):
                (_, gate), = hcl_blocks(gate_tf, re.compile(rf'resource "terraform_data" "{name}"\s*\{{'))
                (_, triggers), = hcl_blocks(gate, re.compile(r"triggers_replace\s*=\s*\{"))
                (_, release), = hcl_blocks(triggers, re.compile(r"release\s*=\s*var\.byo_keyring_injected \? \{"))
                # A keyring change reruns the gate in every mode; only the
                # per-release triggers are byo-api only.
                self.assertRegex(triggers.replace(release, ""), r"\bkeyrings\s*=\s*var\.keyring_versions\b")
                self.assertNotIn("keyring_versions", release)
                self.assertIn("var.migration_run_id", release)
                self.assertRegex(triggers, r"\}\s*:\s*null\s*$")
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                root = (TERRAFORM / "environments" / environment / "workload" / "main.tf").read_text(encoding="utf-8")
                self.assertNotRegex(root, r"keyring_check_secrets\s*=\s*local\.ai_saas")
                self.assertNotRegex(root, r"keyring_versions\s*=\s*local\.ai_saas")
                self.assertRegex(root, r"byo_keyring_injected\s*=\s*!local\.ai_saas\b")
        identity = (TERRAFORM / "modules" / "identity" / "locals.tf").read_text(encoding="utf-8")
        self.assertRegex(
            identity,
            r"web\s*=\s*concat\(local\.app_secret_arns, local\.cloud_keyring_secret_arns, local\.byo_keyring_secret_arns\)",
        )

    def test_both_rings_are_pinned_to_the_version_the_gate_checked(self):
        outputs = (TERRAFORM / "modules" / "runtime" / "outputs.tf").read_text(encoding="utf-8")
        (_, pinned), = hcl_blocks(outputs, re.compile(r'output "keyring_secret_value_from"\s*\{'))
        for name, resource in (
            ("CREDENTIAL_ENCRYPTION_KEY", "credential_encryption_key"),
            ("CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS", "credential_encryption_keys_previous"),
            ("CNA_BYO_KEY_ENCRYPTION_KEY", "byo_key_encryption_key"),
            ("CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS", "byo_key_encryption_keys_previous"),
        ):
            with self.subTest(name=name):
                self.assertIn(
                    f'"${{aws_secretsmanager_secret.{resource}.arn}}:::'
                    f'${{aws_secretsmanager_secret_version.{resource}.version_id}}"',
                    pinned,
                )
        for environment in ("dev", "prod"):
            with self.subTest(environment=environment):
                root = (TERRAFORM / "environments" / environment / "workload" / "main.tf").read_text(encoding="utf-8")
                self.assertIn("module.runtime.keyring_secret_value_from", root)

    def test_the_byo_secrets_survive_a_return_to_saas(self):
        runtime = (TERRAFORM / "modules" / "runtime" / "main.tf").read_text(encoding="utf-8")
        for name in ("byo_key_encryption_key", "byo_key_encryption_keys_previous"):
            with self.subTest(name=name):
                (_, secret), = hcl_blocks(runtime, re.compile(rf'resource "aws_secretsmanager_secret" "{name}"\s*\{{'))
                self.assertNotRegex(secret, r"\bcount\s*=")

    def test_overlap_is_refused_in_canonical_form(self):
        locals_source = (TERRAFORM / "modules" / "runtime" / "locals.tf").read_text(encoding="utf-8")
        main = (TERRAFORM / "modules" / "runtime" / "main.tf").read_text(encoding="utf-8")
        self.assertIn("credential_encryption_key_canonical", locals_source)
        self.assertIn("local.credential_encryption_key_canonical", main)
        self.assertIn("Cloud and BYO keyrings must not overlap", main)
        step = workflow_step("210-deploy.yml", "policy-gates", "Check the optional generated-secret overrides")
        self.assertIn("canon() {", step["run"])
        self.assertIn('"$(canon "$byo")" == "$(canon "$cloud")"', step["run"])
        self.assertIn(
            "check_override CNA_BYO_KEY_ENCRYPTION_KEY \"${BYO_KEY_OVERRIDE:-}\" 44 "
            "'^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$' canonical",
            step["run"],
        )

    def test_100_reports_the_byo_previous_keys(self):
        text = (WORKFLOWS / "100-validate-prereqs.yml").read_text(encoding="utf-8")
        self.assertIn(
            "V_CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS: ${{ secrets.CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS }}", text
        )
        self.assertRegex(
            text,
            r'check_secret "CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS"\s+"\$V_CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS"\s+"[^"]+"',
        )

    def test_identity_grants_the_api_the_byo_ring_only_in_byo_api(self):
        identity = TERRAFORM / "modules" / "identity"
        locals_source = (identity / "locals.tf").read_text(encoding="utf-8")
        self.assertRegex(
            locals_source,
            r"api\s*=\s*concat\(local\.app_secret_arns, var\.byo_keyring_enabled \? local\.byo_keyring_secret_arns : \[\]\)",
        )
        variables = (identity / "variables.tf").read_text(encoding="utf-8")
        self.assertRegex(variables, r'variable "byo_keyring_enabled"')


class EcsKeyringCheckRunnerTests(_ShellStepTestCase):
    """AWS #231: run the real keyring runner against a stub aws CLI."""

    TASK = "arn:aws:ecs:us-east-1:111111111111:task/test/456"
    DEFINITION = "arn:aws:ecs:us-east-1:111111111111:task-definition/test-keyring-check:3"

    def run_check(self, scenario, label="keyring-check", **overrides):
        self.stub("aws", """\
printf '%s\\n' "$*" >> "$CALLS"
shift 2  # explicit --region
case "$1 $2 $3" in
  "ecs run-task --cluster")
    case "$SCENARIO" in
      denied) exit 254 ;;
      launch-failure) echo '{"tasks":[],"failures":[{"reason":"capacity"}]}' ;;
      *) printf '{"tasks":[{"taskArn":"%s"}],"failures":[]}\\n' "$TASK" ;;
    esac ;;
  "ecs wait tasks-stopped")
    [[ "$SCENARIO" != "timeout" ]] ;;
  "ecs describe-tasks --cluster")
    DEF="$KEYRING_CHECK_TASK_DEFINITION"
    case "$SCENARIO" in
      nonzero) CODE=',"exitCode":2' ;;
      no-exit) CODE='' ;;
      wrong-revision) DEF=unapproved; CODE=',"exitCode":0' ;;
      *) CODE=',"exitCode":0' ;;
    esac
    printf '{"tasks":[{"taskArn":"%s","taskDefinitionArn":"%s","lastStatus":"STOPPED","containers":[{"name":"%s"%s}]}],"failures":[]}\\n' "$TASK" "$DEF" "$KEYRING_CHECK_CONTAINER" "$CODE" ;;
  "ecs stop-task --cluster") ;;
  *) exit 111 ;;
esac
""")
        calls = self.bin / "calls"
        calls.write_text("", encoding="utf-8")
        result = self.run_script('bash "$RUNNER"', {
            "CALLS": str(calls),
            "SCENARIO": scenario,
            "RUNNER": str(ROOT / "scripts" / "ci" / "run_ecs_keyring_check.sh"),
            "TASK": self.TASK,
            "KEYRING_CHECK_REGION": "us-east-1",
            "KEYRING_CHECK_CLUSTER": "test",
            "KEYRING_CHECK_TASK_DEFINITION": self.DEFINITION,
            "KEYRING_CHECK_CONTAINER": "cna-keyring-check",
            "KEYRING_CHECK_RUN_ID": "123456",
            "GITHUB_RUN_ID": "123456",
            "KEYRING_CHECK_SUBNETS": "subnet-a,subnet-b",
            "KEYRING_CHECK_SECURITY_GROUP": "sg-a",
            "KEYRING_CHECK_PROJECT": "test",
            "KEYRING_CHECK_LOG_GROUP": "/ecs/test/web",
            "KEYRING_CHECK_TOKEN": "synthetic-id",
            "KEYRING_CHECK_LABEL": label,
            **overrides,
        })
        return result, calls.read_text(encoding="utf-8")

    def test_only_a_clean_exit_passes(self):
        for label, message in (
            ("keyring-check", "Cloud and BYO keyrings are valid and disjoint."),
            ("byo-readiness", "Every stored BYO value decrypts with the BYO keyring alone."),
        ):
            with self.subTest(label=label):
                result, calls = self.run_check("success", label=label)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(message, result.stdout)
                self.assertIn(f"--task-definition {self.DEFINITION}", calls)
                self.assertIn("assignPublicIp=DISABLED", calls)
                self.assertIn("--client-token synthetic-id", calls)
                self.assertIn(f"--started-by 210-{label}-123456", calls)
                self.assertLess(calls.index("ecs wait"), calls.index("ecs describe-tasks"))
                self.assertNotIn("stop-task", calls)

    def test_run_id_and_label_are_checked_before_any_aws_call(self):
        for overrides, error in (
            ({"GITHUB_RUN_ID": "123457"}, "does not match this GitHub Actions run"),
            ({"KEYRING_CHECK_RUN_ID": "0"}, "does not match this GitHub Actions run"),
            ({"KEYRING_CHECK_LABEL": "migrate"}, "Unknown keyring gate"),
        ):
            with self.subTest(overrides=overrides):
                result, calls = self.run_check("success", **overrides)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(error, result.stderr)
                self.assertEqual(calls, "")

    def test_failure_never_signals_success(self):
        for scenario in ("denied", "launch-failure", "timeout", "nonzero", "no-exit", "wrong-revision"):
            with self.subTest(scenario=scenario):
                result, calls = self.run_check(scenario)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn("valid and disjoint", result.stdout)
                if scenario == "timeout":
                    self.assertEqual(calls.count("ecs wait tasks-stopped"), 3)
                    self.assertNotIn("ecs describe-tasks", calls)
                    # Only a task the waiter never saw stop is stopped.
                    self.assertIn(f"ecs stop-task --cluster test --task {self.TASK}", calls)
                else:
                    self.assertNotIn("ecs stop-task", calls)


class RegistryCatalogV2Tests(_ShellStepTestCase):
    """AWS #174: the core's digest-only registry catalog v2 (core #355).

    With VENDOR_ECR_REPOSITORY set, 210 and 220 pull from the vendor ECR
    repository and verify the copy there; Docker Hub is used only when it is
    unset or by the explicit IMAGE_REGISTRY_FALLBACK=dockerhub. These guard the
    wiring; scripts/ci/test_image_registry.sh covers the script itself.
    """

    ECR = "123456789012.dkr.ecr.us-east-1.amazonaws.com/vendor/cna"
    DOCKERHUB_STEPS = ("Validate Docker Hub image pull access", "Verify image signatures and provenance")

    def test_210_picks_one_registry_and_verifies_the_images_in_it(self):
        names = job_step_names("210-deploy.yml", "policy-gates")
        resolve = workflow_step("210-deploy.yml", "policy-gates", "Resolve the image registry (catalog v2)")
        self.assertEqual(resolve["env"]["VENDOR_ECR_REPOSITORY"], "${{ vars.VENDOR_ECR_REPOSITORY }}")
        self.assertEqual(resolve["env"]["IMAGE_REGISTRY_FALLBACK"], "${{ vars.IMAGE_REGISTRY_FALLBACK }}")
        for name in self.DOCKERHUB_STEPS:
            with self.subTest(step=name):
                self.assertLess(names.index(resolve["name"]), names.index(name))
                step = workflow_step("210-deploy.yml", "policy-gates", name)
                self.assertEqual(step["if"], "steps.image_registry.outputs.repository == ''")
        ecr = workflow_step("210-deploy.yml", "policy-gates", "Verify the ECR copies, SBOMs, signatures and provenance")
        self.assertEqual(ecr["if"], "steps.image_registry.outputs.repository != ''")
        for role in ("api", "web", "migrator"):
            self.assertRegex(ecr["run"], rf'"\$REGISTRY" verify {role}\s+"\$EFFECTIVE_{role.upper()}_IMAGE"')

    def test_210_plans_and_records_the_verified_registry(self):
        steps = (
            ("plan", "${{ needs.policy-gates.outputs.image_repository }}"),
            ("apply_platform", "${{ needs.plan.outputs.image_repository }}"),
            ("apply", "${{ needs.plan.outputs.image_repository }}"),
        )
        workflow = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))
        for job, source in steps:
            with self.subTest(job=job):
                plans = [s for s in workflow["jobs"][job]["steps"] if "TF_VAR_image_repository" in str(s.get("run", ""))]
                self.assertEqual(len(plans), 1)
                for step in plans:
                    self.assertEqual(step["env"]["IMAGE_REPOSITORY"], source)
                    self.assertIn('export TF_VAR_image_repository="$IMAGE_REPOSITORY"', step["run"])
        manifest = next(
            s for j in workflow["jobs"].values() for s in j.get("steps", []) if s.get("name") == "Create deployment manifest"
        )
        self.assertIn("image_repository: $image_repository", manifest["run"])

    def test_docker_hub_mode_checks_the_catalog_v2_sbom(self):
        # The shared signature step checks no SBOM; this one does, only in
        # Docker Hub mode, after the `docker login` the signature path performs
        # and with the core-read token check_web_tls_floor.py --sbom-required
        # needs to find the catalog entry that decides whether one is owed.
        name = "Verify the Docker Hub SBOMs (catalog v2)"
        cases = (
            ("210-deploy.yml", "policy-gates", "Validate Docker Hub image pull access",
             {"api": "$EFFECTIVE_API_IMAGE", "web": "$EFFECTIVE_WEB_IMAGE", "migrator": "$EFFECTIVE_MIGRATOR_IMAGE"}),
            ("220-fast-redeploy.yml", "refresh", "Verify image signatures and provenance",
             {"api": "$INPUT_API_IMAGE", "web": "$INPUT_WEB_IMAGE"}),
        )
        for file, job, login, roles in cases:
            with self.subTest(workflow=file):
                steps = yaml.safe_load((WORKFLOWS / file).read_text(encoding="utf-8"))["jobs"][job]["steps"]
                index = {s.get("name"): i for i, s in enumerate(steps)}
                token = next(i for i, s in enumerate(steps) if s.get("id") == "core-token")
                step = steps[index[name]]
                self.assertEqual(step["if"], "steps.image_registry.outputs.repository == ''")
                self.assertEqual(step["env"]["GH_TOKEN"], "${{ steps.core-token.outputs.token }}")
                self.assertEqual(step["env"]["CORE_OWNER"], "${{ vars.CORE_OWNER }}")
                self.assertEqual(step["env"]["CORE_REPO"], "${{ vars.CORE_REPO }}")
                self.assertIn("docker login", steps[index[login]]["run"])
                for before in (index["Resolve the image registry (catalog v2)"], index[login],
                               index["Verify image signatures and provenance"], token):
                    self.assertLess(before, index[name])
                calls = re.findall(
                    r"(?:image_registry\.sh|\"\$REGISTRY\")\s+sbom-check\s+(\w+)\s+\"([^\"]+)\"", step["run"]
                )
                self.assertEqual(dict(calls), roles)
                if '"$REGISTRY"' in step["run"]:
                    self.assertRegex(step["run"], r'REGISTRY="\$GITHUB_WORKSPACE/scripts/ci/image_registry\.sh"')
                if file.startswith("220"):
                    for role, variable in roles.items():
                        self.assertEqual(step["env"][variable[1:]], f"${{{{ inputs.{role}_image }}}}")
                        # Either image is optional in 220; an empty one is skipped, not checked.
                        self.assertRegex(step["run"], rf'\[ -z "\{variable}" \] \|\| \S*image_registry\.sh sbom-check {role} ')

    def test_drift_plans_use_the_recorded_registry(self):
        for name in ("350-drift-dev.yml", "360-drift-prod.yml"):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                self.assertIn("export TF_VAR_image_repository=\"$(catalog_value '.image_repository' \"\")\"", text)

    def test_the_deploy_role_ecr_read_follows_the_repository_variable(self):
        # The deploy role's vendor ECR read comes from the standing
        # VENDOR_ECR_REPOSITORY, never from a release record: a Docker Hub
        # rollback or fallback must not withdraw (or plan away) the grant.
        expected = "${{ vars.VENDOR_ECR_REPOSITORY }}"
        planners = {p.name for p in WORKFLOWS.glob("*.yml")
                    if "TF_VAR_image_repository" in p.read_text(encoding="utf-8")}
        self.assertTrue({"210-deploy.yml", "330-teardown.yml", "350-drift-dev.yml", "360-drift-prod.yml"} <= planners)
        for name in sorted(planners):
            with self.subTest(workflow=name):
                text = (WORKFLOWS / name).read_text(encoding="utf-8")
                workflow = yaml.safe_load(text)
                self.assertEqual(workflow["env"]["TF_VAR_vendor_image_repository"], expected)
                # Declared once, at the top: no job, step or `export` overrides it.
                self.assertEqual(text.count("TF_VAR_vendor_image_repository"), 1)
                self.assertNotIn("vendor_image_repository'", text)
                self.assertNotIn(".vendor_image_repository", text)
        for env in ("dev", "prod"):
            with self.subTest(root=env):
                main = (TERRAFORM / "environments" / env / "workload" / "main.tf").read_text(encoding="utf-8")
                identity = re.search(r'module "identity" \{(.*?)\n\}', main, re.S)
                self.assertIsNotNone(identity)
                self.assertRegex(identity.group(1), r"(?m)^\s*vendor_image_repository\s*=\s*var\.vendor_image_repository\s*$")

    def test_220_resolves_the_registry_and_swaps_the_verified_reference(self):
        file = "220-fast-redeploy.yml"
        names = job_step_names(file, "refresh")
        resolve = "Resolve the image registry (catalog v2)"
        pull = "Verify the ECR copies and resolve the pull references"
        self.assertLess(names.index(resolve), names.index("Verify image signatures and provenance"))
        hub = workflow_step(file, "refresh", "Verify image signatures and provenance")
        self.assertEqual(hub["if"], "steps.image_registry.outputs.repository == ''")
        for before in ("Configure AWS credentials (OIDC)", "Protect the deployed BYO AI configuration",
                       "Verify the replacement web image against the deployed TLS mode"):
            self.assertLess(names.index(before), names.index(pull))
        for role in ("api", "web"):
            self.assertLess(names.index(pull), names.index(f"Update cna-{role} image"))
            update = workflow_step(file, "refresh", f"Update cna-{role} image")
            self.assertEqual(update["env"]["IMAGE"], f"${{{{ steps.pull_refs.outputs.{role}_image }}}}")

    def pull_refs(self, repository, live_api, *, api="", web=""):
        workspace = self.bin / "ws"
        (workspace / "scripts" / "ci").mkdir(parents=True, exist_ok=True)
        calls = self.bin / "calls.log"
        calls.unlink(missing_ok=True)
        registry = workspace / "scripts" / "ci" / "image_registry.sh"
        registry.write_text(
            "#!/usr/bin/env bash\n"
            f'echo "$*" >> "{calls.as_posix()}"\n'
            'if [ "$1" = effective-ref ]; then\n'
            '  if [ -n "$3" ]; then echo "$3:${2#*/cna:}"; else echo "$2"; fi\n'
            "fi\n",
            encoding="utf-8",
            newline="\n",
        )
        registry.chmod(0o755)
        self.stub(
            "aws",
            "printf '[{\"name\":\"cna-api\",\"image\":\"%s\"},{\"name\":\"cna-web\",\"image\":\"%s\"}]' "
            f"'{live_api}' '{live_api.replace('api-', 'web-')}'\n",
        )
        output = self.bin / "out"
        output.write_text("", encoding="utf-8")
        result = self.run_script(
            workflow_step("220-fast-redeploy.yml", "refresh", "Verify the ECR copies and resolve the pull references")["run"],
            {
                "GITHUB_WORKSPACE": workspace.as_posix(),
                "GITHUB_OUTPUT": output.as_posix(),
                "IMAGE_REPOSITORY": repository,
                "INPUT_API_IMAGE": api,
                "INPUT_WEB_IMAGE": web,
                "API_TASK_DEFINITION": "arn:aws:ecs:us-east-1:123456789012:task-definition/api:1",
                "WEB_TASK_DEFINITION": "arn:aws:ecs:us-east-1:123456789012:task-definition/web:1",
            },
        )
        log = calls.read_text(encoding="utf-8") if calls.exists() else ""
        return result, output.read_text(encoding="utf-8"), log

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_220_pull_references_follow_the_live_registry(self):
        api = pinned("api", "a")
        tail = api.split("/cna:", 1)[1]
        with self.subTest("docker hub to docker hub"):
            result, out, log = self.pull_refs("", api, api=api)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(f"api_image={api}", out)
            self.assertNotIn("verify", log)
        with self.subTest("ecr to ecr is verified"):
            result, out, log = self.pull_refs(self.ECR, f"{self.ECR}:{tail}", api=api)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(f"api_image={self.ECR}:{tail}", out)
            self.assertIn(f"login {self.ECR}", log)
            self.assertIn(f"verify api {api} {self.ECR}", log)
        with self.subTest("docker hub to ecr is refused"):
            result, out, log = self.pull_refs(self.ECR, api, api=api)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("api_image=", out)
        with self.subTest("ecr to docker hub is refused"):
            result, out, _ = self.pull_refs("", f"{self.ECR}:{tail}", api=api)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn("api_image=", out)

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_320_reads_v2_and_refuses_a_malformed_one(self):
        namespace = "example"
        image = f"docker.io/{namespace}/cna:sha-abcdef1"
        v2 = {
            "schema_version": 2,
            "sha_tag": "sha-abcdef1",
            "images": {"cli": image},
            "digests": {"cli": f"docker.io/{namespace}/cna@sha256:" + "1" * 64},
            "registries": {"dockerhub": f"docker.io/{namespace}/cna", "ecr": self.ECR},
            "evidence": {
                "role_annotation": True,
                "provenance": "slsaprovenance02",
                "sbom": "buildkit-spdx",
                "signature_storage": "oci-referrers",
            },
        }

        def variant(change):
            manifest = json.loads(json.dumps(v2))
            change(manifest)
            return manifest

        cases = (
            ("v2", v2, {}, 0),
            ("v2 without ecr", variant(lambda m: m["registries"].pop("ecr")), {}, 0),
            ("v3", variant(lambda m: m.__setitem__("schema_version", 3)), {}, 1),
            ("no sbom evidence", variant(lambda m: m["evidence"].pop("sbom")), {}, 1),
            ("foreign dockerhub", variant(lambda m: m["registries"].__setitem__("dockerhub", "docker.io/attacker/cna")), {}, 1),
            ("bad ecr", variant(lambda m: m["registries"].__setitem__("ecr", "ecr.example.com/cna")), {}, 1),
            ("unknown registry", variant(lambda m: m["registries"].__setitem__("gcr", "gcr.io/x/cna")), {}, 1),
        )
        workflow = yaml.safe_load((WORKFLOWS / "320-publish-portal.yml").read_text(encoding="utf-8"))
        script = next(s for s in workflow["jobs"]["publish"]["steps"] if s.get("id") == "resolve")["run"]
        for label, manifest, extra, expected in cases:
            with self.subTest(manifest=label):
                path = self.bin / "latest-build.json"
                path.write_text(json.dumps(manifest), encoding="utf-8")
                github_env = self.bin / "github_env"
                github_env.write_text("", encoding="utf-8")
                github_output = self.bin / "github_output"
                github_output.write_text("", encoding="utf-8")
                result = self.run_script(
                    script,
                    {
                        "MANIFEST_PATH": path.as_posix(),
                        "DOCKERHUB_NAMESPACE": namespace,
                        "IMAGE_REPOSITORY": "cna",
                        "REQUESTED_TAG": "",
                        "GITHUB_ENV": github_env.as_posix(),
                        "GITHUB_OUTPUT": github_output.as_posix(),
                        **extra,
                    },
                )
                self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                if expected == 0:
                    self.assertEqual(github_output.read_text(encoding="utf-8"), "schema_version=2\n")

    def publish_registry(self, env, schema="2"):
        """Run 320's registry resolution and CLI copy check with a stubbed image_registry.sh."""
        workspace = self.bin / "ws"
        (workspace / "scripts" / "ci").mkdir(parents=True, exist_ok=True)
        calls = self.bin / "calls.log"
        calls.unlink(missing_ok=True)
        real = (ROOT / "scripts" / "ci" / "image_registry.sh").as_posix()
        registry = workspace / "scripts" / "ci" / "image_registry.sh"
        registry.write_text(
            "#!/usr/bin/env bash\n"
            f'echo "$*" >> "{calls.as_posix()}"\n'
            f'case "$1" in resolve-repository|effective-ref) exec bash "{real}" "$@" ;; esac\n',
            encoding="utf-8",
            newline="\n",
        )
        registry.chmod(0o755)
        output, github_env = self.bin / "out", self.bin / "env"
        output.write_text("", encoding="utf-8")
        github_env.write_text("", encoding="utf-8")
        cli = "docker.io/example/cna:sha-abcdef1@sha256:" + "1" * 64
        base = {"GITHUB_WORKSPACE": workspace.as_posix(), "GITHUB_OUTPUT": output.as_posix(),
                "GITHUB_ENV": github_env.as_posix(), "CLI_IMAGE": cli, "VENDOR_ECR_REPOSITORY": "",
                "IMAGE_REGISTRY_FALLBACK": "", "REGISTRY_FALLBACK_INPUT": "", **env}
        resolve = publish_step(lambda s: s.get("id") == "image_registry", "that resolves the registry")
        first = self.run_script(resolve["run"], base)
        outputs = dict(line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines())
        check = publish_step(lambda s: s.get("name") == "Verify the CLI copy and its SBOM (catalog v2)", "that checks the copy")
        second = self.run_script(check["run"], dict(base, VENDOR_REPOSITORY=outputs.get("repository", ""), SCHEMA_VERSION=schema))
        log = calls.read_text(encoding="utf-8") if calls.exists() else ""
        return first, second, outputs, github_env.read_text(encoding="utf-8"), log

    @unittest.skipUnless(shutil.which("jq"), "jq is not installed (GitHub-hosted runners have it)")
    def test_320_runs_the_cli_from_the_verified_ecr_copy(self):
        tail = "cna:sha-abcdef1@sha256:" + "1" * 64
        with self.subTest("ecr"):
            first, second, outputs, env, log = self.publish_registry({"VENDOR_ECR_REPOSITORY": self.ECR})
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(outputs["repository"], self.ECR)
            self.assertEqual(outputs["region"], "us-east-1")
            policy = json.loads(outputs["session_policy"])
            self.assertEqual(
                [s["Resource"] for s in policy["Statement"]],
                ["*", "arn:aws:ecr:us-east-1:123456789012:repository/vendor/cna"],
            )
            self.assertEqual(policy["Statement"][0]["Action"], "ecr:GetAuthorizationToken")
            # Exactly the five repository reads the deploy role holds
            # (test_deploy_role_least_privilege.py); one more is a widening.
            actions = policy["Statement"][1]["Action"]
            self.assertIsInstance(actions, list)
            self.assertEqual(len(actions), len(set(actions)))
            self.assertEqual(set(actions), {
                "ecr:BatchGetImage", "ecr:DescribeImages", "ecr:ListImages",
                "ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer",
            })
            self.assertIn(f"verify-sbom cli {self.ECR[:-4]}/{tail}", log)
            self.assertEqual(env, f"CLI_IMAGE={self.ECR[:-4]}/{tail}\n")
        for label, extra in (("input", {"REGISTRY_FALLBACK_INPUT": "dockerhub"}),
                             ("variable", {"IMAGE_REGISTRY_FALLBACK": "dockerhub"})):
            with self.subTest(f"fallback by {label}"):
                first, second, outputs, env, log = self.publish_registry({"VENDOR_ECR_REPOSITORY": self.ECR, **extra})
                self.assertEqual((first.returncode, second.returncode), (0, 0), first.stderr + second.stderr)
                self.assertEqual(outputs, {"repository": ""})
                self.assertIn("verify-sbom cli docker.io/example/" + tail, log)
                self.assertEqual(env, "")
        with self.subTest("docker hub, catalog v1"):
            first, second, outputs, env, log = self.publish_registry({}, schema="1")
            self.assertEqual((first.returncode, second.returncode), (0, 0))
            self.assertNotIn("verify-sbom", log)
        with self.subTest("unknown fallback value"):
            first, *_ = self.publish_registry({"REGISTRY_FALLBACK_INPUT": "acr"})
            self.assertNotEqual(first.returncode, 0)

    def test_320_wires_the_ecr_session_login_and_shared_check(self):
        steps = publish_steps()
        names = [s.get("name") for s in steps]
        session = publish_step(lambda s: s.get("id") == "ecr_session", "that opens the ECR read session")
        self.assertEqual(session["if"], "steps.image_registry.outputs.repository != ''")
        self.assertEqual(session["with"]["role-to-assume"], "${{ secrets.AWS_DEPLOY_ROLE_ARN }}")
        self.assertEqual(session["with"]["inline-session-policy"], "${{ steps.image_registry.outputs.session_policy }}")
        self.assertEqual(str(session["with"]["output-env-credentials"]).lower(), "false")
        hub = publish_step(lambda s: s.get("name") == "Log in to Docker Hub", "that logs in to Docker Hub")
        self.assertEqual(hub["if"], "steps.image_registry.outputs.repository == ''")
        order = [names.index(n) for n in (
            "Verify the bundle attestation", "Resolve the image registry (catalog v2)",
            "Configure the ECR read session (OIDC)", "Log in to the vendor ECR repository",
            "Verify the CLI copy and its SBOM (catalog v2)", "Verify image signature and provenance",
            "Pull CNA image", "Configure AWS credentials (OIDC)",
        )]
        self.assertEqual(order, sorted(order))
        fallback = publish_workflow()[True]["workflow_dispatch"]["inputs"]["registry_fallback"]
        self.assertEqual((fallback["type"], fallback["default"], fallback["options"]), ("choice", "none", ["none", "dockerhub"]))

    def test_registry_fallback_is_a_shared_per_run_input(self):
        """The contract's explicit per-run fallback (AWS #174, Azure #134): the
        same input as the Azure sibling on 210 (dispatch and call), 220 and
        320, wired into every registry resolution next to the standing
        variable. 230 does not pass it, so a call gets the `none` default."""
        for file in ("210-deploy.yml", "220-fast-redeploy.yml", "320-publish-portal.yml"):
            workflow = yaml.safe_load((WORKFLOWS / file).read_text(encoding="utf-8"))
            spec = workflow[True]["workflow_dispatch"]["inputs"]["registry_fallback"]
            with self.subTest(workflow=file):
                self.assertEqual(spec["type"], "choice")
                self.assertEqual(spec["options"], ["none", "dockerhub"])
                self.assertEqual(spec["default"], "none")
                self.assertFalse(spec["required"])
                resolves = [
                    s for j in workflow["jobs"].values() for s in j.get("steps", [])
                    if "image_registry.sh resolve-repository" in str(s.get("run", ""))
                ]
                self.assertEqual(len(resolves), 1)
                self.assertEqual(resolves[0]["env"]["REGISTRY_FALLBACK_INPUT"], "${{ inputs.registry_fallback }}")
                self.assertEqual(resolves[0]["env"]["IMAGE_REGISTRY_FALLBACK"], "${{ vars.IMAGE_REGISTRY_FALLBACK }}")
        call = yaml.safe_load((WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8"))[True]["workflow_call"]["inputs"]
        self.assertEqual(call["registry_fallback"], {"required": False, "default": "none", "type": "string"})
        update = (WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8")
        self.assertNotIn("registry_fallback", update)


BYO_EXIT_GUARD_SCRIPT = "scripts/ci/refuse_byo_api_exit.py"
BYO_EXIT_GUARD_STEP = "Refuse leaving byo-api before the BYO credentials are confirmed removed"
BYO_EXIT_RECHECK_STEP = "Refuse leaving byo-api unless the BYO exit is still confirmed"
BYO_MARKER_CLEAR_STEP = "Clear the BYO marker once no web or api task runs byo-api"
BYO_MARKER_DRAIN_STEP = "Wait until no web or api task runs byo-api"


class ByoExitGuardWiringTests(unittest.TestCase):
    """AWS #243: 210 refuses byo-api -> saas before the platform apply until
    CNA_BYO_EXIT_CONFIRMED is `true`; 230 replays the recorded mode."""

    def _assert_guard_step(self, step):
        self.assertEqual(
            step["working-directory"], "infra/terraform/environments/${{ inputs.environment }}/workload"
        )
        self.assertIn("set -euo pipefail", step["run"])
        self.assertIn(f'terraform state pull | python3 "$GITHUB_WORKSPACE/{BYO_EXIT_GUARD_SCRIPT}"', step["run"])
        self.assertEqual(
            step["env"],
            {
                "AI_MODE": "${{ inputs.ai_mode }}",
                "CNA_BYO_EXIT_CONFIRMED": "${{ vars.CNA_BYO_EXIT_CONFIRMED }}",
                "CATALOG_FILE": "${{ github.workspace }}/.deployment-catalog/${{ inputs.environment }}/latest.json",
                "STATE_LABEL": "${{ inputs.environment }}/workload",
            },
            "the confirmation is a repository or environment variable, never a dispatch input or a secret",
        )
        self.assertNotIn("if", step, "the guard runs in every mode so a malformed value always fails")
        self.assertNotIn("continue-on-error", step, "a refusal must fail the run, not annotate it")

    def test_readme_recreates_the_marker_before_a_snapshot_restore(self):
        """#245 review: a restored snapshot can bring BYO credentials back after the marker was cleared."""
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        put = "aws ssm put-parameter --name /<name prefix>/byo-api-active"
        self.assertGreaterEqual(readme.count(put), 2, "both the 330 restore notes and 'Leaving byo-api'")
        leaving = readme[readme.index("Recreate the marker before any snapshot restore") :]
        self.assertIn(put, leaving[:800])
        restore = readme[readme.index("credentials the restored database holds can no longer be decrypted") :]
        self.assertIn(put, restore[:600])

    def test_the_guard_reads_state_and_catalog_before_the_platform_apply(self):
        steps = _steps(_deploy_workflow()["jobs"][PUBLISHING_JOB])
        names = [step.get("name") for step in steps]
        self.assertEqual(names.count(BYO_EXIT_GUARD_STEP), 1)
        guard = names.index(BYO_EXIT_GUARD_STEP)
        self.assertGreater(guard, names.index("Terraform init"))
        self.assertGreater(
            guard,
            names.index("Refuse an AI mode change before the previous credential keys are retired"),
            "the read-only #181 mode-change guard runs first, so a release it refuses writes no BYO marker",
        )
        self.assertLess(guard, names.index("Terraform apply (platform)"))
        self._assert_guard_step(steps[guard])

    def test_the_apply_job_rechecks_the_confirmation_before_the_workload_apply(self):
        steps = _steps(_deploy_workflow()["jobs"][APPLYING_JOB])
        names = [step.get("name") for step in steps]
        self.assertEqual(names.count(BYO_EXIT_RECHECK_STEP), 1)
        recheck = names.index(BYO_EXIT_RECHECK_STEP)
        self.assertGreater(recheck, names.index("Refuse a workload plan the approval did not cover"))
        self.assertEqual(
            recheck + 1,
            names.index("Terraform apply (workload)"),
            "a revoked confirmation must stop the mode switch right before the workload apply",
        )
        self._assert_guard_step(steps[recheck])

    def test_the_recheck_precedes_every_step_that_changes_the_live_environment(self):
        """AWS #248, mirroring Azure #198/#200: the recheck runs after the job's
        approval, with no `if:`, before anything that changes the live environment.

        On AWS no step changes the environment ahead of `Terraform apply
        (workload)`: the database migration is not a workflow step but the
        one-off migrator task that modules/compute/migrations.tf runs inside
        that apply (scripts/ci/run_ecs_migrator.sh). So every step before the
        recheck must be read-only, and the migrator and every live change come
        after it."""
        job = _deploy_workflow()["jobs"][APPLYING_JOB]
        self.assertEqual(
            job.get("environment"),
            "${{ inputs.environment == 'prod' && 'hub' || inputs.environment }}",
            "the recheck runs after the job's approval gate (prod: hub)",
        )
        steps = _steps(job)
        names = [step.get("name") for step in steps]
        recheck = names.index(BYO_EXIT_RECHECK_STEP)
        self.assertNotIn("if", steps[recheck])
        self.assertLess(recheck, names.index("Terraform apply (workload)"))
        read_only = {
            "Require a fresh 210 run",
            "Checkout",
            "Set up Terraform",
            "Validate distinct client environment accounts",
            "Configure AWS credentials (OIDC)",
            "Verify target account",
            "Resolve Terraform backend targets",
            "Terraform init",
            "Generate GitHub App Token",
            "Terraform plan (workload) — post-platform",
            "Refuse a workload plan the approval did not cover",
            "Refuse a workload plan that destroys protected data",
            "Refuse a workload plan that loses a credential key",
        }
        self.assertLessEqual(
            set(names[:recheck]),
            read_only,
            "a step that can change the live environment was added ahead of the BYO exit recheck",
        )
        changing = (
            "terraform apply",
            "run_ecs_migrator",
            "aws ecs run-task",
            "aws ecs update-service",
            "aws ssm put-parameter",
            "aws ssm delete-parameter",
            "aws rds",
            "aws s3 cp",
            "aws s3 sync",
            "aws secretsmanager put",
        )
        for step in steps[:recheck]:
            run = step.get("run", "").lower()
            for verb in changing:
                with self.subTest(step=step.get("name"), verb=verb):
                    self.assertNotIn(verb, run)
        migrations = (ROOT / "infra/terraform/modules/compute/migrations.tf").read_text(encoding="utf-8")
        self.assertIn("run_ecs_migrator.sh", migrations, "the migrator still runs inside the workload apply")

    def test_only_210_reads_the_confirmation(self):
        for path in sorted(WORKFLOWS.glob("*.yml")):
            text = path.read_text(encoding="utf-8")
            expected = 3 if path.name == "210-deploy.yml" else 0
            self.assertEqual(text.count("vars.CNA_BYO_EXIT_CONFIRMED"), expected, path.name)

    def test_230_replays_the_recorded_mode(self):
        update = (WORKFLOWS / "230-image-update.yml").read_text(encoding="utf-8")
        self.assertIn("AI_MODE=$(jq -r '.ai_mode // \"saas\"' \"$CATALOG\")", update)
        self.assertIn("ai_mode: ${{ needs.detect.outputs.dev_ai_mode }}", update)
        for literal in ("ai_mode: saas", "ai_mode: byo-api", "ai_mode: 'saas'", 'ai_mode: "saas"'):
            self.assertNotIn(literal, update, "230 must never pin a mode of its own")

    def test_210_drains_before_recording_and_clears_the_byo_marker_last(self):
        """AWS #245: on a saas release the verify job waits until no web or api
        task runs byo-api BEFORE the catalog is recorded, and removes the marker
        only after the catalog is committed and the provenance uploaded, as the
        job's last step, so a failed clear never loses a recorded release."""
        job = _deploy_workflow()["jobs"]["verify"]
        self.assertGreaterEqual(job["timeout-minutes"], 45, "room for the stabilise wait plus the 8-minute drain")
        steps = _steps(job)
        names = [step.get("name") for step in steps]
        self.assertEqual(names.count(BYO_MARKER_DRAIN_STEP), 1)
        self.assertEqual(names.count(BYO_MARKER_CLEAR_STEP), 1)
        drain = names.index(BYO_MARKER_DRAIN_STEP)
        clear = names.index(BYO_MARKER_CLEAR_STEP)
        self.assertGreater(drain, names.index("Wait for ECS services to stabilize"))
        self.assertGreater(drain, names.index("Derive workload names"))
        self.assertLess(drain, names.index("Persist release catalog entry"))
        self.assertGreater(clear, names.index("Commit release catalog"))
        self.assertGreater(clear, names.index("Upload deployment provenance artifact"))
        self.assertEqual(clear, len(steps) - 1)
        for index, command in ((drain, "drain"), (clear, "clear")):
            step = steps[index]
            self.assertEqual(step["if"], "inputs.ai_mode == 'saas'")
            self.assertEqual(step["run"].strip(), f'python3 "$GITHUB_WORKSPACE/{BYO_EXIT_GUARD_SCRIPT}" {command}')
            self.assertNotIn("continue-on-error", step, f"a failed {command} must fail the run")
        self.assertEqual(steps[clear]["env"]["CNA_BYO_EXIT_CONFIRMED"], "${{ vars.CNA_BYO_EXIT_CONFIRMED }}")

    def test_330_seeds_the_byo_marker_before_the_destroy(self):
        """AWS #245 review: an environment whose byo-api release predates the
        marker gets one before teardown destroys the services and the state."""
        steps = yaml.safe_load((WORKFLOWS / "330-teardown.yml").read_text(encoding="utf-8"))["jobs"]["terraform-destroy"]["steps"]
        names = [step.get("name") for step in steps]
        seed = names.index("Seed the lasting BYO marker before the destroy")
        self.assertGreater(seed, names.index("Record the deployed names from workload state"))
        self.assertLess(seed, names.index("Mark the destroy as started"))
        self.assertLess(seed, names.index("Terraform apply the workload destroy plan"))
        step = steps[seed]
        # Seeding must not depend on a planned destroy: an output-only byo-api
        # state plans none, and its record is still cleaned up afterwards.
        self.assertNotIn("if", step)
        self.assertIn(f'{BYO_EXIT_GUARD_SCRIPT}" seed', step["run"])
        self.assertNotIn(f'{BYO_EXIT_GUARD_SCRIPT}" seed || true', step["run"])
        self.assertIn("NEXT_NAME_PREFIX=", step["run"])
        self.assertIn("terraform state pull", step["run"])
        self.assertIn("CATALOG_FILE", step["env"])

    def test_330_reports_and_keeps_the_byo_marker(self):
        """AWS #245: teardown keeps the marker (a final snapshot can still hold
        BYO credentials); it only reports it, after the workload destroy."""
        text = (WORKFLOWS / "330-teardown.yml").read_text(encoding="utf-8")
        steps = yaml.safe_load(text)["jobs"]["terraform-destroy"]["steps"]
        names = [step.get("name") for step in steps]
        report = names.index("Report the lasting BYO marker (kept on teardown)")
        self.assertGreater(report, names.index("Terraform apply the workload destroy plan"))
        run = steps[report]["run"]
        self.assertEqual(run.count(f'{BYO_EXIT_GUARD_SCRIPT}" report'), 2)
        self.assertIn('NAME_PREFIX="$REPORT_PREFIX"', run)
        self.assertIn('NAME_PREFIX="$NEXT_PREFIX"', run)
        self.assertNotIn("delete-parameter", text)

    def test_the_deploy_role_may_touch_only_the_marker_parameter(self):
        """AWS #245: both deploy-policy copies grant the three SSM actions on
        the one marker parameter, and the bootstrap boundary allows them."""
        actions = '"ssm:GetParameter", "ssm:PutParameter", "ssm:DeleteParameter"'
        module = (ROOT / "infra/terraform/modules/identity/main.tf").read_text(encoding="utf-8")
        script = (ROOT / "scripts/Initialize-CnaAwsGitHubSecrets.ps1").read_text(encoding="utf-8")
        self.assertIn(f"Action   = [{actions}]", module)
        self.assertIn(":parameter/${var.name_prefix}/byo-api-active", module)
        self.assertIn(f"Action   = @({actions})", script)
        self.assertIn(":parameter/${namePrefix}/byo-api-active", script)
        for text in (module, script):
            self.assertEqual(text.count('Sid      = "ByoApiMarker"'), 1)
            self.assertNotIn('"ssm:*"', text)
        boundary = script.split("$boundaryPolicyDocument = ", 1)[1].split("\n}\n", 1)[0]
        ceiling = boundary.split('Sid      = "ByoApiMarkerCeiling"', 1)
        self.assertEqual(len(ceiling), 2, "the boundary scopes the marker actions in a statement of their own")
        statement = ceiling[1].split("},", 1)[0]
        self.assertIn(f"Action   = @({actions})", statement)
        self.assertIn(":parameter/${namePrefix}/byo-api-active", statement)
        self.assertNotIn('"*"', statement)
        self.assertEqual(boundary.count('"ssm:'), 3, "no SSM action anywhere else in the boundary (not under `*`)")

    def test_the_guard_names_match_the_compute_module(self):
        """The live ECS read finds the cluster and services Terraform names."""
        locals_tf = " ".join((ROOT / "infra/terraform/modules/compute/locals.tf").read_text(encoding="utf-8").split())
        for name in ('cluster_name = "${var.name_prefix}-cluster"', 'api_service_name = "${var.name_prefix}-api"',
                     'web_service_name = "${var.name_prefix}-web"'):
            self.assertIn(name, locals_tf)
        script = (ROOT / "scripts/ci/byo_api_live.py").read_text(encoding="utf-8")
        for fragment in ('f"{prefix}-cluster"', 'f"{prefix}-web"', 'f"{prefix}-api"', 'f"/{prefix}/byo-api-active"'):
            self.assertIn(fragment, script)

    def test_the_guard_regression_tests_run_in_300_validate(self):
        text = (WORKFLOWS / "300-validate.yml").read_text(encoding="utf-8")
        self.assertIn("python3 scripts/ci/test_refuse_byo_api_exit.py", text)


if __name__ == "__main__":
    unittest.main()
