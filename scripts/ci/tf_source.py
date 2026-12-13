"""One reader for the Terraform tree, shared by every guard that parses it.

AWS #140. Every guard under `scripts/ci/` that asserts a security property of
`infra/terraform` does it by reading the `.tf` files as text. That is cheap and
it has kept real regressions out, but a text reader is only as good as its
model of what Terraform itself reads. Three ways past such a reader were
confirmed by execution against this repository's guards before this module
existed -- each one left every guard green while Terraform saw something else:

1. A multi-line ``/* ... */`` comment. ``test_deploy_role_least_privilege``
   stripped only ``#``, so wrapping an ``aws_iam_role``'s
   ``permissions_boundary`` in a block comment removed the boundary from the
   configuration while the guard still read the line as live.
2. ``infra/terraform/.../zz_extra.tf.json``. Terraform accepts JSON as a
   first-class configuration format; a guard globbing ``*.tf`` never opens it.
   A database-tier egress rule to ``0.0.0.0/0`` declared this way was invisible
   to all fifteen guards.
3. ``infra/terraform/modules/identity/main_override.tf``. Terraform merges
   ``override.tf`` and ``*_override.tf`` over the files it has already read, so
   a guard that names ``main.tf`` is reading a file whose values no longer
   apply. An override granting ``"Action": "*"`` was invisible to all fifteen.
4. ``count = 0`` on a protective resource. A resource that is declared and
   never instantiated satisfies every guard that asks whether it is declared.

The answers here, in the same order:

1. `strip_comments` and `code_mask` are quote-, heredoc- and block-comment
   aware. The scanner walks the text once and classifies each character, so a
   ``"/*"`` inside a string literal is a string and a ``/auth/*`` inside a
   comment is a comment. A stripper written as a single regex gets this wrong
   in both directions -- Azure's first attempt swallowed whole files.
2. and 3. are refused rather than parsed: `forbidden_sources` lists any
   override or JSON configuration file, `terraform_files` raises on one, and
   `scripts/ci/test_terraform_source_integrity.py` fails the build for the
   whole tree. This appliance has no legitimate use for either format, so
   refusing them is both simpler and stronger than reading them.
4. `never_instantiated` reports a literal ``count = 0``, ``for_each = []`` or
   ``for_each = {}`` on any block; the same integrity guard fails on one.

Line endings are normalised to ``\n`` on every read: a guard whose anchors
assume CRLF is green on Windows and red on `ubuntu-latest`, and the other way
round. `.gitattributes` has pinned every checkout to LF since AWS #150, but
that governs checkouts, not the text a caller hands this module, so the
normalisation is kept.

`scripts/ci/test_tf_source.py` is this module's own regression suite and
`scripts/ci/test_terraform_guard_mutations.py` executes the four evasions above
against a sandboxed copy of the tree.
"""

import re
from pathlib import Path

__all__ = [
    "FORBIDDEN_PATTERNS",
    "ForbiddenTerraformSource",
    "code_mask",
    "forbidden_sources",
    "local_module_directories",
    "never_instantiated",
    "normalise_newlines",
    "read",
    "strip_comments",
    "terraform_files",
    "terraform_roots",
    "terraform_source_directories",
    "terraform_source_files_in",
]


class ForbiddenTerraformSource(AssertionError):
    """A configuration file in a format no guard in this repository reads."""


#: Configuration Terraform merges or parses that an HCL text reader does not
#: see. Refused outright: the appliance writes neither.
FORBIDDEN_PATTERNS = (
    "override.tf",
    "*_override.tf",
    "override.tf.json",
    "*_override.tf.json",
    "*.tf.json",
)


def normalise_newlines(text):
    """CRLF and lone CR become LF, so a `$` or a `\\n` anchor means one thing."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read(path):
    """The file as UTF-8 with normalised line endings."""
    return normalise_newlines(Path(path).read_text(encoding="utf-8"))


def _scan(text):
    """(mask, comment spans).

    The mask is True for every character that is HCL code and False inside a
    comment, a quoted string or a heredoc, so brace matching never counts a
    `{` that a comment or a string contains. The spans are the comments alone,
    so blanking them cannot damage a string that happens to hold a `#` or a
    `/*`.

    Adapted from `test_secret_origin_header._scan`, which is where this
    repository first got it right; it now lives here so that every guard gets
    the same reader instead of one per file.
    """
    mask = [True] * len(text)
    comments = []
    n = len(text)
    i = 0
    while i < n:
        c = text[i]
        is_comment = False
        if c == "#" or (c == "/" and text.startswith("//", i)):
            j = text.find("\n", i)
            j = n if j < 0 else j
            is_comment = True
        elif c == "/" and text.startswith("/*", i):
            j = text.find("*/", i + 2)
            # An unterminated /* runs to the end of the file, which is what
            # Terraform does too -- it is a parse error there and the whole
            # file is dead, so reading none of it as live is the safe reading.
            j = n if j < 0 else j + 2
            is_comment = True
        elif c == '"':
            j = i + 1
            while j < n:
                if text[j] == "\\":
                    j += 2
                    continue
                if text[j] == '"':
                    j += 1
                    break
                if text[j] == "\n":
                    break
                j += 1
        elif text.startswith("<<", i):
            opener = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n", text[i:])
            if not opener:
                i += 1
                continue
            closer = re.search(
                r"\n[ \t]*" + re.escape(opener.group(1)) + r"[ \t]*(\n|$)", text[i:]
            )
            j = i + (closer.end() if closer else n - i)
        else:
            i += 1
            continue
        end = min(j, n)
        for k in range(i, end):
            mask[k] = False
        if is_comment:
            comments.append((i, end))
        i = max(j, i + 1)
    return mask, comments


def code_mask(text):
    """True at every offset that is HCL code, False in comments and literals."""
    return _scan(text)[0]


def strip_comments(text):
    """The document with every comment, and only comments, replaced by spaces.

    Offsets and line numbers are preserved, so nothing that was not code reads
    as code and a reported line number still points at the right line.
    """
    characters = list(text)
    for start, end in _scan(text)[1]:
        for k in range(start, end):
            if characters[k] != "\n":
                characters[k] = " "
    return "".join(characters)


def forbidden_sources(directory):
    """Every override or JSON Terraform file under `directory`, sorted.

    `.terraform/` is skipped: it holds provider and module copies Terraform
    downloaded, not configuration anyone wrote here.
    """
    directory = Path(directory)
    if not directory.is_dir():
        return []
    found = set()
    for pattern in FORBIDDEN_PATTERNS:
        for path in directory.rglob(pattern):
            if ".terraform" in path.parts or not path.is_file():
                continue
            found.add(path)
    return sorted(found)


def forbidden_source_findings(directory, root=None):
    """One sentence per forbidden file, naming why it is refused."""
    root = Path(root) if root is not None else Path(directory)
    findings = []
    for path in forbidden_sources(directory):
        try:
            where = path.relative_to(root).as_posix()
        except ValueError:
            where = path.as_posix()
        if path.name.endswith(".tf.json"):
            why = (
                "Terraform parses .tf.json as configuration; every guard in "
                "scripts/ci/ reads HCL text and would never open it, so a "
                "resource declared here is unreviewed by all of them"
            )
        else:
            why = (
                "Terraform merges an override file over the files it has "
                "already read, so a guard that reads the overridden file is "
                "asserting against values that no longer apply"
            )
        findings.append(f"{where}: {why}.")
    return findings


def terraform_files(directory):
    """Every `.tf` file under `directory`, sorted, excluding `.terraform/`.

    Raises `ForbiddenTerraformSource` when the tree also holds configuration
    this reader cannot see. Failing here is deliberate: a guard that quietly
    skipped such a file would report a green tree it had not read.
    """
    directory = Path(directory)
    findings = forbidden_source_findings(directory, root=directory.parent)
    if findings:
        raise ForbiddenTerraformSource(
            "the Terraform tree holds configuration no guard in scripts/ci/ "
            "reads, so no guard's result covers the whole configuration:\n  "
            + "\n  ".join(findings)
        )
    return sorted(
        path
        for path in directory.rglob("*.tf")
        if path.is_file() and ".terraform" not in path.parts
    )


def terraform_sources(directory):
    """`{path relative to `directory`: normalised text}` for every `.tf`."""
    return {
        path.relative_to(directory).as_posix(): read(path)
        for path in terraform_files(directory)
    }


#: A block header: resource, data, module. These are the blocks whose
#: instantiation `count` and `for_each` control.
_BLOCK_HEADER = re.compile(
    r'(?m)^[ \t]*(?P<kind>resource|data|module)[ \t]+"(?P<first>[^"]+)"'
    r'(?:[ \t]+"(?P<second>[^"]+)")?[ \t]*\{'
)
#: `count = 0`, `for_each = []`, `for_each = {}` written as literals. A value
#: that is an expression is left to the human reader: this reports only the
#: forms that can never instantiate anything, so it never guesses.
_NEVER_COUNT = re.compile(r"(?m)^[ \t]*count[ \t]*=[ \t]*0[ \t]*$")
_NEVER_FOR_EACH = re.compile(r"(?m)^[ \t]*for_each[ \t]*=[ \t]*(\[[ \t]*\]|\{[ \t]*\})[ \t]*$")


def _matching_brace(text, mask, open_index):
    depth = 0
    for i in range(open_index, len(text)):
        if not mask[i]:
            continue
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return None


def blocks(text, header_pattern=_BLOCK_HEADER):
    """Yield (header match, body) for every top-level block that matches.

    Comments and string literals cannot open or close a block, because the
    brace matching walks the code mask rather than the raw text.
    """
    mask = code_mask(text)
    for match in header_pattern.finditer(text):
        if not mask[match.start()]:
            continue
        open_index = text.find("{", match.end() - 1)
        if open_index < 0 or not mask[open_index]:
            continue
        close_index = _matching_brace(text, mask, open_index)
        if close_index is None:
            continue
        yield match, text[open_index + 1 : close_index]


def never_instantiated(text, where=""):
    """Blocks carrying a literal `count = 0`, `for_each = []` or `{}`.

    The dangerous direction, and the reason this is a build failure rather
    than a lint: a guard that asks whether a protective resource is DECLARED
    is satisfied by a declaration that produces no instance. The configuration
    reads as protected and the account is not.
    """
    stripped = strip_comments(text)
    findings = []
    for match, body in blocks(stripped):
        if not (_NEVER_COUNT.search(body) or _NEVER_FOR_EACH.search(body)):
            continue
        label = ".".join(
            part for part in (match.group("kind"), match.group("first"), match.group("second")) if part
        )
        prefix = f"{where}: " if where else ""
        findings.append(
            f"{prefix}{label} is declared with a literal `count = 0` or an "
            "empty `for_each`, so it never instantiates. A guard that checks "
            "whether it is declared passes on a control that does not exist."
        )
    return findings


# ─── root discovery (AWS #149, mirroring Azure #109) ─────────────────────────
#
# A Terraform ROOT is a directory holding Terraform source that no other
# directory calls as a local module. It is the set `terraform init` is run in,
# the set that must carry a `.terraform.lock.hcl`, and the set `300-validate`
# must `fmt`-check and `validate`.
#
# It lives here, beside file discovery, because it was written twice: the
# AWS #138 lock-file guard in `test_workflow_regressions.py` discovered it from
# the tree while `300-validate.yml` enumerated four paths in a shell `for`
# loop. Nothing reconciled the two, so a new `environments/<env>/<stack>` would
# have been *required* to carry a lock file -- the guard discovers it -- and
# never `fmt`-checked or `validate`d, because the loop did not know it existed.
# The weaker treatment, applied silently, with the build green: the same shape
# as the `COSIGN_VERSION` pin that sat a release behind inside a job's `env:`
# while every guard stayed green. One rule, in one place, cannot disagree with
# itself; `scripts/ci/terraform_roots.py` is how a shell reaches it.
#
# `.tf.json` counts here, even though `terraform_files` above refuses the
# format outright. Discovery must SEE one for that refusal to be reached rather
# than stepped around: a root written in JSON is invisible to any `*.tf` glob,
# and an invisible root is one that neither the lock-file guard nor the
# validate loop ever asks about.

#: The repository, and the Terraform tree every discovery call defaults to.
ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "infra" / "terraform"

#: Every suffix Terraform loads as configuration from a directory. `.tf.json`
#: is not a convenience format: `terraform plan` reads it exactly like `.tf`.
TERRAFORM_SUFFIXES = (".tf", ".tf.json")

#: A local module reference, in HCL (`source = "../x"`) and in `.tf.json`
#: (`"source": "../x"`) alike. Only relative paths: a registry or git source
#: does not make a directory of this repository a module.
LOCAL_MODULE_SOURCE = re.compile(r'"?source"?\s*[:=]\s*"(\.[^"]*)"')


def terraform_source_directories(directory=None):
    """Every directory under `directory` holding Terraform source of any form.

    Unlike `terraform_files` this counts `.tf.json`, and it does not raise on
    a forbidden format: discovery has to see what Terraform sees before any
    guard can refuse it. Paths are resolved, so the set arithmetic below
    compares the same spelling on both sides.
    """
    base = TERRAFORM if directory is None else Path(directory)
    directories = set()
    if not base.is_dir():
        return directories
    for path in base.rglob("*"):
        if not path.is_file() or ".terraform" in path.parts:
            continue
        if path.name.endswith(TERRAFORM_SUFFIXES):
            directories.add(path.parent.resolve())
    return directories


def terraform_source_files_in(directory):
    """Terraform source directly in `directory`, `.tf` and `.tf.json` alike.

    One Terraform directory is one module or one root: it sees its own files
    and no others, so this is the non-recursive form. A guard reading "this
    root" wants it, and both forms live here so neither is spelled as a glob
    at a call site.
    """
    directory = Path(directory)
    if not directory.is_dir():
        return []
    return sorted(
        path
        for path in directory.iterdir()
        if path.is_file() and path.name.endswith(TERRAFORM_SUFFIXES)
    )


def local_module_directories(directory=None):
    """Directories that some other directory calls as a local module.

    Comments are removed first. The dangerous direction is a commented-out
    `source = "./x"`: left in, it would mark a real root as a module and
    excuse it from both a lock file and validation.
    """
    referenced = set()
    for source_directory in terraform_source_directories(directory):
        for path in terraform_source_files_in(source_directory):
            body = strip_comments(read(path))
            for relative in LOCAL_MODULE_SOURCE.findall(body):
                try:
                    referenced.add((source_directory / relative).resolve())
                except OSError:
                    continue
    return referenced


def terraform_roots(directory=None):
    """Every ROOT: a Terraform directory that nothing calls as a module.

    A directory that becomes unreferenced -- a module whose only caller was
    deleted, say -- turns into a root here and starts demanding a lock file
    and validation. That is a loud, correct failure: it is also no longer a
    module.
    """
    return sorted(
        terraform_source_directories(directory) - local_module_directories(directory)
    )
