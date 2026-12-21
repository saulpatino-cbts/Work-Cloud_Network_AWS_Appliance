"""No network or content-security rule in this repository names the hosted draw.io (AWS #154).

The core serves the draw.io editor from its own web image at `/drawio`
(core #183). Editing a diagram therefore needs no outbound access to
`*.diagrams.net`, and diagram content is not sent to a third-party editor.
An egress rule, firewall or proxy allow-list, WAF rule or content security
policy that names the hosted editor would re-open a path nothing needs. It
would also make the data-handling statement in README.md untrue.

This guard reads every Terraform, workflow and script file in this
repository (`infra/`, `.github/`, `scripts/`) and fails if any of them names
a `diagrams.net` host (wildcards such as `*.diagrams.net` included), a
`draw.io` URL (`https://*.draw.io` included) or a bare draw.io subdomain host
as a CSP source lists it (`embed.draw.io`, `*.draw.io`). Prose such as the optional
`CNA_DRAWIO_MCP_URL` ("draw.io MCP endpoint") does not match: the bare
product name "draw.io" names neither a subdomain host nor a URL. README.md and CHANGELOG.md are not
scanned; they document the decision and so must be able to name the domain.
Neither are the guards under scripts/ci/test_*.py, whose fixtures carry
the very strings a reintroduction would.

WHAT IT DOES NOT PROVE: anything live. It cannot see a rule added outside
this repository (a client firewall, an organisation-level egress policy) or
what the core's web image does at runtime.

Standard library only; no Terraform, no cloud.
"""

import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

#: The trees that hold rules: infrastructure, automation and the scripts
#: both call.
SCANNED_TREES = ("infra", ".github", "scripts")
#: Text files a rule or policy can live in.
SCANNED_SUFFIXES = frozenset(
    {
        ".tf",
        ".json",
        ".tfvars",
        ".hcl",
        ".yml",
        ".yaml",
        ".py",
        ".sh",
        ".ps1",
        ".psm1",
        ".psd1",
        ".conf",
        ".toml",
        ".txt",
    }
)
SKIPPED_DIRECTORIES = frozenset({".terraform", "__pycache__", ".git", "worktrees"})

#: Any host under diagrams.net (app., embed., viewer., www., the apex, or a
#: `*.` wildcard). For draw.io: any URL whose host is draw.io, a subdomain or a
#: `*.` wildcard, and any bare subdomain host as a CSP source lists it
#: (`embed.draw.io`, `*.draw.io`). The bare apex "draw.io" is the product's
#: name in prose and is not matched.
_LABELS = r"(?:(?:[a-z0-9-]+|\*)\.)"
HOSTED_EDITOR = re.compile(
    rf"(?i)(?<![\w-]){_LABELS}*diagrams\.net(?![\w-])"
    rf"|(?:(?:https?:)?//{_LABELS}*|(?<![\w.*-]){_LABELS}+)draw\.io(?![\w-])"
)


def is_guard_fixture(relative):
    """The CI guards under scripts/ci hold reintroductions as test fixtures
    (this file's self-tests, the mutation suite); they are not rules."""
    parts = relative.parts
    return parts[:2] == ("scripts", "ci") and relative.name.startswith("test_")


def scanned_files(root):
    """Every candidate file under the scanned trees, except this guard."""
    for tree in SCANNED_TREES:
        base = root / tree
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in SCANNED_SUFFIXES:
                continue
            if SKIPPED_DIRECTORIES.intersection(part for part in path.relative_to(root).parts):
                continue
            if is_guard_fixture(path.relative_to(root)):
                continue
            yield path


def findings(root):
    """`(relative path, line number, line)` for every line naming the hosted editor."""
    found = []
    for path in scanned_files(root):
        text = path.read_text(encoding="utf-8", errors="replace")
        for number, line in enumerate(text.splitlines(), start=1):
            if HOSTED_EDITOR.search(line):
                found.append((path.relative_to(root).as_posix(), number, line.strip()))
    return found


def terraform_file_count(root):
    """How many Terraform files the scan reached: zero means it saw nothing."""
    return sum(1 for path in scanned_files(root) if path.suffix == ".tf")


class NoThirdPartyDiagramEgressTests(unittest.TestCase):
    def test_the_scan_reaches_the_terraform(self):
        """Vacuity: a scan that found no Terraform would pass on anything."""
        self.assertGreater(
            terraform_file_count(ROOT),
            0,
            "no Terraform file was scanned under infra/; the guard is reading nothing",
        )

    def test_nothing_names_the_hosted_draw_io(self):
        found = findings(ROOT)
        self.assertEqual(
            found,
            [],
            "diagram editing is self-hosted at /drawio (AWS #154, core #183); these "
            "lines name the hosted editor, which nothing needs to reach:\n"
            + "\n".join(f"  {path}:{line}: {text}" for path, line, text in found),
        )


class SelfTests(unittest.TestCase):
    """The pattern catches the shapes a reintroduction would take, and only those."""

    REINTRODUCTIONS = (
        'cidr_ipv4 = null # allow egress to embed.diagrams.net\n',
        '"Content-Security-Policy": "frame-src https://embed.diagrams.net"\n',
        "content_security_policy = \"frame-src 'self' https://app.diagrams.net;\"\n",
        'ALLOWED_HOSTS: "viewer.diagrams.net,api.example.test"\n',
        "allow https://DIAGRAMS.NET\n",
        "frame-src https://www.draw.io\n",
        "connect-src //draw.io\n",
        "frame-src https://*.draw.io\n",
        "connect-src *.diagrams.net\n",
        "frame-src 'self' embed.draw.io;\n",
        "frame-src embed.diagrams.net\n",
        "connect-src *.draw.io\n",
        'allowed = ["app.draw.io"]\n',
    )
    ALLOWED = (
        'description = "draw.io MCP endpoint surfaced in cna-web."\n',
        "VAR_DRAWIO_MCP_URL: ${{ vars.CNA_DRAWIO_MCP_URL }}\n",
        "*.drawio.bak\n",
        "the self-hosted draw.io editor at /drawio\n",
        "notdiagrams.network\n",
        "mydiagrams.net-like\n",
        "Diagrams open in the draw.io editor.\n",
        "(draw.io)\n",
        "draw.io's own format\n",
        "a draw.io-compatible file\n",
    )

    def test_each_reintroduction_is_caught(self):
        for line in self.REINTRODUCTIONS:
            with self.subTest(line=line):
                self.assertIsNotNone(HOSTED_EDITOR.search(line), line)

    def test_prose_and_the_mcp_variable_are_not(self):
        for line in self.ALLOWED:
            with self.subTest(line=line):
                self.assertIsNone(HOSTED_EDITOR.search(line), line)

    def test_a_rule_in_any_scanned_tree_is_found(self):
        for tree, name in (
            ("infra/terraform/modules/network", "egress.tf"),
            (".github/workflows", "ci-example.yml"),
            ("scripts", "allow.ps1"),
        ):
            with self.subTest(tree=tree), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                target = root / tree / name
                target.parent.mkdir(parents=True)
                target.write_text(self.REINTRODUCTIONS[1], encoding="utf-8", newline="\n")
                self.assertEqual(
                    [(f"{tree}/{name}", 1)],
                    [(path, line) for path, line, _ in findings(root)],
                )

    def test_documentation_caches_and_guard_fixtures_are_not_scanned(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for relative in (
                "README.md",
                "scripts/ci/test_terraform_guard_mutations.py",
                "infra/terraform/environments/dev/.terraform/modules/x.tf",
            ):
                path = root / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(self.REINTRODUCTIONS[0], encoding="utf-8", newline="\n")
            self.assertEqual(findings(root), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
