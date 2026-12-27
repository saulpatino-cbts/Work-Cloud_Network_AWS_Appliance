"""Verify published Core digests and runtime compatibility for AWS deployments."""

import json
import os
import re
import subprocess
import sys
from typing import NamedTuple

from check_rollback_schema_floor import CONTAINS, FULL_SHA, CannotVerify, GitHubCoreHistory, annotation

# Core #251 was implemented by Core PR #303. Compare ancestry, not build time.
TLS_FLOOR = "175b6a40-28810095-20d3819d-eb822976-3fed1e73".replace("-", "")
# Core PR #332 merged the consent epoch in both application tiers.
AI_EPOCH_FLOOR = "d7f76881-28f457d9-6dcc18ef-ead9c8b3-b1cb66e7".replace("-", "")
CATALOG_PATH = ".deployment-catalog/latest-build.json"
WEB_REFERENCE = re.compile(r"(docker\.io/[a-z0-9_-]+/cna):web-sha-([0-9a-f]{7})@(sha256:[0-9a-f]{64})")
API_REFERENCE = re.compile(r"(docker\.io/[a-z0-9_-]+/cna):api-sha-([0-9a-f]{7})@(sha256:[0-9a-f]{64})")
MIGRATOR_REFERENCE = re.compile(r"(docker\.io/[a-z0-9_-]+/cna):migrator-sha-([0-9a-f]{7})@(sha256:[0-9a-f]{64})")
# The CLI carries the bare sha_tag (core 200-build-images); the others <role>-sha-<7>.
CLI_REFERENCE = re.compile(r"(docker\.io/[a-z0-9_-]+/cna):sha-([0-9a-f]{7})@(sha256:[0-9a-f]{64})")
ROLE_REFERENCES = {"web": WEB_REFERENCE, "api": API_REFERENCE, "migrator": MIGRATOR_REFERENCE, "cli": CLI_REFERENCE}
MAX_PAGES = 20
CATALOG_QUERY = """
query($owner: String!, $repo: String!, $start: String!, $path: String!, $after: String) {
  repository(owner: $owner, name: $repo) {
    object(expression: $start) {
      ... on Commit {
        oid
        history(path: $path, first: 50, after: $after) {
          nodes {
            parents(first: 2) { totalCount nodes { oid } }
            file(path: $path) { object { ... on Blob { text isTruncated } } }
          }
          pageInfo { endCursor hasNextPage }
        }
      }
    }
  }
}
"""


def catalog_page(owner: str, repo: str, start: str, after: str | None) -> dict:
    """Fetch one page with the workflow's existing contents-read Core token."""
    variables = {"owner": owner, "repo": repo, "start": start, "path": CATALOG_PATH, "after": after}
    # 220 has already authenticated to AWS to determine the active task definition.
    cli_env = {key: os.environ[key] for key in ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "GH_TOKEN") if key in os.environ}
    try:
        result = subprocess.run(
            ["gh", "api", "graphql", "--hostname", "github.com", "--input", "-"],
            input=json.dumps({"query": CATALOG_QUERY, "variables": variables}),
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=25,
            check=True,
            env=cli_env,
        )
        response = json.loads(result.stdout)
        if response.get("errors"):
            raise CannotVerify("GitHub reported errors reading Core catalog history")
        return response["data"]["repository"]["object"]
    except (OSError, subprocess.SubprocessError, ValueError, AttributeError, KeyError, TypeError) as error:
        raise CannotVerify(f"could not read Core catalog history ({type(error).__name__})") from None


def matching_source(node: dict, tagged: str, pinned: str, short: str, migrator: tuple[str, str] | None,
                    role: str = "web") -> dict | None:
    blob = node["file"]["object"]
    if blob["isTruncated"] is not False:
        raise CannotVerify("GitHub returned a truncated Core catalog entry")
    manifest = json.loads(blob["text"])
    if manifest.get("images", {}).get(role) != tagged or manifest.get("digests", {}).get(role) != pinned:
        return None
    if migrator is not None:
        migrator_tag, migrator_digest = migrator
        if (
            manifest["images"].get("migrator") != migrator_tag
            or manifest["digests"].get("migrator") != migrator_digest
        ):
            return None
    commit = manifest.get("commit")
    if (
        not isinstance(commit, str)
        or not FULL_SHA.fullmatch(commit)
        or not commit.startswith(short)
        or manifest.get("sha_tag") != f"sha-{short}"
    ):
        raise CannotVerify("the matching Core catalog entry has inconsistent commit metadata")
    # The Core publisher refuses to land a manifest on any other parent.
    parents = node["parents"]
    if parents["totalCount"] != 1 or parents["nodes"] != [{"oid": commit}]:
        raise CannotVerify("the Core catalog entry was not published directly atop its source commit")
    return manifest


class CatalogTarget(NamedTuple):
    """The exact tag and digest (and, for a release pair, migrator) to find in the catalog."""

    role: str
    tagged: str
    pinned: str
    short: str
    migrator: tuple[str, str] | None


def catalog_target(reference: str, migrator_reference: str | None = None, *, role: str = "web") -> CatalogTarget:
    match = ROLE_REFERENCES[role].fullmatch(reference)
    if not match:
        raise CannotVerify(f"expected a digest-pinned Core {role} reference")
    image, short, digest = match.groups()
    tagged = f"{image}:sha-{short}" if role == "cli" else f"{image}:{role}-sha-{short}"
    migrator = None
    if migrator_reference is not None:
        match = MIGRATOR_REFERENCE.fullmatch(migrator_reference)
        if not match or match.groups()[:2] != (image, short):
            raise CannotVerify("expected a digest-pinned migrator from the web image's Core build")
        migrator = (f"{image}:migrator-sha-{short}", f"{image}@{match[3]}")
    return CatalogTarget(role, tagged, f"{image}@{digest}", short, migrator)


def published_commit(reference: str, owner: str, repo: str, migrator_reference: str | None = None,
                     *, role: str = "web") -> str:
    """Use Core main's catalog history, never a dispatch claim or an appliance commit."""
    return published_entry(catalog_target(reference, migrator_reference, role=role), owner, repo)["commit"]


def next_cursor(cursor: dict, after: str | None) -> str | None:
    """The next page's cursor, or None on the last page; anything else is refused."""
    if cursor["hasNextPage"] is False:
        return None
    following = cursor["endCursor"]
    if cursor["hasNextPage"] is not True or not isinstance(following, str) or not following or following == after:
        raise CannotVerify("GitHub returned invalid Core catalog pagination")
    return following


def scan_page(page: dict, target: CatalogTarget, start: str, after: str | None) -> tuple[str, dict | None, str | None]:
    """One catalog history page: its pinned head, the matching manifest if any, and the next cursor."""
    try:
        head = page["oid"]
        if not isinstance(head, str) or not FULL_SHA.fullmatch(head):
            raise CannotVerify("GitHub did not return a full Core catalog history commit")
        if after is not None and head != start:
            raise CannotVerify("Core catalog history changed during pagination")
        history = page["history"]
        for node in history["nodes"]:
            manifest = matching_source(node, target.tagged, target.pinned, target.short, target.migrator, target.role)
            if manifest is not None:
                return head, manifest, None
        return head, None, next_cursor(history["pageInfo"], after)
    except (AttributeError, KeyError, TypeError, ValueError):
        raise CannotVerify("GitHub returned malformed Core catalog history") from None


def published_entry(target: CatalogTarget, owner: str, repo: str, *, max_pages: int | None = MAX_PAGES) -> dict:
    """The newest Core catalog entry on main that published this exact tag and digest.

    `max_pages=None` reads the whole history: the SBOM lookup gates every
    Docker Hub deploy, so an age cutoff there would refuse an old but valid
    release. Termination then rests on the history's end, and a cursor GitHub
    has already returned is refused rather than followed again.
    """
    start = "refs/heads/main"
    after = None
    seen: set[str] = set()
    pages = 0
    while max_pages is None or pages < max_pages:
        pages += 1
        # Further pages must use the same immutable main snapshot as the first.
        start, manifest, after = scan_page(catalog_page(owner, repo, start, after), target, start, after)
        if manifest is not None:
            return manifest
        if after is None:
            break
        if after in seen:
            raise CannotVerify("GitHub returned invalid Core catalog pagination")
        seen.add(after)
    else:
        raise CannotVerify(f"Core catalog history limit reached without a matching {target.role} image")
    if target.migrator is not None:
        raise CannotVerify("Core main's catalog has no release with both exact web and migrator references")
    raise CannotVerify(f"Core main's catalog has no matching published {target.role} tag and digest")


def verify_catalog_identity(history: GitHubCoreHistory) -> None:
    expected_identity = (
        f"https://github.com/{history.owner}/{history.repo}/.github/workflows/200-build-images.yml@refs/heads/main"
    )
    if os.getenv("IMAGE_SIGNING_IDENTITY") != expected_identity:
        raise CannotVerify("the configured Core catalog and image signing identity do not match")


def verified_published_web_commit(
    reference: str, history: GitHubCoreHistory, migrator_reference: str | None = None
) -> str:
    verify_catalog_identity(history)
    return published_commit(reference, history.owner, history.repo, migrator_reference)


def check_release_pair(web: str, migrator: str) -> int:
    try:
        history = GitHubCoreHistory(os.getenv("CORE_OWNER", ""), os.getenv("CORE_REPO", ""), os.getenv("GH_TOKEN", ""))
        commit = verified_published_web_commit(web, history, migrator)
    except CannotVerify as error:
        print(f"::error::Web and migrator release refused: {annotation(error)}. "
              "Use the published web and migrator references from the same Core release.", file=sys.stderr)
        return 1
    print(f"Verified the exact web and migrator references were published together from Core {commit[:7]}.")
    return 0


def main(reference: str) -> int:
    try:
        history = GitHubCoreHistory(os.getenv("CORE_OWNER", ""), os.getenv("CORE_REPO", ""), os.getenv("GH_TOKEN", ""))
        commit = verified_published_web_commit(reference, history)
        if history.relation(TLS_FLOOR, commit) != CONTAINS:
            raise CannotVerify(f"published Core commit {commit[:7]} does not contain the web TLS change")
    except CannotVerify as error:
        message = (
            f"Web TLS compatibility refused: {error}. Deploy a web image published by Core "
            f"at or after {TLS_FLOOR[:7]} (Core #251 / PR #303)."
        )
        print(f"::error::{annotation(message)}", file=sys.stderr)
        return 1
    print(f"Verified published Core web commit {commit[:7]} contains the self-signed TLS change.")
    return 0


def check_ai_epoch(references: list[str]) -> int:
    try:
        history = GitHubCoreHistory(os.getenv("CORE_OWNER", ""), os.getenv("CORE_REPO", ""), os.getenv("GH_TOKEN", ""))
        verify_catalog_identity(history)
        for reference in references:
            role = "api" if API_REFERENCE.fullmatch(reference) else "web"
            commit = published_commit(reference, history.owner, history.repo, role=role)
            if history.relation(AI_EPOCH_FLOOR, commit) != CONTAINS:
                raise CannotVerify(f"published Core {role} commit {commit[:7]} does not enforce the AI configuration epoch")
            print(f"Verified published Core {role} commit {commit[:7]} enforces the AI configuration epoch.")
    except CannotVerify as error:
        print(f"::error::BYO AI image refused: {annotation(error)}. Use images containing Core #332, "
              "or use a human-approved 210 recovery in saas mode.", file=sys.stderr)
        return 1
    return 0


CATALOG_V2_KEYS = ("evidence", "registries")


def sbom_required(manifest: dict) -> bool:
    """Catalog v2 makes the SBOM part of the evidence; a v1 entry never promised one.

    No `schema_version` key (or the integer 1) is v1, and a v1 entry carrying v2
    keys is refused rather than read as v1, which would skip the SBOM. Only
    the integer 2 is v2; any other version is a schema this script does not
    know, and guessing it would be guessing the evidence it promises.
    """
    version = manifest.get("schema_version")
    # An absent key is v1; an explicit null is an unknown version, not v1.
    if "schema_version" not in manifest or (type(version) is int and version == 1):
        mixed = [key for key in CATALOG_V2_KEYS if key in manifest]
        if mixed:
            raise CannotVerify(
                f"the catalog entry has no schema_version 2 but carries catalog v2 key(s) {', '.join(mixed)}; "
                "Core must publish it with schema_version 2"
            )
        return False
    if type(version) is int and version == 2:
        return True
    raise CannotVerify(
        f"the catalog entry declares schema_version {json.dumps(version)}; this appliance knows 1 and 2. "
        "Update image_registry.sh and check_web_tls_floor.py for the new schema before deploying it"
    )


def check_sbom_required(reference: str) -> int:
    """Print `true` when the Core release that published <reference> requires an SBOM, else `false`."""
    try:
        history = GitHubCoreHistory(os.getenv("CORE_OWNER", ""), os.getenv("CORE_REPO", ""), os.getenv("GH_TOKEN", ""))
        verify_catalog_identity(history)
        role = next((name for name, pattern in ROLE_REFERENCES.items() if pattern.fullmatch(reference)), None)
        if role is None:
            raise CannotVerify("expected a digest-pinned Core api, web, migrator or cli reference")
        manifest = published_entry(catalog_target(reference, role=role), history.owner, history.repo, max_pages=None)
        required = sbom_required(manifest)
    except CannotVerify as error:
        print(f"::error::SBOM requirement unknown: {annotation(error)}. "
              "Deploy references the Core catalog published.", file=sys.stderr)
        return 1
    print("true" if required else "false")
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--sbom-required":
        sys.exit(check_sbom_required(sys.argv[2]))
    if len(sys.argv) == 4 and sys.argv[1] == "--release-pair":
        sys.exit(check_release_pair(sys.argv[2], sys.argv[3]))
    if len(sys.argv) in (3, 4) and sys.argv[1] == "--ai-epoch":
        sys.exit(check_ai_epoch(sys.argv[2:]))
    if len(sys.argv) != 2:
        sys.exit("::error::Pass one digest-pinned web reference to check_web_tls_floor.py.")
    sys.exit(main(sys.argv[1]))
