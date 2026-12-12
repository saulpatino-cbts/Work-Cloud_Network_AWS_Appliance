"""Offline guard: every AWS-managed CloudFront policy ID is a published value.

AWS ARCH-26: both managed-policy IDs in the security module were wrong. Each
one kept the real ID's first group and diverged after it —

    CachingDisabled           4135ea2d-6724-4b39-8f97-b06f7a2af13c
    (documented)              4135ea2d-6df8-44a3-9df3-4b5a84be39ad

    AllViewerExceptHostHeader b689b0a8-53d0-4db6-b046-27b40a0e40a5
    (documented)              b689b0a8-53d0-40ab-baf2-68738e2966ac

— which is exactly what a hand-typed UUID looks like when it goes wrong, and
exactly what no earlier check could see. CloudFront rejects an unknown managed
policy at CreateDistribution, so the FIRST `terraform apply` of the appliance
would have failed in the security module. `terraform validate` does not resolve
managed-policy IDs, no environment had ever been deployed, and the comment
beside each literal named the right policy, so the tree read as correct.

These IDs are fixed, AWS-published, region-agnostic constants. They are not
configuration and they are not ours to choose: the only safe literal is the one
on the AWS page. This guard pins them.

What it asserts:

1. The two locals in the security module hold exactly the documented IDs.
2. The comment beside each literal names the policy that ID actually belongs
   to, so the pair cannot be swapped and still read as correct.
3. Every cache / origin-request / response-headers policy id assigned anywhere
   under infra/terraform is either an expression (local, var, data source,
   resource attribute) or a literal this table knows, matched to the right
   KIND of policy. A cache-policy ID in an origin_request_policy_id slot is a
   finding even though both values are individually real.
4. Neither historical wrong value survives anywhere in the tree.

Adding a managed policy means adding it to KNOWN_POLICIES with the AWS page it
came from. That is the whole point: a new ID enters the repository only
alongside its citation.

No Terraform, no cloud, Python standard library only: it reads the tree as text.
"""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
SECURITY_LOCALS = TERRAFORM_DIR / "modules" / "security" / "locals.tf"

CACHE_DOC = (
    "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/"
    "using-managed-cache-policies.html"
)
ORIGIN_REQUEST_DOC = (
    "https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/"
    "using-managed-origin-request-policies.html"
)

# name -> (kind, id, source). Read from the AWS pages on 2026-12-11.
KNOWN_POLICIES = {
    "CachingDisabled": ("cache", "4135ea2d-6df8-44a3-9df3-4b5a84be39ad", CACHE_DOC),
    "AllViewerExceptHostHeader": (
        "origin_request",
        "b689b0a8-53d0-40ab-baf2-68738e2966ac",
        ORIGIN_REQUEST_DOC,
    ),
}

# The values that were in the tree before this guard existed. Keeping them by
# name means a revert is reported as a revert, not as "some unknown UUID".
RETIRED_IDS = {
    "4135ea2d-6724-4b39-8f97-b06f7a2af13c": "CachingDisabled (AWS ARCH-26)",
    "b689b0a8-53d0-4db6-b046-27b40a0e40a5": "AllViewerExceptHostHeader (AWS ARCH-26)",
}

# The locals the security module declares, and the policy each one must name.
PINNED_LOCALS = {
    "cache_policy_caching_disabled_id": "CachingDisabled",
    "origin_request_all_viewer_no_host_id": "AllViewerExceptHostHeader",
}

# Terraform attribute -> the kind of managed policy it takes.
POLICY_ATTRIBUTES = {
    "cache_policy_id": "cache",
    "origin_request_policy_id": "origin_request",
    "response_headers_policy_id": "response_headers",
}

UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
ASSIGNMENT = re.compile(
    r"(?m)^\s*(?P<attr>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>[^\n#]+)"
)

BY_ID = {value[1]: (name, value[0]) for name, value in KNOWN_POLICIES.items()}


def terraform_files():
    return sorted(p for p in TERRAFORM_DIR.rglob("*.tf") if ".terraform" not in p.parts)


def declared_literal(text, name):
    """The quoted value assigned to `name`, and the trailing comment, or None.

    Form-insensitive: alignment and the presence of a comment are both free.
    """
    match = re.search(
        rf'(?m)^\s*{re.escape(name)}\s*=\s*"(?P<value>[^"]*)"[ \t]*(?:#(?P<comment>.*))?$',
        text,
    )
    if not match:
        return None
    return match.group("value"), (match.group("comment") or "").strip()


def audit_pinned_locals(text):
    """Findings for the document that declares the pinned locals."""
    findings = []
    for name, policy in PINNED_LOCALS.items():
        kind, expected, source = KNOWN_POLICIES[policy]
        declaration = declared_literal(text, name)
        if declaration is None:
            findings.append(f"local.{name} is not declared as a quoted literal")
            continue
        value, comment = declaration
        if value != expected:
            known = BY_ID.get(value)
            retired = RETIRED_IDS.get(value)
            if retired:
                detail = f"that is the retired wrong value for {retired}"
            elif known:
                detail = f"that is the real ID of {known[0]}, a {known[1]} policy"
            else:
                detail = "that value is not a documented managed-policy ID"
            findings.append(
                f"local.{name} is {value!r}, expected {expected!r} for "
                f"{policy}; {detail}. Source: {source}"
            )
        if comment and policy not in comment:
            findings.append(
                f"local.{name} carries the comment {comment!r}, which does not "
                f"name {policy} — the comment is how a reader checks the ID, so "
                "a comment that names a different policy is worse than none"
            )
    return findings


def audit_policy_assignments(text):
    """Findings for every managed-policy id assigned in one .tf document."""
    findings = []
    for match in ASSIGNMENT.finditer(text):
        attribute = match.group("attr")
        kind = POLICY_ATTRIBUTES.get(attribute)
        if kind is None:
            continue
        value = match.group("value").strip()
        literal = re.fullmatch(r'"([^"]*)"', value)
        if not literal:
            # An expression: local.x, var.x, data.aws_cloudfront_cache_policy.x.id,
            # a conditional. Whatever it resolves to is pinned elsewhere, or is
            # not a hand-typed constant at all.
            continue
        identifier = literal.group(1)
        retired = RETIRED_IDS.get(identifier)
        if retired:
            findings.append(
                f"{attribute} is the retired wrong ID {identifier!r} for {retired}"
            )
            continue
        known = BY_ID.get(identifier)
        if known is None:
            findings.append(
                f"{attribute} is the literal {identifier!r}, which is not a "
                "managed-policy ID this repository has verified. Add it to "
                "KNOWN_POLICIES with the AWS page it came from, or resolve it "
                "through a local or a data source"
            )
        elif known[1] != kind:
            findings.append(
                f"{attribute} takes a {kind} policy but {identifier!r} is "
                f"{known[0]}, a {known[1]} policy"
            )
    return findings


def audit_retired_ids(text):
    return [
        f"the retired wrong ID {identifier!r} for {policy} is still present"
        for identifier, policy in RETIRED_IDS.items()
        if identifier in text
    ]


# ── Tests over the real tree ──────────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_the_pinned_locals_hold_the_documented_ids(self):
        findings = audit_pinned_locals(SECURITY_LOCALS.read_text(encoding="utf-8"))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_every_managed_policy_literal_in_the_tree_is_known_and_right_kind(self):
        files = terraform_files()
        self.assertTrue(files, f"no .tf files found under {TERRAFORM_DIR}")
        for path in files:
            findings = audit_policy_assignments(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_no_retired_wrong_id_survives_anywhere(self):
        for path in terraform_files():
            findings = audit_retired_ids(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_table_is_internally_consistent(self):
        # Every known ID is UUID-shaped, every entry cites a source, and no two
        # policies share an ID.
        seen = {}
        for name, (kind, identifier, source) in KNOWN_POLICIES.items():
            with self.subTest(policy=name):
                self.assertRegex(identifier, UUID)
                self.assertTrue(source.startswith("https://docs.aws.amazon.com/"))
                self.assertIn(kind, set(POLICY_ATTRIBUTES.values()))
                self.assertNotIn(identifier, seen, f"shares an ID with {seen.get(identifier)}")
                seen[identifier] = name
        for identifier in RETIRED_IDS:
            with self.subTest(retired=identifier):
                self.assertRegex(identifier, UUID)
                self.assertNotIn(
                    identifier, BY_ID, "a retired ID must not also be a known-good one"
                )

    def test_the_guard_reads_the_module_that_holds_the_policies(self):
        # If the locals move, this guard must move with them rather than pass
        # over a file that no longer declares anything.
        text = SECURITY_LOCALS.read_text(encoding="utf-8")
        for name in PINNED_LOCALS:
            with self.subTest(local=name):
                self.assertIsNotNone(declared_literal(text, name))


# ── Negative self-tests: each one is a defect this guard must catch ───────────
def _locals(cache_id, origin_id, cache_comment=" CachingDisabled",
            origin_comment=" AllViewerExceptHostHeader"):
    return (
        "locals {\n"
        f'  cache_policy_caching_disabled_id     = "{cache_id}" #{cache_comment}\n'
        f'  origin_request_all_viewer_no_host_id = "{origin_id}" #{origin_comment}\n'
        "}\n"
    )


GOOD_CACHE = KNOWN_POLICIES["CachingDisabled"][1]
GOOD_ORIGIN = KNOWN_POLICIES["AllViewerExceptHostHeader"][1]
BAD_CACHE = "4135ea2d-6724-4b39-8f97-b06f7a2af13c"
BAD_ORIGIN = "b689b0a8-53d0-4db6-b046-27b40a0e40a5"


class GuardCatchesTheDefectTests(unittest.TestCase):
    def test_the_corrected_tree_is_clean(self):
        self.assertEqual(audit_pinned_locals(_locals(GOOD_CACHE, GOOD_ORIGIN)), [])

    def test_catches_the_original_defect(self):
        findings = audit_pinned_locals(_locals(BAD_CACHE, BAD_ORIGIN))
        self.assertEqual(len(findings), 2, findings)
        self.assertIn("retired wrong value", findings[0])

    def test_catches_one_of_the_two_reverted_on_its_own(self):
        self.assertTrue(audit_pinned_locals(_locals(BAD_CACHE, GOOD_ORIGIN)))
        self.assertTrue(audit_pinned_locals(_locals(GOOD_CACHE, BAD_ORIGIN)))

    def test_catches_the_two_real_ids_swapped(self):
        # Both values are real managed-policy IDs, so a table of "known IDs"
        # alone would accept this. The kinds are what make it a finding.
        findings = audit_pinned_locals(_locals(GOOD_ORIGIN, GOOD_CACHE))
        self.assertEqual(len(findings), 2, findings)
        self.assertIn("origin_request policy", findings[0])
        self.assertIn("cache policy", findings[1])

    def test_catches_a_freshly_invented_uuid(self):
        findings = audit_pinned_locals(
            _locals("00000000-0000-4000-8000-000000000000", GOOD_ORIGIN)
        )
        self.assertTrue(findings)
        self.assertIn("not a documented managed-policy ID", findings[0])

    def test_catches_a_single_character_typo(self):
        typo = GOOD_CACHE[:-1] + ("e" if GOOD_CACHE[-1] != "e" else "f")
        self.assertTrue(audit_pinned_locals(_locals(typo, GOOD_ORIGIN)))

    def test_catches_a_comment_that_names_the_wrong_policy(self):
        findings = audit_pinned_locals(
            _locals(GOOD_CACHE, GOOD_ORIGIN, cache_comment=" CachingOptimized")
        )
        self.assertTrue(findings)
        self.assertIn("does not name CachingDisabled", findings[0])

    def test_a_missing_comment_is_not_a_finding(self):
        text = (
            "locals {\n"
            f'  cache_policy_caching_disabled_id     = "{GOOD_CACHE}"\n'
            f'  origin_request_all_viewer_no_host_id = "{GOOD_ORIGIN}"\n'
            "}\n"
        )
        self.assertEqual(audit_pinned_locals(text), [])

    def test_alignment_does_not_matter(self):
        text = (
            "locals {\n"
            f'cache_policy_caching_disabled_id={GOOD_CACHE!r}\n'.replace("'", '"')
            + f'      origin_request_all_viewer_no_host_id   =   "{GOOD_ORIGIN}"\n'
            "}\n"
        )
        self.assertEqual(audit_pinned_locals(text), [])

    def test_a_deleted_local_is_a_finding(self):
        text = f'locals {{\n  cache_policy_caching_disabled_id = "{GOOD_CACHE}"\n}}\n'
        findings = audit_pinned_locals(text)
        self.assertTrue(findings)
        self.assertIn("origin_request_all_viewer_no_host_id", findings[0])

    def test_catches_a_hardcoded_id_at_the_call_site(self):
        behaviour = (
            "  default_cache_behavior {\n"
            f'    cache_policy_id          = "{BAD_CACHE}"\n'
            "  }\n"
        )
        findings = audit_policy_assignments(behaviour)
        self.assertTrue(findings)
        self.assertIn("retired wrong ID", findings[0])

    def test_catches_a_right_value_in_the_wrong_slot_at_the_call_site(self):
        behaviour = f'    origin_request_policy_id = "{GOOD_CACHE}"\n'
        findings = audit_policy_assignments(behaviour)
        self.assertTrue(findings)
        self.assertIn("is CachingDisabled, a cache policy", findings[0])

    def test_catches_an_unverified_response_headers_policy(self):
        behaviour = '    response_headers_policy_id = "67f7725c-6f97-4210-82d7-5512b31e9d03"\n'
        findings = audit_policy_assignments(behaviour)
        self.assertTrue(findings)
        self.assertIn("has verified", findings[0])

    def test_an_expression_at_the_call_site_is_not_a_finding(self):
        for expression in (
            "local.cache_policy_caching_disabled_id",
            "var.cache_policy_id",
            "data.aws_cloudfront_cache_policy.disabled.id",
            "var.enable_cache ? local.a : local.b",
        ):
            with self.subTest(expression=expression):
                self.assertEqual(
                    audit_policy_assignments(f"    cache_policy_id = {expression}\n"), []
                )

    def test_the_real_call_site_is_accepted(self):
        text = (
            TERRAFORM_DIR / "modules" / "security" / "main.tf"
        ).read_text(encoding="utf-8")
        self.assertEqual(audit_policy_assignments(text), [])

    def test_an_unrelated_uuid_is_not_a_finding(self):
        # Only the policy attributes are policed; a UUID elsewhere is none of
        # this guard's business.
        text = '  some_other_id = "4135ea2d-6724-4b39-8f97-b06f7a2af13c"\n'
        self.assertEqual(audit_policy_assignments(text), [])
        # ...but the retired-value sweep still sees it.
        self.assertTrue(audit_retired_ids(text))


if __name__ == "__main__":
    unittest.main(verbosity=2)
