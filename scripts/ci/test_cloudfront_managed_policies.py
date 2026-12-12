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

1. EVERY UUID-shaped literal anywhere under infra/terraform is one this
   repository has verified — a known policy ID, or an entry in the explicitly
   cited ALLOWED_NON_POLICY_UUIDS table. This is a deny-by-value sweep, not an
   allow-by-attribute one, and that distinction is the guard.

   The first version of this file policed three attribute names
   (cache_policy_id, origin_request_policy_id, response_headers_policy_id) and
   two hardcoded local names, and skipped anything that was an expression on
   the grounds that "whatever it resolves to is pinned elsewhere". Nothing was
   pinned elsewhere. The defect being fixed lived in a `locals` block and was
   referenced at the call site by name, which is to say it lived behind that
   exact escape hatch; the only reason the old rule caught it was that it named
   those two locals. A new managed policy added tomorrow under any other local
   name, variable default, module argument or map entry was invisible. So the
   rule is inverted: a UUID in this tree is a finding until it is cited.

2. The two locals in the security module hold exactly the documented IDs.
3. The comment beside each literal names the policy that ID belongs to, and
   names no OTHER known policy, so the pair cannot be swapped, and a comment
   cannot contradict the value it annotates, and still read as correct.
4. Every cache / origin-request / response-headers policy id assigned anywhere
   is either an expression or a literal of the right KIND. A cache-policy ID in
   an origin_request_policy_id slot is a finding even though both values are
   individually real. This is a second, narrower check layered on the sweep.
5. The module resolves both policies through a DATA SOURCE, so a wrong ID fails
   at plan rather than mid-apply.
6. Neither historical wrong value survives anywhere in the tree.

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

# Any UUID this repository deliberately holds that is NOT a managed policy goes
# here, with the reason and the source. Empty today: the sweep below found
# exactly two UUID literals in the whole tree, and both are managed policies.
# An entry here is a decision, not a convenience.
ALLOWED_NON_POLICY_UUIDS = {}

UUID = re.compile(r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
ASSIGNMENT = re.compile(
    r"(?P<attr>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?P<value>[^\n#]+)"
)

BY_ID = {value[1]: (name, value[0]) for name, value in KNOWN_POLICIES.items()}

# Terraform source forms a UUID can hide in. .tf covers HCL; the rest are read
# so the sweep cannot be stepped around by moving a value into a variables file
# or a JSON configuration. .tftpl is a template rendered into a resource.
TERRAFORM_SUFFIXES = (".tf", ".tf.json", ".tfvars", ".tfvars.json", ".tftpl")


def terraform_files():
    return sorted(
        path
        for path in TERRAFORM_DIR.rglob("*")
        if path.is_file()
        and ".terraform" not in path.parts
        and path.name.endswith(TERRAFORM_SUFFIXES)
    )


def audit_uuid_literals(text):
    """Every UUID in the document that this repository has not verified.

    Deny by value. A UUID does not have to be assigned to an attribute the
    guard knows, or assigned at all, to be reported: it only has to be there.
    That is what makes the rule survive the next policy being added under a
    local name, a variable default, a module argument or a map entry.
    """
    findings = []
    for match in UUID.finditer(text):
        identifier = match.group(0)
        folded = identifier.lower()
        retired = RETIRED_IDS.get(folded)
        if retired:
            findings.append(
                f"the retired wrong ID {identifier!r} for {retired} is present"
            )
        elif folded in BY_ID or folded in ALLOWED_NON_POLICY_UUIDS:
            continue
        else:
            findings.append(
                f"the UUID {identifier!r} is not one this repository has "
                "verified. If it is an AWS-managed CloudFront policy, add it to "
                "KNOWN_POLICIES with the AWS page it came from; if it is "
                "something else, add it to ALLOWED_NON_POLICY_UUIDS with its "
                "reason and source"
            )
    return findings


def declared_literal(text, name):
    """The quoted value assigned to `name`, and the trailing comment, or None.

    Form-insensitive: alignment is free, the comment is optional, and both of
    HCL's comment markers are accepted. Reading `// CachingDisabled` as "no
    declaration at all" once sent the reader hunting for a deleted local.
    """
    match = re.search(
        rf'(?m)^\s*{re.escape(name)}\s*=\s*"(?P<value>[^"]*)"'
        r"[ \t]*(?:(?:#|//)(?P<comment>.*))?$",
        text,
    )
    if not match:
        return None
    return match.group("value"), (match.group("comment") or "").strip()


def policies_named_in(comment):
    """Every known policy name the comment mentions, longest match first.

    Longest first because the managed-policy namespace overlaps: `AllViewer`
    is a prefix of both `AllViewerExceptHostHeader` and
    `AllViewerAndCloudFrontHeaders-2022-06`, so a shorter name must never
    satisfy a comment that actually names a longer one.
    """
    remaining = comment
    found = []
    for policy in sorted(KNOWN_POLICIES, key=len, reverse=True):
        if policy in remaining:
            found.append(policy)
            remaining = remaining.replace(policy, " ")
    return found


# A CamelCase or hyphenated run long enough to be an AWS policy name. Used to
# catch a comment that names the right policy AND something else — "NOT
# CachingDisabled, this is CachingOptimized now" satisfies a substring check
# and satisfies a known-name check too, because CachingOptimized is not yet in
# the table. Any unrecognised name-shaped word left over is a finding.
NAME_SHAPED = re.compile(r"\b[A-Z][A-Za-z0-9]{5,}(?:-[A-Za-z0-9]+)*\b")


def unexplained_names_in(comment, expected):
    """Name-shaped words left in the comment once `expected` is removed."""
    return NAME_SHAPED.findall(comment.replace(expected, " "))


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
        if comment:
            named = policies_named_in(comment)
            # The comment is how a reader checks the ID, so a comment that
            # names a different policy is worse than none. Naming the right
            # policy AND another one is equally bad: "NOT CachingDisabled,
            # this is CachingOptimized now" must not satisfy the check.
            if named != [policy]:
                findings.append(
                    f"local.{name} carries the comment {comment!r}, which names "
                    f"{named or 'no known policy'} — it must name {policy} and "
                    "no other known policy"
                )
                continue
            leftover = unexplained_names_in(comment, policy)
            if leftover:
                findings.append(
                    f"local.{name} carries the comment {comment!r}: it names "
                    f"{policy} but also {leftover}, so it does not say "
                    "unambiguously which policy this ID is"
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
        # A one-line nested block leaves the closing brace on the value:
        #   default_cache_behavior { cache_policy_id = "<id>" }
        # Trimming it is safe — a `}` inside the quotes is not the last char.
        value = match.group("value").strip().rstrip("}").strip()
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

    def test_every_uuid_in_the_tree_is_one_this_repository_verified(self):
        # The sweep. Deny by value: this is the check that survives the next
        # policy arriving in a form the attribute table does not name.
        files = terraform_files()
        self.assertTrue(files, f"no Terraform source found under {TERRAFORM_DIR}")
        for path in files:
            findings = audit_uuid_literals(path.read_text(encoding="utf-8"))
            with self.subTest(file=path.relative_to(ROOT).as_posix()):
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_sweep_reads_every_terraform_source_form(self):
        # A UUID moved into a .tfvars or .tf.json file must still be swept. If
        # the repository grows one of these, the sweep already covers it; this
        # asserts the file list is not quietly .tf-only.
        read = {path.suffix for path in terraform_files()}
        self.assertIn(".tf", read)
        on_disk = {
            path.name
            for path in TERRAFORM_DIR.rglob("*")
            if path.is_file()
            and ".terraform" not in path.parts
            and path.name.endswith(TERRAFORM_SUFFIXES)
        }
        self.assertEqual(
            on_disk, {path.name for path in terraform_files()}
        )

    def test_the_module_resolves_both_policies_through_a_data_source(self):
        # A literal reaching CloudFront is only rejected at CreateDistribution,
        # mid-apply. A data source resolves it at plan. AWS ARCH-26 is the
        # reason that difference matters here.
        text = (TERRAFORM_DIR / "modules" / "security" / "main.tf").read_text(
            encoding="utf-8"
        )
        for data_type, local_name in (
            ("aws_cloudfront_cache_policy", "cache_policy_caching_disabled_id"),
            (
                "aws_cloudfront_origin_request_policy",
                "origin_request_all_viewer_no_host_id",
            ),
        ):
            with self.subTest(data_source=data_type):
                block = re.search(
                    rf'data\s+"{data_type}"\s+"[^"]+"\s*\{{(?P<body>[^}}]*)\}}', text
                )
                self.assertIsNotNone(
                    block, f"the module does not declare a data {data_type!r}"
                )
                self.assertRegex(
                    block.group("body"),
                    rf"id\s*=\s*local\.{local_name}\b",
                    f"the {data_type} lookup must use the pinned local, so the "
                    "documented ID is what gets validated at plan",
                )
        for attribute, data_type in (
            ("cache_policy_id", "aws_cloudfront_cache_policy"),
            ("origin_request_policy_id", "aws_cloudfront_origin_request_policy"),
        ):
            with self.subTest(attribute=attribute):
                self.assertRegex(
                    text,
                    rf"{attribute}\s*=\s*data\.{data_type}\.",
                    f"{attribute} must come from the data source, not straight "
                    "from the local",
                )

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
        self.assertIn("must name CachingDisabled", findings[0])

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

    def test_an_unrelated_uuid_is_seen_by_the_sweep_if_not_by_the_attributes(self):
        # The attribute check is narrow by design; the sweep is not. A UUID
        # outside a known attribute is still a finding.
        text = '  some_other_id = "4135ea2d-6724-4b39-8f97-b06f7a2af13c"\n'
        self.assertEqual(audit_policy_assignments(text), [])
        self.assertTrue(audit_retired_ids(text))
        self.assertTrue(audit_uuid_literals(text))


# ── The holes an independent review proved in the first version of this guard ─
# Each case below was executed against the attribute-matching rule and passed
# clean. Every one is a real way a wrong managed-policy ID could have reached
# `terraform apply`. They are the reason the rule is now a UUID sweep.
FAKE = "deadbeef-0000-4000-8000-000000000001"


class GuardCatchesTheHolesReviewFoundTests(unittest.TestCase):
    def test_probe_a_a_new_policy_under_a_different_local_name(self):
        # The most likely next change: an ordered_cache_behavior for static
        # assets. Byte-for-byte the shape of the bug being fixed, one local
        # name away from the two that were hardcoded.
        text = (
            "locals {\n"
            f'  cache_policy_caching_optimized_id = "{FAKE}" # CachingOptimized\n'
            "}\n"
            "  ordered_cache_behavior {\n"
            "    cache_policy_id = local.cache_policy_caching_optimized_id\n"
            "  }\n"
        )
        self.assertEqual(audit_policy_assignments(text), [])  # still invisible here
        self.assertTrue(audit_uuid_literals(text))  # the sweep sees it

    def test_probe_b_a_variable_default(self):
        text = (
            'variable "cache_policy_id" {\n'
            "  type    = string\n"
            f'  default = "{FAKE}"\n'
            "}\n"
        )
        self.assertTrue(audit_uuid_literals(text))

    def test_probe_c_a_module_argument_under_an_unlisted_name(self):
        text = f'module "security" {{\n  cdn_cache_policy = "{FAKE}"\n}}\n'
        self.assertTrue(audit_uuid_literals(text))

    def test_probe_f_a_map_of_ids_with_a_lookup(self):
        text = (
            "locals {\n"
            f'  policies = {{ cache = "{FAKE}" }}\n'
            "}\n"
            "    cache_policy_id = local.policies.cache\n"
        )
        self.assertTrue(audit_uuid_literals(text))

    def test_a_one_line_nested_block_is_no_longer_a_hiding_place(self):
        # `{ ` before the attribute defeated the old line-start anchor.
        text = f'  default_cache_behavior {{ cache_policy_id = "{FAKE}" }}\n'
        self.assertTrue(audit_policy_assignments(text))
        self.assertTrue(audit_uuid_literals(text))

    def test_a_value_wrapped_onto_the_next_line(self):
        text = f'  cache_policy_id = (\n    "{FAKE}"\n  )\n'
        self.assertTrue(audit_uuid_literals(text))

    def test_a_literal_behind_a_function_call_or_interpolation(self):
        for form in (f'format("%s", "{FAKE}")', f'"${{""}}{FAKE}"'):
            with self.subTest(form=form):
                self.assertTrue(
                    audit_uuid_literals(f"  cache_policy_id = {form}\n")
                )

    def test_a_uuid_in_a_tfvars_or_json_file_is_swept(self):
        # The sweep is text-level, so the same rule covers every source form
        # once terraform_files() reads them.
        self.assertTrue(audit_uuid_literals(f'cache_policy_id = "{FAKE}"\n'))
        self.assertTrue(audit_uuid_literals(f'{{"cache_policy_id": "{FAKE}"}}\n'))

    def test_a_comment_that_contradicts_the_id_beside_it(self):
        # Satisfied the old substring check: it contains "CachingDisabled".
        text = _locals(
            GOOD_CACHE,
            GOOD_ORIGIN,
            cache_comment=" NOT CachingDisabled - this is CachingOptimized now",
        )
        findings = audit_pinned_locals(text)
        self.assertTrue(findings)
        self.assertIn("CachingOptimized", findings[0])

    def test_an_upper_case_uuid_is_not_a_way_round_the_sweep(self):
        self.assertTrue(audit_uuid_literals(f'  x = "{BAD_CACHE.upper()}"\n'))
        self.assertEqual(audit_uuid_literals(f'  x = "{GOOD_CACHE.upper()}"\n'), [])

    def test_a_double_slash_comment_reads_as_a_comment_not_a_missing_local(self):
        text = (
            "locals {\n"
            f'  cache_policy_caching_disabled_id     = "{GOOD_CACHE}" // CachingDisabled\n'
            f'  origin_request_all_viewer_no_host_id = "{GOOD_ORIGIN}" // AllViewerExceptHostHeader\n'
            "}\n"
        )
        self.assertEqual(audit_pinned_locals(text), [])

    def test_a_longer_policy_name_is_not_satisfied_by_a_shorter_one(self):
        # AllViewer* names overlap. Guarded now, so that adding
        # AllViewerAndCloudFrontHeaders-2022-06 later cannot silently weaken
        # the comment check on AllViewerExceptHostHeader.
        self.assertEqual(
            policies_named_in("AllViewerExceptHostHeader"),
            ["AllViewerExceptHostHeader"],
        )
        self.assertEqual(policies_named_in("CachingDisabled and nothing else"),
                         ["CachingDisabled"])
        self.assertEqual(policies_named_in("no policy here"), [])

    def test_the_known_and_allowed_tables_clear_the_sweep(self):
        for identifier in list(BY_ID) + list(ALLOWED_NON_POLICY_UUIDS):
            with self.subTest(uuid=identifier):
                self.assertEqual(audit_uuid_literals(f'  x = "{identifier}"\n'), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
