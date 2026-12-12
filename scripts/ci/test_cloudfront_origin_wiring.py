"""Offline guard: CloudFront origin wiring must not contain dead security
configuration (board AWS ARCH-04).

The distribution declared an `aws_cloudfront_origin_access_control` and an S3
bucket policy granting `cloudfront.amazonaws.com` `s3:GetObject` on a
static-site bucket. Neither was reachable: the distribution had one origin, the
ALB, no origin block carried an `origin_access_control_id`, and no behaviour
targeted an S3 origin. Nothing wrote to the bucket either. Both were removed.

That shape is worse than an absent control. An OAC plus a CloudFront bucket
grant read, to an auditor and to the next engineer, as "the static site is
locked down to CloudFront" — a statement about a bucket that is not served at
all. The opposite mistake is just as bad: an origin that names an OAC which was
deleted, or a behaviour pointing at an origin that no longer exists, fails at
apply or quietly serves the wrong thing.

What this guard asserts, over every .tf file under infra/terraform:

  1. Every `aws_cloudfront_origin_access_control` — and every legacy
     `aws_cloudfront_origin_access_identity` — is referenced from inside some
     distribution's `origin` block.
  2. Every such reference names one that is declared.
  3. Nothing grants `cloudfront.amazonaws.com` on a bucket, in a policy
     document or inline on an `aws_s3_bucket_policy`, unless rule 1 has at
     least one wired origin access control to justify it.
  4. Every `origin` is consumed — by a cache behaviour's `target_origin_id` or
     as an `origin_group` member — and every behaviour targets an `origin_id`
     or `origin_group` that is declared.

What it does not prove, and the shapes it cannot read:

  * Nothing about the origin pointing at the right bucket, the behaviour's
    policies, or a live distribution.
  * Rule 4 compares the TEXT of the expressions (both sides are normally the
    same `local.` reference), so it catches a dangling or orphaned wire, not a
    mis-resolved one.
  * Rule 3 is suppressed for the whole tree once ANY origin is wired to an
    origin access control. One correctly served bucket therefore stops it
    reporting a second, unserved one. Rule 1 still fires in that case if the
    second bucket's own OAC is unused, which is the shape ARCH-04 was.
  * A `dynamic "origin"` or `dynamic "ordered_cache_behavior"` block hides its
    contents from a text reader. The guard reports the distribution as CANNOT
    VERIFY rather than guessing — loudly, never a silent pass.

The HCL lexer is imported from test_alb_ingress_restricted rather than copied:
comment, string and heredoc masking is the part that is easy to get subtly
wrong, and one implementation is one thing to fix. No Terraform, no cloud,
standard library only.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_alb_ingress_restricted import _blocks, normalise  # noqa: E402

COMMENT = re.compile(r'"(?:[^"\\\n]|\\.)*"|#[^\n]*|//[^\n]*|/\*.*?\*/', re.DOTALL)


def strip_comments(text):
    """`text` with every comment, and only the comments, blanked out.

    A principal or a resource reference named in a comment is prose, not
    configuration, and must not be read as a grant or as a wire. String
    literals are matched first and kept, so a `#` inside one is not mistaken
    for the start of a comment — the ALB guard's code_mask cannot be reused
    here because it blanks strings as well, and the CloudFront service
    principal only ever appears inside one."""

    def blank(match):
        token = match.group(0)
        if token.startswith('"'):
            return token
        return "".join("\n" if character == "\n" else " " for character in token)

    return COMMENT.sub(blank, text)

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"

DISTRIBUTION_HEADER = re.compile(
    r'resource\s+"aws_cloudfront_distribution"\s+"(?P<name>[^"]+)"\s*\{'
)
OAC_HEADER = re.compile(
    r'resource\s+"aws_cloudfront_origin_access_control"\s+"(?P<name>[^"]+)"\s*\{'
)
OAI_HEADER = re.compile(
    r'resource\s+"aws_cloudfront_origin_access_identity"\s+"(?P<name>[^"]+)"\s*\{'
)
BUCKET_POLICY_HEADER = re.compile(
    r'resource\s+"aws_s3_bucket_policy"\s+"(?P<name>[^"]+)"\s*\{'
)
POLICY_DOCUMENT_HEADER = re.compile(
    r'data\s+"aws_iam_policy_document"\s+"(?P<name>[^"]+)"\s*\{'
)
ORIGIN_HEADER = re.compile(r"(?m)^\s*origin\s*\{")
DEFAULT_BEHAVIOUR_HEADER = re.compile(r"(?m)^\s*default_cache_behavior\s*\{")
ORDERED_BEHAVIOUR_HEADER = re.compile(r"(?m)^\s*ordered_cache_behavior\s*\{")
# An origin may also be consumed as a member of an origin group (CloudFront
# origin failover). That is a real use, not a dead origin, so members count as
# targets — otherwise rule 4 would reject a legitimate failover setup.
ORIGIN_GROUP_HEADER = re.compile(r"(?m)^\s*origin_group\s*\{")
MEMBER_HEADER = re.compile(r"(?m)^\s*member\s*\{")
# `dynamic "origin" {}` hides an origin from this text reader. Rather than
# mis-report the behaviours that target it, the guard says it cannot read the
# distribution at all.
DYNAMIC_ORIGIN = re.compile(r'(?m)^\s*dynamic\s+"(origin|ordered_cache_behavior)"\s*\{')

# Both the modern and the legacy reference, as an origin writes them:
#   origin_access_control_id = aws_cloudfront_origin_access_control.static.id
#   s3_origin_config { origin_access_identity = aws_cloudfront_origin_access_identity.x.cloudfront_access_identity_path }
OAC_REFERENCE = re.compile(
    r"\b(aws_cloudfront_origin_access_(?:control|identity)\.\w+)\b"
)
CLOUDFRONT_SERVICE_PRINCIPAL = "cloudfront.amazonaws.com"
# Matched as a quoted string so a mention in a comment is not read as a grant.
CLOUDFRONT_PRINCIPAL = re.compile(rf'"{re.escape(CLOUDFRONT_SERVICE_PRINCIPAL)}"')


def attribute(body, name):
    """The right-hand side of `name = ...` in a normalised block body.

    A trailing `# comment` is stripped rather than treated as part of the value
    or, worse, as a reason the attribute is absent: an earlier version anchored
    on `$` after excluding `#`, so `origin_id = local.alb_origin_id # the ALB`
    read as "this origin declares no origin_id"."""
    match = re.search(
        rf"(?m)^{name}\s*=\s*(?P<value>[^\n#]+?)\s*(?:#.*)?$", normalise(body)
    )
    return match.group("value").strip() if match else None


def distributions(text):
    """name -> (origins, consumers, unreadable) for each distribution in `text`.

    origins is a list of (origin_id expression, origin_access_control_id
    expression or None). consumers is every expression that CONSUMES an origin:
    the target_origin_id of the default behaviour and of each ordered
    behaviour, plus each origin_group member's origin_id. unreadable is the
    name of a `dynamic` block that hides origins or behaviours from a text
    reader, or None."""
    found = {}
    for match, body in _blocks(text, DISTRIBUTION_HEADER.pattern):
        origins = []
        for _, origin in _blocks(body, ORIGIN_HEADER.pattern):
            # The modern wire is an attribute; the legacy one is nested in
            # s3_origin_config { origin_access_identity = ... }. Reading the
            # whole origin body catches both without a second parser.
            origins.append(
                (
                    attribute(origin, "origin_id"),
                    attribute(origin, "origin_access_control_id"),
                    set(OAC_REFERENCE.findall(strip_comments(origin))),
                )
            )
        consumers = [
            attribute(behaviour, "target_origin_id")
            for header in (DEFAULT_BEHAVIOUR_HEADER, ORDERED_BEHAVIOUR_HEADER)
            for _, behaviour in _blocks(body, header.pattern)
        ]
        groups = []
        for _, group in _blocks(body, ORIGIN_GROUP_HEADER.pattern):
            groups.append(attribute(group, "origin_id"))
            consumers.extend(
                attribute(member, "origin_id")
                for _, member in _blocks(group, MEMBER_HEADER.pattern)
            )
        dynamic = DYNAMIC_ORIGIN.search(body)
        found[match.group("name")] = (
            origins,
            consumers,
            groups,
            dynamic.group(1) if dynamic else None,
        )
    return found


def declared_oacs(text):
    """Every origin access control AND legacy origin access identity declared.

    The OAI is the pre-2022 way to do the same thing. It is covered here so the
    ARCH-04 shape cannot come back in its older form, which would otherwise
    walk straight past a guard that only knew about OACs."""
    return {
        f"aws_cloudfront_origin_access_control.{match.group('name')}"
        for match, _ in _blocks(text, OAC_HEADER.pattern)
    } | {
        f"aws_cloudfront_origin_access_identity.{match.group('name')}"
        for match, _ in _blocks(text, OAI_HEADER.pattern)
    }


def cloudfront_bucket_grants(text):
    """Every declaration that grants a bucket to CloudFront.

    Both forms count: a `data "aws_iam_policy_document"` and an
    `aws_s3_bucket_policy` whose `policy` is written inline as jsonencode or a
    heredoc. The inline form is the likeliest way the removed policy returns,
    and a guard that only read policy documents would not see it."""
    found = {
        f"data.aws_iam_policy_document.{match.group('name')}"
        for match, body in _blocks(text, POLICY_DOCUMENT_HEADER.pattern)
        if CLOUDFRONT_PRINCIPAL.search(strip_comments(body))
    }
    found |= {
        f"aws_s3_bucket_policy.{match.group('name')}"
        for match, body in _blocks(text, BUCKET_POLICY_HEADER.pattern)
        if CLOUDFRONT_PRINCIPAL.search(strip_comments(body))
    }
    return found


def audit(sources):
    """Findings across a whole tree. `sources` maps a label to .tf text.

    The tree is audited as one world because an OAC, the distribution that uses
    it and the bucket policy it justifies need not live in the same file."""
    findings = []
    declared = {}
    referenced = {}
    grants = {}
    wired_oacs = set()

    for label, text in sorted(sources.items()):
        for name in declared_oacs(text):
            declared[name] = label
        for name in cloudfront_bucket_grants(text):
            grants[name] = label
        for distribution, (origins, targets, groups, unreadable) in sorted(
            distributions(text).items()
        ):
            prefix = f"{label}: aws_cloudfront_distribution.{distribution}"
            if unreadable is not None:
                findings.append(
                    f'{prefix}: CANNOT VERIFY — a `dynamic "{unreadable}"` block hides '
                    "origins or behaviours from this text reader, so the wiring rules "
                    "cannot be applied. Write the block out, or extend this guard."
                )
                continue
            # A behaviour may legitimately target an origin group as well as a
            # plain origin, so both are valid names for rule 5.
            origin_ids = [origin_id for origin_id, _, _ in origins] + groups
            for origin_id, oac, references in origins:
                for name in references:
                    referenced[name] = label
                    wired_oacs.add(name)
                if oac is not None and not OAC_REFERENCE.search(oac):
                    findings.append(
                        f"{prefix}: an origin sets origin_access_control_id to "
                        f"`{oac}`, which this guard cannot resolve to a declared "
                        "aws_cloudfront_origin_access_control"
                    )
                if origin_id is None:
                    findings.append(f"{prefix}: an origin block declares no origin_id")
                elif origin_id not in targets:
                    findings.append(
                        f"{prefix}: origin {origin_id} is consumed by nothing — no cache "
                        "behaviour targets it and no origin_group names it, so it "
                        "is never served"
                    )
            for target in targets:
                if target is None:
                    findings.append(
                        f"{prefix}: a cache behaviour declares no target_origin_id"
                    )
                elif target not in origin_ids:
                    findings.append(
                        f"{prefix}: a cache behaviour targets {target}, which no origin "
                        "block declares"
                    )

    for name, label in sorted(declared.items()):
        if name not in referenced:
            findings.append(
                f"{label}: {name} is declared but no origin references it. An unused origin "
                "access control reads as a control that exists; wire it to an origin "
                "or remove it (AWS ARCH-04)."
            )
    for name, label in sorted(referenced.items()):
        if name not in declared:
            findings.append(
                f"{label}: an origin references {name}, which is not declared"
            )
    if grants and not wired_oacs:
        for name, label in sorted(grants.items()):
            findings.append(
                f"{label}: {name} grants {CLOUDFRONT_SERVICE_PRINCIPAL}, but no origin uses "
                "an origin access control or identity, so nothing can read the bucket "
                "through CloudFront. This is the dead bucket policy AWS ARCH-04 "
                "removed."
            )
    return findings


def terraform_sources():
    return {
        path.relative_to(ROOT).as_posix(): path.read_text(encoding="utf-8")
        for path in sorted(TERRAFORM_DIR.rglob("*.tf"))
        if ".terraform" not in path.parts
    }


# ── The tree as it stands ────────────────────────────────────────────────────
class RepositoryTests(unittest.TestCase):
    def test_no_dead_or_dangling_cloudfront_wiring(self):
        sources = terraform_sources()
        self.assertTrue(sources, f"no .tf files found under {TERRAFORM_DIR}")
        findings = audit(sources)
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_distribution_is_still_found(self):
        # Without this the test above would pass on a tree where the
        # distribution had been renamed out of the guard's reach.
        found = {
            name
            for text in terraform_sources().values()
            for name in distributions(text)
        }
        self.assertEqual(found, {"platform"})

    def test_the_tree_declares_no_origin_access_control(self):
        # The ARCH-04 end state, asserted directly: an OAC may come back only
        # with an origin that uses it, and the audit above is what allows that.
        declared = {
            name for text in terraform_sources().values() for name in declared_oacs(text)
        }
        self.assertEqual(declared, set())


# ── Negative self-tests: every one is a way the wiring can rot ───────────────
DISTRIBUTION = (
    'resource "aws_cloudfront_distribution" "platform" {\n'
    "  origin {\n"
    "    domain_name = var.alb_dns_name\n"
    "    origin_id   = local.alb_origin_id\n"
    "  }\n"
    "  default_cache_behavior {\n"
    "    target_origin_id = local.alb_origin_id\n"
    "  }\n"
    "}\n"
)
OAC = (
    'resource "aws_cloudfront_origin_access_control" "static" {\n'
    '  name             = "p-static-oac"\n'
    '  signing_behavior = "always"\n'
    "}\n"
)
BUCKET_GRANT = (
    'data "aws_iam_policy_document" "static_site" {\n'
    "  statement {\n"
    '    actions = ["s3:GetObject"]\n'
    "    principals {\n"
    '      type        = "Service"\n'
    '      identifiers = ["cloudfront.amazonaws.com"]\n'
    "    }\n"
    "  }\n"
    "}\n"
)
S3_ORIGIN = (
    "  origin {\n"
    "    domain_name              = var.static_bucket_domain\n"
    "    origin_id                = local.s3_origin_id\n"
    "    origin_access_control_id = aws_cloudfront_origin_access_control.static.id\n"
    "  }\n"
)


def tree(*documents):
    return {f"f{index}.tf": text for index, text in enumerate(documents)}


class GuardCatchesDeadWiringTests(unittest.TestCase):
    def test_the_current_tree_shape_is_clean(self):
        self.assertEqual(audit(tree(DISTRIBUTION)), [])

    def test_catches_the_original_defect(self):
        # The tree exactly as it was before ARCH-04: an OAC and a CloudFront
        # bucket grant beside a distribution with only an ALB origin.
        findings = audit(tree(DISTRIBUTION + OAC + BUCKET_GRANT))
        self.assertEqual(len(findings), 2, findings)
        self.assertTrue(any("is declared but no origin" in f for f in findings))
        self.assertTrue(any("dead bucket policy" in f for f in findings))

    def test_catches_an_unused_oac_on_its_own(self):
        findings = audit(tree(DISTRIBUTION + OAC))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("control that exists", findings[0])

    def test_catches_an_unused_oac_declared_in_another_file(self):
        findings = audit(tree(DISTRIBUTION, OAC))
        self.assertEqual(len(findings), 1, findings)

    def test_accepts_an_oac_that_is_actually_wired(self):
        wired = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id = local.alb_origin_id\n"
            "  }\n"
            + S3_ORIGIN
            + "  default_cache_behavior {\n"
            "    target_origin_id = local.alb_origin_id\n"
            "  }\n"
            "  ordered_cache_behavior {\n"
            '    path_pattern     = "/portal/*"\n'
            "    target_origin_id = local.s3_origin_id\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(audit(tree(wired + OAC + BUCKET_GRANT)), [])

    def test_catches_an_origin_referencing_an_oac_that_is_not_declared(self):
        wired = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            + S3_ORIGIN
            + "  default_cache_behavior {\n"
            "    target_origin_id = local.s3_origin_id\n"
            "  }\n"
            "}\n"
        )
        findings = audit(tree(wired))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("which is not declared", findings[0])

    def test_catches_an_origin_no_behaviour_targets(self):
        orphan = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id = local.alb_origin_id\n"
            "  }\n"
            "  origin {\n"
            "    origin_id = local.orphan_origin_id\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.alb_origin_id\n"
            "  }\n"
            "}\n"
        )
        findings = audit(tree(orphan))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("is consumed by nothing", findings[0])

    def test_catches_a_behaviour_pointing_at_no_origin(self):
        dangling = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id = local.alb_origin_id\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.alb_origin_id\n"
            "  }\n"
            "  ordered_cache_behavior {\n"
            "    target_origin_id = local.gone_origin_id\n"
            "  }\n"
            "}\n"
        )
        findings = audit(tree(dangling))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("which no origin block declares", findings[0])

    def test_alignment_does_not_hide_the_wiring(self):
        squashed = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "origin {\n"
            "origin_id=local.alb_origin_id\n"
            "}\n"
            "default_cache_behavior {\n"
            "   target_origin_id    =    local.alb_origin_id\n"
            "}\n"
            "}\n"
        )
        self.assertEqual(audit(tree(squashed)), [])

    def test_a_commented_out_wire_does_not_satisfy_the_guard(self):
        commented = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id = local.alb_origin_id\n"
            "    # origin_access_control_id = "
            "aws_cloudfront_origin_access_control.static.id\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.alb_origin_id\n"
            "  }\n"
            "}\n"
        )
        findings = audit(tree(commented + OAC))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("is declared but no origin", findings[0])

    def test_a_cloudfront_grant_is_accepted_once_an_oac_is_wired(self):
        # The bucket-policy finding is about the OAC being absent, not about
        # the principal: it must not fire on a tree that is correctly wired.
        wired = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            + S3_ORIGIN
            + "  default_cache_behavior {\n"
            "    target_origin_id = local.s3_origin_id\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(audit(tree(wired + OAC + BUCKET_GRANT)), [])

    def test_an_unresolvable_oac_expression_is_reported_not_waved_through(self):
        opaque = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id                = local.alb_origin_id\n"
            "    origin_access_control_id = var.oac_id\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.alb_origin_id\n"
            "  }\n"
            "}\n"
        )
        findings = audit(tree(opaque))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("cannot resolve", findings[0])

    # ── Cases an independent review found the first version got wrong ────────

    def test_a_trailing_comment_on_an_attribute_is_not_a_missing_attribute(self):
        # The first version anchored the value on `$` after excluding `#`, so
        # `origin_id = local.alb_origin_id # the ALB` read as "declares no
        # origin_id" AND "a behaviour targets an origin nothing declares" —
        # two false failures on a cosmetic edit.
        commented = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id = local.alb_origin_id # the ALB\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.alb_origin_id\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(audit(tree(commented)), [])

    def test_an_origin_used_only_by_an_origin_group_is_not_dead(self):
        # CloudFront origin failover: the members are served through the
        # group, so requiring a behaviour to target each one directly would
        # reject a legitimate configuration.
        failover = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id = local.primary_id\n"
            "  }\n"
            "  origin {\n"
            "    origin_id = local.failover_id\n"
            "  }\n"
            "  origin_group {\n"
            "    origin_id = local.group_id\n"
            "    member {\n"
            "      origin_id = local.primary_id\n"
            "    }\n"
            "    member {\n"
            "      origin_id = local.failover_id\n"
            "    }\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.group_id\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(audit(tree(failover)), [])

    def test_a_dynamic_origin_block_is_reported_as_unreadable(self):
        # A text reader cannot see origins generated by a dynamic block. Say
        # so loudly rather than mis-report every behaviour that targets one.
        dynamic = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            '  dynamic "origin" {\n'
            "    for_each = var.origins\n"
            "    content {\n"
            "      origin_id = origin.value.id\n"
            "    }\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.alb_origin_id\n"
            "  }\n"
            "}\n"
        )
        findings = audit(tree(dynamic))
        self.assertTrue(findings)
        self.assertIn("CANNOT VERIFY", findings[0])

    def test_catches_the_bucket_grant_written_inline_on_the_bucket_policy(self):
        # The likeliest way the removed policy returns is not a policy
        # document but a jsonencode on aws_s3_bucket_policy, which the first
        # version of this guard could not see at all.
        inline = (
            'resource "aws_s3_bucket_policy" "static_site" {\n'
            "  bucket = var.static_site_bucket_id\n"
            "  policy = jsonencode({\n"
            "    Statement = [{\n"
            '      Action    = "s3:GetObject"\n'
            '      Principal = { Service = "cloudfront.amazonaws.com" }\n'
            "    }]\n"
            "  })\n"
            "}\n"
        )
        findings = audit(tree(DISTRIBUTION + inline))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("aws_s3_bucket_policy.static_site", findings[0])

    def test_the_legacy_origin_access_identity_is_covered_too(self):
        oai = (
            'resource "aws_cloudfront_origin_access_identity" "static" {\n'
            '  comment = "p-static"\n'
            "}\n"
        )
        findings = audit(tree(DISTRIBUTION + oai))
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("aws_cloudfront_origin_access_identity.static", findings[0])

    def test_a_wired_legacy_origin_access_identity_is_accepted(self):
        wired = (
            'resource "aws_cloudfront_distribution" "platform" {\n'
            "  origin {\n"
            "    origin_id = local.s3_origin_id\n"
            "    s3_origin_config {\n"
            "      origin_access_identity = "
            "aws_cloudfront_origin_access_identity.static.cloudfront_access_identity_path\n"
            "    }\n"
            "  }\n"
            "  default_cache_behavior {\n"
            "    target_origin_id = local.s3_origin_id\n"
            "  }\n"
            "}\n"
            'resource "aws_cloudfront_origin_access_identity" "static" {\n'
            '  comment = "p-static"\n'
            "}\n"
        )
        self.assertEqual(audit(tree(wired)), [])

    def test_a_principal_named_only_in_a_comment_is_not_a_grant(self):
        prose = (
            'data "aws_iam_policy_document" "notes" {\n'
            "  # cloudfront.amazonaws.com would go here if we served the bucket\n"
            "  statement {\n"
            '    actions = ["s3:GetObject"]\n'
            "    principals {\n"
            '      type        = "AWS"\n'
            '      identifiers = ["arn:aws:iam::111122223333:root"]\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(audit(tree(DISTRIBUTION + prose)), [])

    def test_a_tree_with_no_distribution_at_all_is_not_a_finding(self):
        # enable_cloudfront = false is a supported deployment; the guard has
        # nothing to say about it, and must not invent something.
        self.assertEqual(audit(tree('resource "aws_s3_bucket" "x" {}\n')), [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
