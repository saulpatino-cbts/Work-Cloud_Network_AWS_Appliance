"""The artifacts bucket is wired, and the task role's grant on it is minimal (AWS #65).

REVIEW.md R-012 asked whether the AWS 1.0 release should ship object storage at
all. The question was open while the core read and wrote only Azure Blob; a
bucket and a grant that nothing used would have been permission without a
reader. That is no longer the case, read from the core on 2026-12-21:

* core #70 (T-709) is closed. `apps/cna-web/lib/storage.ts` selects S3 when
  `CNA_APPLIANCE_CLOUD=aws` and reads the bucket from `CNA_STORAGE_BUCKET`
  (`lib/blob.ts` holds the S3 client);
* core PR #256 added `cna/delivery_portal/portal_publisher.py`, which publishes
  under `portal-<engagement>/` in the same bucket with `AWS_REGION`; and
* core #260 serves the 30-day portal link from the web tier as a short-lived
  presigned URL, so both tiers read and write the bucket.

So the decision is to KEEP the bucket, the injection and the grant, and pin
them to what the core states it needs: s3:GetObject, s3:PutObject,
s3:DeleteObject and s3:ListBucket on this deployment's artifacts bucket only,
plus kms:Decrypt and kms:GenerateDataKey on the CMK that encrypts it. No bucket
configuration action (CORS, policy, ACL) and no `s3:*`.

Static only: whether the core's S3 path works end to end against a deployed
bucket is the live publish smoke, which nothing here runs.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
WORKLOAD_ROOTS = ("environments/dev/workload", "environments/prod/workload")

SOURCES = {}

DATA_HEADER = re.compile(r'(?m)^data[ \t]+"(?P<first>[^"]+)"[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
RESOURCE_HEADER = re.compile(r'(?m)^resource[ \t]+"(?P<first>[^"]+)"[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
MODULE_HEADER = re.compile(r'(?m)^module[ \t]+"(?P<first>[^"]+)"[ \t]*\{')
STATEMENT_HEADER = re.compile(r"(?m)^[ \t]*statement[ \t]*\{")
LOCALS_HEADER = re.compile(r"(?m)^locals[ \t]*\{")

#: Exactly what the core says its S3 client needs; nothing that changes the
#: bucket's own configuration.
EXPECTED_S3_ACTIONS = {"s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"}
EXPECTED_KMS_ACTIONS = {"kms:Decrypt", "kms:GenerateDataKey"}

#: The environment both tiers need to reach the bucket.
STORAGE_ENV = {
    "CNA_STORAGE_BUCKET": "module.storage.artifacts_bucket_id",
    "AWS_REGION": "var.region",
}


def setUpModule():
    for relative, text in tf_source.terraform_sources(TERRAFORM_DIR).items():
        SOURCES[relative] = tf_source.strip_comments(text)


def code(directory):
    return "\n".join(
        text for relative, text in sorted(SOURCES.items()) if relative.startswith(directory + "/")
    )


def one_block(text, header, first, second=None):
    found = [
        body
        for match, body in tf_source.blocks(text, header)
        if match.group("first") == first and (second is None or match.group("second") == second)
    ]
    if len(found) != 1:
        raise AssertionError("expected exactly one %s %s block, found %d" % (first, second or "", len(found)))
    return found[0]


def statement(policy_body, sid):
    found = [
        body
        for _m, body in tf_source.blocks(policy_body, STATEMENT_HEADER)
        if re.search(r'(?m)^\s*sid\s*=\s*"%s"' % re.escape(sid), body)
    ]
    if len(found) != 1:
        raise AssertionError("expected one statement %s, found %d" % (sid, len(found)))
    return found[0]


def listed(body, attribute):
    match = re.search(r"(?s)\b%s\s*=\s*\[(.*?)\]" % attribute, body)
    if not match:
        raise AssertionError("no %s list" % attribute)
    return [item.strip() for item in match.group(1).split(",") if item.strip()]


def local_value(text, name):
    for _m, body in tf_source.blocks(text, LOCALS_HEADER):
        match = re.search(r'(?m)^\s*%s\s*=\s*(.+)$' % re.escape(name), body)
        if match:
            return match.group(1).strip()
    raise AssertionError("local.%s not found" % name)


class TaskRoleArtifactsGrantTests(unittest.TestCase):
    def setUp(self):
        self.identity = code("modules/identity")
        self.policy = one_block(self.identity, DATA_HEADER, "aws_iam_policy_document", "ecs_task_app")

    def test_the_s3_grant_is_exactly_the_four_object_actions(self):
        body = statement(self.policy, "ArtifactsBucketAccess")
        actions = {item.strip('"') for item in listed(body, "actions")}
        self.assertEqual(actions, EXPECTED_S3_ACTIONS)

    def test_the_s3_grant_names_only_the_artifacts_bucket(self):
        body = statement(self.policy, "ArtifactsBucketAccess")
        self.assertEqual(
            listed(body, "resources"),
            ["local.artifacts_bucket_arn", "local.artifacts_objects_arn"],
        )
        bucket = local_value(self.identity, "artifacts_bucket_arn")
        objects = local_value(self.identity, "artifacts_objects_arn")
        self.assertEqual(bucket, '"arn:${data.aws_partition.current.partition}:s3:::${var.name_prefix}-artifacts-*"')
        self.assertEqual(objects, '"arn:${data.aws_partition.current.partition}:s3:::${var.name_prefix}-artifacts-*/*"')

    def test_the_wildcard_matches_the_storage_modules_bucket_name(self):
        name = local_value(code("modules/storage"), "artifacts_bucket_name")
        self.assertTrue(
            name.startswith('"${var.name_prefix}-artifacts-'),
            "the identity grant's `<prefix>-artifacts-*` would not match %s" % name,
        )

    def test_the_kms_grant_is_decrypt_and_generate_on_the_cmk_only(self):
        body = statement(self.policy, "UseCmk")
        self.assertEqual({item.strip('"') for item in listed(body, "actions")}, EXPECTED_KMS_ACTIONS)
        self.assertEqual(listed(body, "resources"), ["aws_kms_key.this.arn"])

    def test_no_task_policy_grants_bucket_configuration_or_s3_wildcard(self):
        for name in ("ecs_task_app",):
            policy = one_block(self.identity, DATA_HEADER, "aws_iam_policy_document", name)
            for forbidden in ('"s3:*"', "s3:PutBucket", "s3:DeleteBucket", "s3:PutObjectAcl"):
                with self.subTest(policy=name, action=forbidden):
                    self.assertNotIn(forbidden, policy)


class ArtifactsBucketTests(unittest.TestCase):
    def setUp(self):
        self.storage = code("modules/storage")

    def test_the_bucket_is_encrypted_with_the_cmk(self):
        body = one_block(self.storage, RESOURCE_HEADER, "aws_s3_bucket_server_side_encryption_configuration", "artifacts")
        self.assertRegex(body, r'sse_algorithm\s*=\s*"aws:kms"')
        self.assertRegex(body, r"kms_master_key_id\s*=\s*var\.kms_key_arn\b")

    def test_the_bucket_blocks_every_public_path(self):
        body = one_block(self.storage, RESOURCE_HEADER, "aws_s3_bucket_public_access_block", "artifacts")
        for setting in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            with self.subTest(setting=setting):
                self.assertRegex(body, r"%s\s*=\s*true\b" % setting)


class StorageInjectionTests(unittest.TestCase):
    def test_both_tiers_receive_the_bucket_and_region_in_both_roots(self):
        for root in WORKLOAD_ROOTS:
            body = one_block(code(root), MODULE_HEADER, "compute")
            for tier in ("api_environment", "web_environment"):
                match = re.search(r"(?s)\b%s\s*=\s*merge\(\s*\{(.*?)\}" % tier, body)
                with self.subTest(root=root, tier=tier):
                    self.assertIsNotNone(match, "%s is not a merge({...}) in %s" % (tier, root))
                    for key, value in STORAGE_ENV.items():
                        self.assertRegex(match.group(1), r"(?m)^\s*%s\s*=\s*%s\s*$" % (key, re.escape(value)))


if __name__ == "__main__":
    unittest.main()
