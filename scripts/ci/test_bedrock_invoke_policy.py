"""The Bedrock invoke grant matches the ARNs Bedrock actually checks (AWS #58).

REVIEW.md R-005. Three defects this guard keeps out:

1. The application inference profile was granted as
   `inference-profile/<name_prefix>-*`. An application profile's ARN is
   `application-inference-profile/<generated-id>`, so the grant never matched
   the ARN the app is told to invoke. The grant must name the resource's real
   `arn` attribute.
2. A request routed through a cross-Region or global inference profile needs
   InvokeModel on the foundation model in every destination Region, and, for
   global profiles, on the Region-less foundation-model ARN. That grant is
   `*`-Region, so it must carry a `bedrock:InferenceProfileArn` condition, or
   the task could call the model directly in any Region.
     https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html
     (read 2026-12-21)
3. A bare system-defined profile ID (`us.anthropic...`) was turned into a
   foundation-model ARN that does not exist.

AWS #177 (parity with Azure #138) adds the processing scope: a foundation
model is regional, a geographic profile is geography, a `global.` profile (or
an unknown prefix) is global and is refused unless the workload root's
`bedrock_allow_global_inference` is true. The Region-less ARN is granted only
for a global source, and a regional source is not granted the model elsewhere.
The behaviour is exercised by `modules/ai/tests/processing_scope.tftest.hcl`;
this guard pins the wiring.

It also pins the fail-closed input: saas cannot plan without a customer-chosen
model or profile, and no model ID is written into the code as a default.

Static only. It says nothing about whether the model is enabled in the
customer's account; the Converse probe in 210 (scripts/ci/probe_bedrock_path.py)
is the live acceptance for that.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
AI = "modules/ai"
WORKLOAD_ROOTS = ("environments/dev/workload", "environments/prod/workload")

#: Read once, through the shared reader, so an override or `.tf.json` anywhere
#: in the tree turns this guard red instead of being skipped (AWS #140).
SOURCES = {}

STATEMENT_HEADER = re.compile(r"(?m)^[ \t]*(?:statement|content)[ \t]*\{")
CONDITION_HEADER = re.compile(r"(?m)^[ \t]*condition[ \t]*\{")
DATA_HEADER = re.compile(r'(?m)^data[ \t]+"(?P<first>[^"]+)"[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
RESOURCE_HEADER = re.compile(r'(?m)^resource[ \t]+"(?P<first>[^"]+)"[ \t]+"(?P<second>[^"]+)"[ \t]*\{')
VARIABLE_HEADER = re.compile(r'(?m)^variable[ \t]+"(?P<first>[^"]+)"[ \t]*\{')
MODULE_HEADER = re.compile(r'(?m)^module[ \t]+"(?P<first>[^"]+)"[ \t]*\{')
OUTPUT_HEADER = re.compile(r'(?m)^output[ \t]+"(?P<first>[^"]+)"[ \t]*\{')

#: The actions a Converse/ConverseStream caller needs, plus the read the app
#: may make on its own profile. Anything else on the task role is a widening.
ALLOWED_TASK_ACTIONS = {
    "bedrock:InvokeModel",
    "bedrock:InvokeModelWithResponseStream",
    "bedrock:GetInferenceProfile",
}

#: Sample IDs, all real shapes from the AWS model and profile pages above.
PROFILE_IDS = (
    "us.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "eu.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "apac.amazon.nova-pro-v1:0",
    "global.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "us-gov.anthropic.claude-3-5-sonnet-20240620-v1:0",
    "jp.anthropic.claude-sonnet-4-5-20250929-v1:0",
    "in.anthropic.claude-sonnet-4-5-20250929-v1:0",
)
FOUNDATION_MODEL_IDS = (
    "anthropic.claude-sonnet-4-5-20250929-v1:0",
    "amazon.nova-pro-v1:0",
    "meta.llama3-1-70b-instruct-v1:0",
    "mistral.mistral-large-2407-v1:0",
    "cohere.command-r-plus-v1:0",
)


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


def statements(policy_body):
    """{sid: body} for every statement (literal or dynamic `content`)."""
    result = {}
    for _match, body in tf_source.blocks(policy_body, STATEMENT_HEADER):
        sid = re.search(r'(?m)^\s*sid\s*=\s*"([^"]+)"', body)
        if sid:
            result[sid.group(1)] = body
        # A dynamic block's statement lives one level further in.
        result.update(statements(body))
    return result


class BedrockInvokePolicyTests(unittest.TestCase):
    def setUp(self):
        self.ai = code(AI)
        self.policy = one_block(self.ai, DATA_HEADER, "aws_iam_policy_document", "bedrock_invoke")
        self.statements = statements(self.policy)

    def test_the_policy_has_exactly_the_three_named_statements(self):
        self.assertEqual(
            sorted(self.statements),
            [
                "InvokeApplicationInferenceProfile",
                "InvokeConfiguredSource",
                "InvokeFoundationModelThroughProfile",
            ],
        )

    def test_the_application_profile_is_granted_by_its_real_arn(self):
        body = self.statements["InvokeApplicationInferenceProfile"]
        self.assertRegex(
            body,
            r"resources\s*=\s*\[\s*aws_bedrock_inference_profile\.chat\[0\]\.arn\s*\]",
            "the application profile must be granted by aws_bedrock_inference_profile.chat[0].arn; "
            "its ARN is application-inference-profile/<generated-id>, which no name pattern matches",
        )

    def test_no_name_built_inference_profile_arn_remains(self):
        self.assertNotRegex(
            self.ai,
            r"inference-profile/\$\{(?:var\.name_prefix|local\.inference_profile_name)",
            "a name-built inference-profile ARN never matches an application profile (AWS #58)",
        )

    def test_routed_foundation_models_are_conditioned_on_the_profile(self):
        body = self.statements["InvokeFoundationModelThroughProfile"]
        self.assertRegex(body, r"resources\s*=\s*local\.routed_foundation_model_arns\b")
        conditions = [inner for _m, inner in tf_source.blocks(body, CONDITION_HEADER)]
        self.assertEqual(len(conditions), 1, "the cross-Region grant must carry one condition")
        self.assertRegex(conditions[0], r'variable\s*=\s*"bedrock:InferenceProfileArn"')
        self.assertRegex(conditions[0], r'test\s*=\s*"StringLike"')
        self.assertIn("local.system_profile_arns", conditions[0])
        self.assertIn("aws_bedrock_inference_profile.chat[0].arn", conditions[0])

    def test_routed_arns_cover_every_region_and_the_regionless_global_arn(self):
        self.assertIn('"arn:${local.partition}:bedrock:*::foundation-model/${id}"', self.ai)
        self.assertIn('"arn:${local.partition}:bedrock:::foundation-model/${id}"', self.ai)

    def test_the_task_role_gets_only_invoke_actions(self):
        lists = re.findall(r"(?s)\bactions\s*=\s*\[(.*?)\]", self.policy)
        self.assertEqual(len(lists), len(self.statements), "every statement must list its actions")
        actions = set()
        for listed in lists:
            actions.update(re.findall(r'"([^"]+)"', listed))
        self.assertTrue(actions, "no bedrock action found")
        self.assertEqual(sorted(actions - ALLOWED_TASK_ACTIONS), [])

    def test_the_task_role_is_not_given_marketplace_rights(self):
        # Least privilege: the first-use Marketplace subscription is a one-time
        # administrator action, not something the app's role does.
        for relative, text in SOURCES.items():
            with self.subTest(file=relative):
                self.assertNotIn("aws-marketplace:", text)

    def test_a_bare_profile_id_is_recognised_and_a_model_id_is_not(self):
        match = re.search(r'profile_id_pattern\s*=\s*"((?:[^"\\]|\\.)*)"', self.ai)
        self.assertIsNotNone(match, "local.profile_id_pattern is missing")
        pattern = re.compile(match.group(1).replace("\\\\", "\\"))
        for profile in PROFILE_IDS:
            with self.subTest(profile=profile):
                self.assertIsNotNone(pattern.match(profile))
                self.assertEqual(pattern.match(profile).group(2), profile.split(".", 1)[1])
        for model in FOUNDATION_MODEL_IDS:
            with self.subTest(model=model):
                self.assertIsNone(pattern.match(model))

    def test_a_profile_id_becomes_an_inference_profile_arn(self):
        self.assertIn(
            '"arn:${local.partition}:bedrock:${local.region}:${local.account_id}:inference-profile/${trimspace(raw)}"',
            self.ai,
        )

    def test_provisioned_throughput_refuses_a_profile_source(self):
        body = one_block(self.ai, RESOURCE_HEADER, "aws_bedrock_provisioned_model_throughput", "chat")
        self.assertRegex(body, r"condition\s*=\s*!local\.chat_source_is_profile")


class BedrockWiringTests(unittest.TestCase):
    def test_identity_counts_the_attachment_on_a_plan_time_boolean(self):
        identity = code("modules/identity")
        body = one_block(identity, RESOURCE_HEADER, "aws_iam_role_policy", "ecs_task_bedrock")
        self.assertRegex(
            body,
            r"count\s*=\s*var\.attach_task_bedrock_policy\s*\?\s*1\s*:\s*0",
            "the JSON names the application profile ARN, unknown until apply; counting on it fails the plan",
        )

    def test_both_roots_attach_only_in_saas(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root):
                body = one_block(code(root), MODULE_HEADER, "identity")
                self.assertRegex(body, r"attach_task_bedrock_policy\s*=\s*local\.ai_saas\b")

    def test_saas_fails_closed_without_a_customer_model(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root):
                body = one_block(code(root), VARIABLE_HEADER, "bedrock_model_id")
                default = re.search(r'(?m)^\s*default\s*=\s*"([^"]*)"', body)
                self.assertIsNotNone(default)
                self.assertEqual(default.group(1), "", "no model may be assumed as a default")
                self.assertRegex(body, r'var\.ai_mode\s*!=\s*"saas"\s*\|\|')
                self.assertRegex(body, r"length\(trimspace\(var\.bedrock_model_id\)\)\s*>\s*0")

    def test_no_model_id_is_hardcoded_in_terraform(self):
        model = re.compile(r'"(?:(?:us|eu|apac|jp|au|ca|in|global|us-gov)\.)?(?:anthropic|amazon|meta|mistral|cohere|ai21)\.[a-z0-9-]+')
        for relative, text in SOURCES.items():
            with self.subTest(file=relative):
                self.assertIsNone(model.search(text), "a Bedrock model ID is written into %s" % relative)


class ProcessingScopeTests(unittest.TestCase):
    """AWS #177: global processing is an explicit opt-in."""

    def setUp(self):
        self.ai = code(AI)

    def test_the_module_opt_in_defaults_to_false(self):
        body = one_block(self.ai, VARIABLE_HEADER, "allow_global_inference")
        self.assertRegex(body, r"type\s*=\s*bool\b")
        self.assertRegex(body, r"default\s*=\s*false\b")
        self.assertRegex(body, r"nullable\s*=\s*false\b")

    def test_a_global_scope_is_refused_without_the_opt_in(self):
        body = one_block(self.ai, OUTPUT_HEADER, "processing_scope")
        self.assertRegex(body, r"value\s*=\s*local\.processing_scope\b")
        self.assertRegex(
            body,
            r'condition\s*=\s*local\.processing_scope\s*!=\s*"global"\s*\|\|\s*var\.allow_global_inference\b',
        )

    def test_an_unknown_profile_prefix_is_read_as_global(self):
        scope = re.search(r"(?s)scope\s*=\s*\((.*?)\n\s*\)", self.ai)
        self.assertIsNotNone(scope, "the per-source scope expression is missing")
        branches = [line.strip() for line in scope.group(1).strip().splitlines()]
        self.assertEqual(branches[0], 's.kind == "foundation-model" ? "regional" :')
        self.assertEqual(branches[-1], '"global"', "an unrecognised profile prefix must fail closed as global")

    def test_only_a_global_source_gets_the_regionless_arn(self):
        self.assertRegex(self.ai, r'for\s+s\s+in\s+local\.scoped_sources\s*:\s*s\.model_id\s+if\s+s\.scope\s*!=\s*"regional"')
        self.assertRegex(self.ai, r'for\s+s\s+in\s+local\.scoped_sources\s*:\s*s\.model_id\s+if\s+s\.scope\s*==\s*"global"')
        self.assertIn(
            '[for id in local.global_model_ids : "arn:${local.partition}:bedrock:::foundation-model/${id}"]',
            self.ai,
        )
        self.assertNotIn(
            '[for id in local.routed_model_ids : "arn:${local.partition}:bedrock:::foundation-model/${id}"]',
            self.ai,
        )

    def test_both_roots_declare_pass_and_report_the_scope(self):
        for root in WORKLOAD_ROOTS:
            with self.subTest(root=root):
                text = code(root)
                variable = one_block(text, VARIABLE_HEADER, "bedrock_allow_global_inference")
                self.assertRegex(variable, r"type\s*=\s*bool\b")
                self.assertRegex(variable, r"default\s*=\s*false\b")
                module = one_block(text, MODULE_HEADER, "ai")
                self.assertRegex(module, r"allow_global_inference\s*=\s*var\.bedrock_allow_global_inference\b")
                output = one_block(text, OUTPUT_HEADER, "bedrock_processing_scope")
                self.assertRegex(output, r"value\s*=\s*one\(module\.ai\[\*\]\.processing_scope\)")

    def test_the_mock_provider_test_covers_every_scope(self):
        tests = (TERRAFORM_DIR / AI / "tests" / "processing_scope.tftest.hcl").read_text(encoding="utf-8")
        for name in (
            "foundation_model_id_is_regional",
            "geographic_profile_id_is_geography",
            "global_profile_is_refused_by_default",
            "global_profile_is_allowed_with_opt_in",
        ):
            with self.subTest(run=name):
                self.assertIn('run "%s"' % name, tests)


if __name__ == "__main__":
    unittest.main()
