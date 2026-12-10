"""Offline guard: the customer-managed KMS key must carry the service grants its
consumers need (board AWS ARCH-02).

CloudWatch Logs and SNS use a KMS key under their OWN service principal, so they
read the KEY policy; an IAM policy on a role cannot grant them anything. A key
with no explicit policy gets the AWS default — account root with `kms:*` — which
grants no service principal at all, and associating it with a log group or an
encrypted topic is then unsupported. This test fails if a module encrypts a
CloudWatch log group or an SNS topic with the module-supplied CMK while the
module that declares that CMK has no key policy naming the required principals.

Text checks over the module files, not a Terraform parser: no cloud, no init.
"""

from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]
MODULES = ROOT / "infra" / "terraform" / "modules"

# The encrypted-resource attribute each service uses for its KMS key.
KMS_ATTRIBUTES = {
    "aws_cloudwatch_log_group": "kms_key_id",
    "aws_sns_topic": "kms_master_key_id",
}

# Service principal -> actions its key-policy grant must contain. The logs
# principal is regional (logs.<region>.amazonaws.com), hence the pattern.
REQUIRED_GRANTS = {
    re.compile(r"^logs\.[^.\s]+\.amazonaws\.com$"): {
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:ReEncrypt*",
        "kms:GenerateDataKey*",
        "kms:Describe*",
    },
    re.compile(r"^cloudwatch\.amazonaws\.com$"): {
        "kms:GenerateDataKey*",
        "kms:Decrypt",
    },
}

RESOURCE = re.compile(r'^resource\s+"([^"]+)"\s+"([^"]+)"\s*\{', re.MULTILINE)
POLICY_DOCUMENT = re.compile(r'^data\s+"aws_iam_policy_document"\s+"([^"]+)"\s*\{', re.MULTILINE)
LIST_VALUES = re.compile(r'"([^"]+)"')
# A Terraform interpolation collapses to a single token so the regional logs
# principal written as "logs.${data.aws_region...name}.amazonaws.com" still
# matches the pattern above.
INTERPOLATION = re.compile(r"\$\{[^}]*\}")


def module_names():
    return sorted(path.name for path in MODULES.iterdir() if path.is_dir())


def module_source(module):
    return "\n".join(
        path.read_text(encoding="utf-8") for path in sorted((MODULES / module).glob("*.tf"))
    )


def block_body(text, open_brace_index):
    """Return the body of the block whose opening brace is at open_brace_index."""
    depth = 0
    for index in range(open_brace_index, len(text)):
        if text[index] == "{":
            depth += 1
        elif text[index] == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_index + 1 : index]
    raise AssertionError("unbalanced braces in Terraform source")


def blocks(text, header):
    for match in header.finditer(text):
        yield match.groups(), block_body(text, match.end() - 1)


def cmk_consumers(text):
    """(resource type, name, kms expression) for each log group / topic encrypted here."""
    found = []
    for (resource_type, name), body in blocks(text, RESOURCE):
        attribute = KMS_ATTRIBUTES.get(resource_type)
        if attribute is None:
            continue
        assignment = re.search(rf"^\s*{attribute}\s*=\s*(.+)$", body, re.MULTILINE)
        if assignment and assignment.group(1).strip() != "null":
            found.append((resource_type, name, assignment.group(1).strip()))
    return found


def declares_kms_key(text):
    return any(resource_type == "aws_kms_key" for (resource_type, _), _ in blocks(text, RESOURCE))


def attached_policy_documents(text):
    """Names of the policy documents attached to a KMS key in this module."""
    names = set()
    for (resource_type, _), body in blocks(text, RESOURCE):
        if resource_type == "aws_kms_key":
            inline = re.search(r"^\s*policy\s*=\s*(.+)$", body, re.MULTILINE)
            if inline:
                names.update(re.findall(r"aws_iam_policy_document\.(\w+)", inline.group(1)))
        elif resource_type == "aws_kms_key_policy":
            policy = re.search(r"^\s*policy\s*=\s*(.+)$", body, re.MULTILINE)
            if policy:
                names.update(re.findall(r"aws_iam_policy_document\.(\w+)", policy.group(1)))
    return names


def granted_actions(text, document_names):
    """principal identifier -> set of actions, across the named policy documents."""
    grants = {}
    for (name,), document in blocks(text, POLICY_DOCUMENT):
        if name not in document_names:
            continue
        for _, statement in blocks(document, re.compile(r"^\s*statement\s*\{", re.MULTILINE)):
            actions_match = re.search(r"actions\s*=\s*\[(.*?)\]", statement, re.DOTALL)
            actions = set(LIST_VALUES.findall(actions_match.group(1))) if actions_match else set()
            for _, principal in blocks(statement, re.compile(r"^\s*principals\s*\{", re.MULTILINE)):
                identifiers = re.search(r"identifiers\s*=\s*\[(.*?)\]", principal, re.DOTALL)
                if not identifiers:
                    continue
                for identifier in LIST_VALUES.findall(identifiers.group(1)):
                    key = INTERPOLATION.sub("REGION", identifier)
                    grants.setdefault(key, set()).update(actions)
    return grants


def missing_grants(text):
    """Required service grants the module's KMS key policy does not provide."""
    documents = attached_policy_documents(text)
    if not documents:
        return ["no key policy is attached to the KMS key (AWS applies the default: account root only)"]
    grants = granted_actions(text, documents)
    missing = []
    for pattern, required in REQUIRED_GRANTS.items():
        matched = [
            actions for identifier, actions in grants.items() if pattern.match(identifier)
        ]
        if not matched:
            missing.append(f"no statement for a principal matching {pattern.pattern}")
            continue
        granted = set().union(*matched)
        absent = sorted(required - granted)
        if absent:
            missing.append(f"{pattern.pattern} is missing {', '.join(absent)}")
    return missing


class KmsKeyPolicyGuardTests(unittest.TestCase):
    def test_a_module_encrypts_log_groups_and_a_topic_with_the_cmk(self):
        # Keeps the guard honest: if these consumers are renamed or removed the
        # test below would pass vacuously, so assert they are still there.
        consumers = {
            resource_type
            for module in module_names()
            for resource_type, _, _ in cmk_consumers(module_source(module))
        }
        self.assertEqual(consumers, set(KMS_ATTRIBUTES))

    def test_every_module_declaring_a_cmk_grants_the_required_service_principals(self):
        declaring = [module for module in module_names() if declares_kms_key(module_source(module))]
        self.assertTrue(declaring, "no module declares an aws_kms_key")
        for module in declaring:
            with self.subTest(module=module):
                self.assertEqual(missing_grants(module_source(module)), [])

    def test_guard_fails_a_key_with_no_policy(self):
        self.assertEqual(
            missing_grants('resource "aws_kms_key" "this" {\n  description = "x"\n}\n'),
            ["no key policy is attached to the KMS key (AWS applies the default: account root only)"],
        )

    def test_guard_fails_a_policy_without_the_service_principals(self):
        source = (
            'resource "aws_kms_key" "this" {\n  description = "x"\n}\n'
            'resource "aws_kms_key_policy" "this" {\n'
            "  key_id = aws_kms_key.this.id\n"
            "  policy = data.aws_iam_policy_document.kms_key.json\n"
            "}\n"
            'data "aws_iam_policy_document" "kms_key" {\n'
            "  statement {\n"
            '    actions   = ["kms:*"]\n'
            '    resources = ["*"]\n'
            "    principals {\n"
            '      type        = "AWS"\n'
            '      identifiers = ["arn:aws:iam::111122223333:root"]\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(
            missing_grants(source),
            [f"no statement for a principal matching {pattern.pattern}" for pattern in REQUIRED_GRANTS],
        )

    def test_guard_fails_a_logs_grant_missing_an_action(self):
        source = (
            'resource "aws_kms_key" "this" {\n  description = "x"\n}\n'
            'resource "aws_kms_key_policy" "this" {\n'
            "  policy = data.aws_iam_policy_document.kms_key.json\n"
            "}\n"
            'data "aws_iam_policy_document" "kms_key" {\n'
            "  statement {\n"
            '    actions = ["kms:Encrypt", "kms:Decrypt"]\n'
            "    principals {\n"
            '      type        = "Service"\n'
            '      identifiers = ["logs.${data.aws_region.current.name}.amazonaws.com"]\n'
            "    }\n"
            "  }\n"
            "  statement {\n"
            '    actions = ["kms:GenerateDataKey*", "kms:Decrypt"]\n'
            "    principals {\n"
            '      type        = "Service"\n'
            '      identifiers = ["cloudwatch.amazonaws.com"]\n'
            "    }\n"
            "  }\n"
            "}\n"
        )
        self.assertEqual(
            missing_grants(source),
            [r"^logs\.[^.\s]+\.amazonaws\.com$ is missing kms:Describe*, kms:GenerateDataKey*, kms:ReEncrypt*"],
        )


if __name__ == "__main__":
    unittest.main()
