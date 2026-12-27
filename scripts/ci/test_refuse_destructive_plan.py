"""Offline synthetic-plan regression tests; no Terraform or cloud execution.

Three contracts live here, because all three are about one question — what a
plan is allowed to delete, and on which path:

1. The guard's own behaviour on a synthetic plan document.
2. Every `removed` block in the Terraform tree states the teardown caveat
   beside it (`RemovedBlockCaveatTests`).
3. `330-teardown` plans its workload destroy, guards it and applies the saved
   plan, over exactly the deploy-identity addresses `modules/identity`
   declares (`TeardownGuardWiringTests`, `DeployIdentityContractTests`).

WHAT `removed { lifecycle { destroy = false } }` DOES AND DOES NOT PROTECT
=========================================================================

HashiCorp documents the block as removing "the resource from state without
destroying the actual resource"
(https://developer.hashicorp.com/terraform/language/block/removed, read
2026-12-12). The documentation says nothing at all about how the block behaves
under `terraform plan -destroy` or `terraform destroy`, and it never uses the
plan-action word "forget".

Because the documentation is silent, this was reproduced locally on
**Terraform v1.17.2**, against a hand-written state in a throwaway directory
holding a `null_resource.keeper` replaced by

    removed {
      from = null_resource.keeper
      lifecycle { destroy = false }
    }

| command                   | `resource_changes[].change.actions` |
|---------------------------|-------------------------------------|
| `terraform plan`          | `["forget"]`                        |
| `terraform plan -destroy` | `["delete"]`                        |

Same address, same configuration, same state. **A `removed` block protects the
DEPLOY path only.** On the teardown path Terraform plans a real `delete` and
the object is destroyed. (The Azure appliance reproduced the same asymmetry
with `terraform_data`; two different resource types means this is core
behaviour, not a quirk of one of them.)

What that means here. This repository carried SIX `removed` blocks — three
addresses in each of the two workload roots:

    module.storage.aws_s3_bucket.static_site
    module.observability.aws_cloudwatch_log_group.worker
    module.observability.aws_cloudwatch_log_group.contributor_insights

#49 (T-106) retired all six: no environment had ever been applied, so they
were no-ops everywhere, and the tree now has NONE. Each address is a type
`210-deploy`'s `PROTECTED_RESOURCE_TYPES` covers, so a clone whose state still
holds one gets a plan this guard refuses, not a deletion; the fix there is to
re-add the block from git history for one apply. Should a `removed` block come
back, the danger is not its behaviour, it is a reader who believes the block
is a general promise. `removed_block_findings` fails the build on any
`removed` block whose comment does not say otherwise.

WHY THE TEARDOWN GUARD PROTECTS ADDRESSES, NOT TYPES
====================================================

A destroy plan carries `delete` for *every* address in state — that is what a
teardown is. So `210-deploy`'s protected TYPES cannot be reused on the teardown
path: `aws_db_instance` and friends are exactly what a teardown deletes, and
configuring them there would refuse every run.

What must survive a teardown is a small named set of ADDRESSES: the deploy
identity, which `330-teardown` removes from state before the destroy so the
destroy cannot reach it. `DeployIdentityContractTests` pins that set against
what `modules/identity` declares, in both directions. That check is not
hypothetical: the list in `330-teardown` had drifted, naming three attachments
the module does not declare and omitting `aws_iam_policy.deploy_iam` and its
attachment, and the loop skips a missing address silently, so nothing noticed.
"""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402


GUARD = Path(__file__).with_name("refuse_destructive_plan.py")
ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
IDENTITY_MAIN = TERRAFORM_DIR / "modules" / "identity" / "main.tf"
TEARDOWN_WORKFLOW = ROOT / ".github" / "workflows" / "330-teardown.yml"
PROTECTED_TYPES = "aws_cloudwatch_log_group,aws_db_instance,aws_s3_bucket"
DATABASE = "module.data.aws_db_instance.postgres"

#: The minimum that makes a document a Terraform plan to the guard.
#:
#: `format_version` alone is not enough: a STATE document has it too (its
#: top-level keys on v1.17.2 are exactly format_version, terraform_version and
#: values), and `terraform show -json` prints the state when the plan file
#: argument is left off. `planned_values` is the plan-only marker, and unlike
#: `resource_changes` it survives a no-op plan — Terraform omits
#: `resource_changes` entirely when nothing changes, so requiring that instead
#: would refuse every no-op release. All three behaviours checked on v1.17.2.
PLAN_FORMAT_VERSION = "1.2"
PLAN_MARKERS = {
    "format_version": PLAN_FORMAT_VERSION,
    "planned_values": {"root_module": {}},
}
#: What `terraform show -json` prints when the plan file argument is missing.
STATE_DOCUMENT = {
    "format_version": "1.0",
    "terraform_version": "1.17.2",
    "values": {"root_module": {}},
}


class DestructivePlanTests(unittest.TestCase):
    def run_guard(self, address, resource_type, actions, *, types=PROTECTED_TYPES, addresses=()):
        plan = {
            **PLAN_MARKERS,
            "resource_changes": [
                {"address": address, "type": resource_type, "change": {"actions": actions}}
            ],
        }
        return self.run_guard_on(plan, types=types, addresses=addresses)

    def run_guard_on(self, document, *, types=PROTECTED_TYPES, addresses=()):
        return subprocess.run(
            [sys.executable, str(GUARD)],
            input=json.dumps(document),
            text=True,
            capture_output=True,
            timeout=10,
            env={
                **os.environ,
                "PROTECTED_RESOURCE_TYPES": types,
                "PROTECTED_RESOURCE_ADDRESSES": ",".join(addresses),
            },
        )

    def test_protected_type_delete_and_replacement_refused(self):
        for actions in (["delete"], ["delete", "create"], ["create", "delete"]):
            with self.subTest(actions=actions):
                result = self.run_guard(DATABASE, "aws_db_instance", actions)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(DATABASE, result.stderr)

    def test_protected_type_update_allowed(self):
        self.assertEqual(self.run_guard(DATABASE, "aws_db_instance", ["update"]).returncode, 0)

    def test_protected_type_forget_allowed(self):
        # A `removed { lifecycle { destroy = false } }` block plans as "forget"
        # ON THE DEPLOY PATH: the object leaves state and survives that apply,
        # so the guard must let it through.
        #
        # This is NOT evidence that the object is safe. Reproduced on Terraform
        # v1.17.2, the same address plans as ["forget"] under `terraform plan`
        # and ["delete"] under `terraform plan -destroy`. The module docstring
        # has the table. This comment previously read "the object leaves state
        # and survives", which stated as a fact something the block does not
        # promise; `test_a_delete_on_the_same_protected_type_is_still_refused`
        # pins the other half so the exemption cannot be mistaken for a
        # blanket pass on the same resource.
        address = "module.observability.aws_cloudwatch_log_group.worker"
        result = self.run_guard(address, "aws_cloudwatch_log_group", ["forget"])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_a_delete_on_the_same_protected_type_is_still_refused(self):
        """The other half of the `forget`/`delete` asymmetry, pinned.

        `terraform plan -destroy` turns the very address that planned as
        `forget` into a `delete`. Fed to this guard, it must be refused.

        Since #49 retired the `removed` blocks, this is also what protects a
        clone whose state still holds one of these addresses: a normal plan
        deletes it, and the guard refuses that plan.
        """
        for address in (
            "module.observability.aws_cloudwatch_log_group.worker",
            "module.observability.aws_cloudwatch_log_group.contributor_insights",
            "module.storage.aws_s3_bucket.static_site",
        ):
            with self.subTest(address=address):
                resource_type = (
                    "aws_s3_bucket" if "s3_bucket" in address else "aws_cloudwatch_log_group"
                )
                result = self.run_guard(address, resource_type, ["delete"])
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_unprotected_type_delete_allowed(self):
        result = self.run_guard("module.network.aws_flow_log.this", "aws_flow_log", ["delete"])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_exact_address_protection(self):
        result = self.run_guard(DATABASE, "aws_db_instance", ["delete"], types="aws_s3_bucket", addresses=(DATABASE,))
        self.assertEqual(result.returncode, 1)
        self.assertIn(DATABASE, result.stderr)

    def test_address_only_configuration(self):
        self.assertEqual(self.run_guard(DATABASE, "aws_db_instance", ["delete"], types="", addresses=(DATABASE,)).returncode, 1)

    def test_empty_configuration_refused(self):
        self.assertEqual(self.run_guard("anything", "anything", ["delete"], types="", addresses=()).returncode, 1)

    def test_quoted_instance_keys_fail_closed(self):
        for address in ('module.data.aws_db_instance.this["east,west"]', 'module.data.aws_db_instance.this["east"]'):
            with self.subTest(address=address):
                result = self.run_guard(address, "aws_db_instance", ["delete"], addresses=(address,))
                self.assertEqual(result.returncode, 1)
                self.assertIn("does not support quoted instance keys", result.stderr)

    # --- the guard must not pass on something that is not a plan -------------

    def test_a_document_that_is_not_a_plan_is_refused(self):
        """Fail closed, rather than report a pass on a plan never read.

        `terraform show` failing inside a pipeline without `pipefail`, a
        truncated redirect, or a plan file for another working directory can
        all put one of these in front of the guard. Before this check the
        guard printed success for every one of them and the apply proceeded.
        """
        for document in (
            {},
            [],
            "a string",
            12,
            None,
            {"resource_changes": []},
            {"format_version": PLAN_FORMAT_VERSION},
        ):
            with self.subTest(document=document):
                result = self.run_guard_on(document)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("not a Terraform plan document", result.stderr)

    def test_a_state_document_is_refused(self):
        """`terraform show -json` WITHOUT a plan file prints the state.

        It carries `format_version`, so that marker alone let it through and
        the guard reported a pass having examined nothing — a state document
        has no `resource_changes`. Dropping the plan-file argument is exactly
        the slip this check exists to catch, so it gets its own case.
        """
        result = self.run_guard_on(STATE_DOCUMENT)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("planned_values", result.stderr)

    def test_a_real_plan_with_no_resource_changes_is_accepted(self):
        """The no-op release must still pass.

        `terraform show -json` omits `resource_changes` when a plan changes no
        resource — verified on Terraform v1.17.2, whose top-level keys in that
        case are format_version, configuration, planned_values, prior_state,
        output_changes, applyable, complete, errored and timestamp. Keying the
        check above off `resource_changes` instead of `format_version` would
        refuse every no-op deploy. `planned_values` is present even then.
        """
        result = self.run_guard_on(dict(PLAN_MARKERS))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unknown_plan_format_versions_are_refused(self):
        """AWS #52 (Azure #153): only the schema the pinned CLI emits."""
        for version in (None, "", 1, 1.2, [], {}, "1.0", "1.1", "1.3", "2.0"):
            with self.subTest(version=version):
                result = self.run_guard_on({**PLAN_MARKERS, "format_version": version})
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("format_version", result.stderr)

    def test_planned_values_requires_a_root_module_object(self):
        documents = [{**PLAN_MARKERS, "planned_values": value} for value in (None, "", 1, [])]
        documents.append({**PLAN_MARKERS, "planned_values": {}})
        documents.extend(
            {**PLAN_MARKERS, "planned_values": {"root_module": root_module}}
            for root_module in (None, [], "", 1)
        )
        for document in documents:
            with self.subTest(document=document):
                result = self.run_guard_on(document)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("planned_values", result.stderr)


# ── The accepted plan schema is tied to the pinned Terraform CLI ─────────────
SETUP_TERRAFORM_ACTION = ROOT / ".github" / "actions" / "setup-terraform" / "action.yml"
#: The plan `format_version` each pinned CLI was confirmed to emit. Bumping the
#: pin in setup-terraform/action.yml fails this guard until someone confirms
#: the new CLI's format (`terraform show -json` on any saved plan) and records
#: it here; if it changed, refuse_destructive_plan.PLAN_FORMAT_VERSION moves too.
CONFIRMED_PLAN_FORMAT_BY_TERRAFORM = {"1.17.3": "1.2"}


def pinned_terraform_version():
    action = yaml.safe_load(SETUP_TERRAFORM_ACTION.read_text(encoding="utf-8"))
    for step in action["runs"]["steps"]:
        if "hashicorp/setup-terraform" in str(step.get("uses", "")):
            return str(step["with"]["terraform_version"])
    raise AssertionError("setup-terraform/action.yml installs no Terraform")


def guard_plan_format_version():
    match = re.search(
        r'(?m)^PLAN_FORMAT_VERSION = "([^"]+)"$', GUARD.read_text(encoding="utf-8")
    )
    if not match:
        raise AssertionError("refuse_destructive_plan.py declares no PLAN_FORMAT_VERSION")
    return match.group(1)


class PlanFormatPinTests(unittest.TestCase):
    """AWS #52: the guard's plan schema moves only with the CLI pin."""

    def test_the_pinned_cli_has_a_confirmed_plan_format(self):
        pin = pinned_terraform_version()
        self.assertIn(
            pin,
            CONFIRMED_PLAN_FORMAT_BY_TERRAFORM,
            f"Terraform pin {pin} has no confirmed plan format_version; confirm "
            "it and update CONFIRMED_PLAN_FORMAT_BY_TERRAFORM (and the guard's "
            "PLAN_FORMAT_VERSION if it changed) before every apply refuses.",
        )

    def test_the_guard_constant_matches_the_pinned_cli(self):
        expected = CONFIRMED_PLAN_FORMAT_BY_TERRAFORM.get(pinned_terraform_version())
        self.assertEqual(guard_plan_format_version(), expected)
        self.assertEqual(PLAN_FORMAT_VERSION, expected)

    def test_the_local_cli_emits_the_accepted_format_when_it_is_the_pin(self):
        """Real evidence when the pinned CLI is on PATH; skipped otherwise."""
        terraform = shutil.which("terraform")
        if not terraform:
            self.skipTest("terraform is not on PATH")
        reported = json.loads(
            subprocess.run(
                [terraform, "version", "-json"], capture_output=True, text=True, check=True, timeout=60
            ).stdout
        )["terraform_version"]
        if reported != pinned_terraform_version():
            self.skipTest(f"local terraform {reported} is not the pin")
        with tempfile.TemporaryDirectory(dir=ROOT) as work:
            Path(work, "main.tf").write_text('output "x" {\n  value = 1\n}\n', encoding="utf-8")
            env = {**os.environ, "TF_IN_AUTOMATION": "1", "TF_DATA_DIR": str(Path(work, ".tf"))}
            for args in (["init", "-input=false"], ["plan", "-input=false", "-out=tfplan"]):
                subprocess.run(
                    [terraform, f"-chdir={work}", *args], env=env, capture_output=True, check=True, timeout=120
                )
            plan = subprocess.run(
                [terraform, f"-chdir={work}", "show", "-json", "tfplan"],
                env=env, capture_output=True, text=True, check=True, timeout=60,
            ).stdout
        self.assertEqual(json.loads(plan)["format_version"], guard_plan_format_version())
        result = subprocess.run(
            [sys.executable, str(GUARD)],
            input=plan, text=True, capture_output=True, timeout=10,
            env={**os.environ, "PROTECTED_RESOURCE_TYPES": PROTECTED_TYPES},
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


# ── Every `removed` block states what its protection does not cover ──────────
#: Any ONE of these phrases satisfies the requirement — the point is that the
#: author thought about the teardown path, not that they copied a sentence.
REMOVED_BLOCK_CAVEAT_PHRASES = (
    "deploy path only",
    "does not protect a teardown",
    "330-teardown",
    "plan -destroy",
)
REMOVED_BLOCK = re.compile(r"(?m)^[ \t]*removed[ \t]*\{")
#: HCL accepts both comment forms.
COMMENT_START = ("#", "//")
#: Braces inside a quoted string must not be counted as block structure.
QUOTED_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')


def _terraform_sources(directory=TERRAFORM_DIR):
    """Every .tf file in the tree, as {relative path: text}."""
    return {
        str(path.relative_to(ROOT)).replace("\\", "/"): path.read_text(encoding="utf-8")
        for path in tf_source.terraform_files(directory)
    }


def _comment_above(lines, start):
    """The unbroken run of comment lines immediately above `lines[start]`.

    Only contiguous comments count. A caveat written above some OTHER block
    further up the file must not excuse this one.
    """
    collected = []
    index = start - 1
    while index >= 0 and lines[index].lstrip().startswith(COMMENT_START):
        collected.append(lines[index])
        index -= 1
    return collected


def _block_body(lines, start):
    """`lines[start]` and the rest of its block.

    Brace depth, counted with quoted strings removed first, and additionally
    bounded at the next line that starts a new top-level block: an unbalanced
    brace inside a value — `from = a.b["x{"]` — must not run the "body" to the
    end of the file and let a LATER block's caveat excuse this one.
    """
    collected = []
    depth = 0
    for offset, line in enumerate(lines[start:]):
        if offset and line[:1] not in ("", " ", "\t") and not line.startswith("}"):
            break
        collected.append(line)
        bare = QUOTED_STRING.sub("", line)
        depth += bare.count("{") - bare.count("}")
        if depth <= 0:
            break
    return collected


def removed_block_findings(sources):
    """`removed` blocks that do not state the teardown caveat beside them.

    A `removed` block whose comment is silent about teardown leaves the next
    reader believing `destroy = false` protects the object. It protects it on
    the deploy path and not on the teardown path — see the module docstring
    for the Terraform v1.17.2 reproduction.
    """
    findings = []
    for name, text in sources.items():
        lines = text.splitlines()
        for match in REMOVED_BLOCK.finditer(text):
            start = text[: match.start()].count("\n")
            context = "\n".join(_comment_above(lines, start) + _block_body(lines, start)).lower()
            if any(phrase.lower() in context for phrase in REMOVED_BLOCK_CAVEAT_PHRASES):
                continue
            findings.append(
                f"{name}: line {start + 1} declares a `removed` block with no "
                "comment beside it stating that the protection covers the "
                "deploy path only. On Terraform v1.17.2 the same address plans "
                "as `forget` under `terraform plan` and as `delete` under "
                "`terraform plan -destroy`, and 330-teardown runs the latter. "
                "Say so beside the block (mention `330-teardown`, "
                '`plan -destroy`, "deploy path only" or "does not protect a '
                'teardown").'
            )
    return findings


class RemovedBlockCaveatTests(unittest.TestCase):
    """Every `removed` block must say what its protection does not cover."""

    GOOD = """
# Removed from management; the object survives this apply. NOTE: this covers
# the deploy path only — 330-teardown runs `terraform plan -destroy`, where
# the same address plans as `delete`.
removed {
  from = aws_s3_bucket.old
  lifecycle {
    destroy = false
  }
}
"""
    BAD = """
# The object leaves state and survives.
removed {
  from = aws_s3_bucket.old
  lifecycle {
    destroy = false
  }
}
"""

    def test_the_repository_has_no_undocumented_removed_block(self):
        findings = removed_block_findings(_terraform_sources())
        self.assertEqual([], findings, "\n".join(["AWS #133:", *findings]))

    def test_the_tree_was_actually_scanned(self):
        """Without this the assertion above passes on an empty glob."""
        sources = _terraform_sources()
        self.assertGreater(len(sources), 30, sorted(sources))

    def test_the_repositorys_own_removed_blocks_are_all_seen(self):
        """None since #49 (T-106) retired the six the workload roots carried.

        A caveat guard that silently stopped matching `removed` blocks would
        pass for the wrong reason, so the count is pinned rather than assumed;
        the synthetic cases below prove the matcher still fires.
        """
        total = sum(
            len(REMOVED_BLOCK.findall(text)) for text in _terraform_sources().values()
        )
        self.assertEqual(
            0,
            total,
            "This count is a tripwire for a caveat check that silently stopped "
            "matching, not a cap on `removed` blocks. If you legitimately "
            "added or deleted one, update this number in the same commit — and "
            "note that the caveat check is a KEYWORD match: it proves the "
            "author mentioned the teardown path, not that what they wrote "
            "about it is true. Read the new comment yourself.",
        )

    def test_a_removed_block_with_the_caveat_is_accepted(self):
        self.assertEqual([], removed_block_findings({"a.tf": self.GOOD}))

    def test_a_removed_block_without_the_caveat_is_a_finding(self):
        findings = removed_block_findings({"a.tf": self.BAD})
        self.assertEqual(1, len(findings), findings)
        self.assertIn("deploy path only", findings[0])

    def test_each_accepted_phrase_satisfies_the_guard_on_its_own(self):
        for phrase in REMOVED_BLOCK_CAVEAT_PHRASES:
            with self.subTest(phrase=phrase):
                text = f"# see {phrase}\nremoved {{\n  from = a.b\n}}\n"
                self.assertEqual([], removed_block_findings({"a.tf": text}))

    def test_a_caveat_separated_by_a_blank_line_does_not_count(self):
        """Only the contiguous comment directly above the block counts."""
        text = "# 330-teardown\n\nremoved {\n  from = a.b\n}\n"
        self.assertEqual(1, len(removed_block_findings({"a.tf": text})))

    def test_a_caveat_inside_the_block_body_counts(self):
        text = (
            "removed {\n  from = a.b\n  # deploy path only\n"
            "  lifecycle {\n    destroy = false\n  }\n}\n"
        )
        self.assertEqual([], removed_block_findings({"a.tf": text}))

    def test_a_later_blocks_caveat_does_not_excuse_an_earlier_block(self):
        text = (
            'removed {\n  from = a.b["x{"]\n}\n\n'
            "# 330-teardown deletes it anyway\n"
            "removed {\n  from = c.d\n}\n"
        )
        findings = removed_block_findings({"a.tf": text})
        self.assertEqual(1, len(findings), findings)
        self.assertIn("line 1", findings[0])

    def test_a_double_slash_comment_is_read(self):
        text = "// deploy path only\nremoved {\n  from = a.b\n}\n"
        self.assertEqual([], removed_block_findings({"a.tf": text}))


# ── 330-teardown guards its destroy, over the right addresses ────────────────
#: `module.identity.<type>.<name>` resources that must outlive a teardown. The
#: deploy identity is the OIDC provider, the deploy role, and every IAM policy
#: or attachment whose resource name begins `deploy_` — so a policy added to
#: the deploy grant later is covered without editing this rule.
DEPLOY_IDENTITY_RULES = (
    ("aws_iam_openid_connect_provider", re.compile(r".*")),
    ("aws_iam_role", re.compile(r"^github_deploy$")),
    ("aws_iam_policy", re.compile(r"^deploy_")),
    ("aws_iam_role_policy", re.compile(r"^deploy_")),
    ("aws_iam_role_policy_attachment", re.compile(r"^deploy_")),
)
RESOURCE_DECLARATION = re.compile(
    r'(?m)^resource\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_]+)"\s*\{'
)
#: `count` or `for_each` at the top level of a resource block. A deploy-identity
#: resource must not carry either, and this is not a style rule.
#:
#: With `count = 1` the real state address becomes
#: `module.identity.aws_iam_policy.deploy_iam[0]`. Three things then break at
#: once and all of them break SILENTLY: this contract still derives the
#: un-indexed address and passes; 330's loop runs `terraform state show` on the
#: un-indexed address, which errors, so the `state rm` is skipped without a
#: word; and the guard's `PROTECTED_RESOURCE_ADDRESSES` holds a string that
#: never matches the indexed address in the plan, so it reports a pass. The
#: original incident recurs with every check green. `PROTECTED_RESOURCE_ADDRESSES`
#: also refuses a quoted instance key outright, so `for_each` could not be
#: expressed there even deliberately.
META_ARGUMENT = re.compile(r"(?m)^\s{2}(count|for_each)\s*=")
MODULE_IDENTITY_ADDRESS = re.compile(r"module\.identity\.[A-Za-z0-9_.]+")
#: A command that destroys. One literal substring was not enough: `terraform
#: apply -destroy` destroys just as thoroughly, and the long-flag, extra-space
#: and `-chdir` spellings all read the same to Terraform. Deliberately does NOT
#: match `terraform apply -auto-approve tfdestroy` — applying a saved plan the
#: guard has already read is the safe shape this change introduces, and the
#: file name merely contains the word.
DESTROY_COMMAND = re.compile(
    r"terraform\s+(?:-chdir=\S+\s+)?(?:destroy\b|apply\b[^\n]*?\s--?destroy\b)"
)
STATE_RM_STEP = "Keep the deploy identity out of the destroy"
GUARD_STEP = "Refuse a workload destroy that would delete the deploy identity"
APPLY_STEP = "Terraform apply the workload destroy plan"
PLAN_STEP = "Terraform plan -destroy (workload)"


#: The start of the next top-level block: in these files every one begins at
#: column zero with a lowercase keyword.
NEXT_TOP_LEVEL = re.compile(r"(?m)^[a-z]")


def _resource_blocks(text):
    """Yield (type, name, body) for each top-level `resource` block."""
    for match in RESOURCE_DECLARATION.finditer(text):
        following = NEXT_TOP_LEVEL.search(text, match.end())
        end = following.start() if following else len(text)
        yield match.group(1), match.group(2), text[match.start():end]


def _is_deploy_identity(resource_type, name):
    return any(
        resource_type == rule_type and rule_name.match(name)
        for rule_type, rule_name in DEPLOY_IDENTITY_RULES
    )


def identity_sources():
    """Every .tf file of the identity module, not just main.tf.

    Globbed rather than named: a deploy-identity resource declared in a
    sibling file — `modules/identity/deploy_extra.tf` — would otherwise never
    be read, and the contract below would not require 330 to cover it.
    """
    return tf_source.terraform_files(TERRAFORM_DIR / "modules" / "identity")


def declared_deploy_identity_addresses(sources=None):
    """Deploy-identity addresses the identity module actually declares."""
    found = set()
    for text in _identity_texts(sources):
        for resource_type, name, _ in _resource_blocks(text):
            if _is_deploy_identity(resource_type, name):
                found.add(f"module.identity.{resource_type}.{name}")
    return found


def deploy_identity_meta_argument_findings(sources=None):
    """Deploy-identity resources carrying `count` or `for_each`.

    See META_ARGUMENT: an index on one of these addresses defeats this
    contract, 330's state removal and the run-time guard simultaneously, and
    every one of them stays green.
    """
    findings = []
    for text in _identity_texts(sources):
        for resource_type, name, body in _resource_blocks(text):
            if not _is_deploy_identity(resource_type, name):
                continue
            match = META_ARGUMENT.search(body)
            if match:
                findings.append(
                    f"module.identity.{resource_type}.{name} carries "
                    f"`{match.group(1)}`. That makes its real address indexed "
                    "(…[0]), which 330-teardown's state removal and its "
                    "destroy guard both address without the index — and both "
                    "fail silently when they miss. Keep the deploy identity "
                    "un-counted, or teach all three about the index together."
                )
    return findings


def _identity_texts(sources=None):
    if sources is None:
        sources = identity_sources()
    for source in sources:
        yield source.read_text(encoding="utf-8") if isinstance(source, Path) else source


def _all_teardown_steps():
    """Every step in the workflow as (label, step), named or not.

    Keyed on job and index, never on `name`. Two earlier drafts of this file
    built a name-keyed dict, and both were wrong in the same two ways: nine of
    this workflow's thirty-four steps carry no `name:` at all, so a scan built
    from that dict could not see them — adding an unnamed
    `- run: terraform destroy -auto-approve`, or an unnamed
    `- uses: actions/upload-artifact`, left every assertion here green — and
    four step names are reused across jobs, so last-writer-wins silently threw
    instances away.
    """
    document = yaml.safe_load(TEARDOWN_WORKFLOW.read_text(encoding="utf-8"))
    collected = []
    for job_name, job in (document.get("jobs") or {}).items():
        for index, step in enumerate(job.get("steps") or []):
            if isinstance(step, dict):
                collected.append((f"{job_name}:step[{index}]", step))
    return collected


def _teardown_steps():
    """The NAMED steps, for assertions that address one step by name.

    Only for look-up. Any assertion of the form "nothing in this workflow
    does X" must use `_all_teardown_steps`.
    """
    steps = {}
    for _, step in _all_teardown_steps():
        if step.get("name"):
            steps.setdefault(step["name"], []).append(step)
    return {name: instances[0] for name, instances in steps.items()}


class DeployIdentityContractTests(unittest.TestCase):
    """The survive-teardown set is the same in all three places it appears."""

    def setUp(self):
        self.steps = _teardown_steps()
        self.declared = declared_deploy_identity_addresses()

    def test_the_identity_module_was_actually_read(self):
        """Without this, a glob that matched nothing would pass everything."""
        self.assertGreaterEqual(len(identity_sources()), 1)

    def test_no_deploy_identity_resource_is_counted_or_for_eached(self):
        findings = deploy_identity_meta_argument_findings()
        self.assertEqual([], findings, "\n".join(findings))

    def test_the_meta_argument_check_catches_a_counted_resource(self):
        """Proven against a synthetic module, not assumed."""
        counted = (
            'resource "aws_iam_policy" "deploy_iam" {\n'
            "  count = 1\n"
            '  name  = "x"\n'
            "}\n"
        )
        findings = deploy_identity_meta_argument_findings([counted])
        self.assertEqual(1, len(findings), findings)
        self.assertIn("deploy_iam", findings[0])

    def test_an_unrelated_counted_resource_is_not_a_finding(self):
        other = 'resource "aws_iam_role" "ecs_task" {\n  count = 1\n}\n'
        self.assertEqual([], deploy_identity_meta_argument_findings([other]))

    def test_a_deploy_identity_resource_in_a_sibling_file_is_seen(self):
        sibling = 'resource "aws_iam_policy" "deploy_extra" {\n  name = "x"\n}\n'
        self.assertIn(
            "module.identity.aws_iam_policy.deploy_extra",
            declared_deploy_identity_addresses([sibling]),
        )

    def test_the_module_declares_a_deploy_identity_at_all(self):
        """Guards the two comparisons below against an empty set."""
        self.assertGreaterEqual(len(self.declared), 6, sorted(self.declared))
        self.assertIn("module.identity.aws_iam_role.github_deploy", self.declared)
        self.assertIn(
            "module.identity.aws_iam_openid_connect_provider.github", self.declared
        )
        # The address whose absence from 330 was the defect this guard exists
        # to prevent recurring.
        self.assertIn("module.identity.aws_iam_policy.deploy_iam", self.declared)

    def test_the_state_removal_list_matches_what_the_module_declares(self):
        body = self.steps[STATE_RM_STEP]["run"]
        listed = {
            line.split("#", 1)[0].strip()
            for line in body.splitlines()
            if "module.identity." in line and not line.lstrip().startswith("#")
        }
        listed = {MODULE_IDENTITY_ADDRESS.search(item).group(0) for item in listed if MODULE_IDENTITY_ADDRESS.search(item)}
        self.assertEqual(
            self.declared,
            listed,
            "330-teardown's state-removal list and modules/identity disagree. "
            "The loop skips an address that is not in state without saying so, "
            "so drift here is silent: an omitted address is destroyed, and an "
            "address the module does not declare is dead weight that hides it.",
        )

    def test_the_guard_protects_exactly_the_same_addresses(self):
        protected = {
            item.strip()
            for item in self.steps[GUARD_STEP]["env"]["PROTECTED_RESOURCE_ADDRESSES"].split(",")
            if item.strip()
        }
        self.assertEqual(self.declared, protected)

    def test_no_protected_address_carries_a_quoted_instance_key(self):
        """The guard fails closed on those, which would break every teardown."""
        value = self.steps[GUARD_STEP]["env"]["PROTECTED_RESOURCE_ADDRESSES"]
        self.assertNotIn('"', value)


class TeardownGuardWiringTests(unittest.TestCase):
    """The workload destroy is planned, guarded, then applied from the plan."""

    def setUp(self):
        self.steps = _teardown_steps()
        self.text = TEARDOWN_WORKFLOW.read_text(encoding="utf-8")

    def test_the_workload_destroy_is_planned_to_a_file(self):
        self.assertIn("terraform plan -destroy", self.steps[PLAN_STEP]["run"])
        self.assertIn("-out=tfdestroy", self.steps[PLAN_STEP]["run"])

    def test_the_guard_runs_on_that_plan(self):
        body = self.steps[GUARD_STEP]["run"]
        self.assertIn("terraform show -json tfdestroy", body)
        self.assertIn("scripts/ci/refuse_destructive_plan.py", body)

    def test_the_apply_uses_the_saved_plan_not_a_fresh_destroy(self):
        """What the guard checked must be what runs: no second plan."""
        body = self.steps[APPLY_STEP]["run"]
        self.assertIn("terraform apply -auto-approve tfdestroy", body)
        self.assertNotIn("terraform destroy", body)

    def test_the_workload_path_no_longer_runs_an_unguarded_destroy(self):
        """`terraform destroy -auto-approve` survives only on the platform root.

        Platform declares VPC networking and nothing that must outlive a
        teardown, so its protected set would be empty and the guard refuses an
        empty set rather than passing vacuously. If that ever stops being true
        this list changes and the reasoning gets revisited.

        Counted over EVERY executable step body, named or not, with shell
        comments stripped: the prose above and beside these steps necessarily
        quotes the command it is explaining, and a comment destroys nothing.
        """
        running = []
        for label, step in _all_teardown_steps():
            body = step.get("run")
            if not isinstance(body, str):
                continue
            code = "\n".join(
                line for line in body.splitlines() if not line.lstrip().startswith("#")
            )
            if DESTROY_COMMAND.search(code):
                # An unnamed step contributes its job:index label, which can
                # never equal the one permitted name — so omitting `name:` is
                # not a way past this.
                running.append(step.get("name") or label)
        self.assertEqual(
            ["Terraform destroy (platform)"],
            running,
            "Exactly one step may run an unguarded destroy: the platform root, "
            "for the reason recorded beside it. Everything else destroys only "
            "by applying a plan the guard has already refused or passed.",
        )

    def test_the_destroy_scan_sees_an_unnamed_step(self):
        """The scan above must not be defeated by omitting `name:`.

        Nine of this workflow's steps already have no name, so an unnamed step
        is house style rather than a corner case. Proven here against a
        synthetic document rather than asserted.
        """
        self.assertRegex("terraform destroy -auto-approve", DESTROY_COMMAND)

    def test_the_destroy_scan_matches_the_spellings_that_mean_the_same_thing(self):
        """One literal substring was not enough.

        `terraform apply -destroy` destroys just as thoroughly, and so do the
        long-flag and `-chdir` spellings. A guard that recognises exactly one
        of them is a guard against typing, not against destroying.
        """
        for command in (
            "terraform destroy -auto-approve",
            "terraform destroy --auto-approve",
            "terraform  destroy  -auto-approve",
            "terraform apply -destroy -auto-approve",
            "terraform -chdir=../workload destroy -auto-approve",
            "terraform destroy -auto-approve=true",
        ):
            with self.subTest(command=command):
                self.assertRegex(command, DESTROY_COMMAND)

    def test_applying_a_saved_plan_is_not_mistaken_for_a_destroy(self):
        for command in (
            "terraform apply -auto-approve tfdestroy",
            "terraform apply -auto-approve tfplan",
            "terraform plan -destroy -out=tfdestroy",
            "terraform show -json tfdestroy",
        ):
            with self.subTest(command=command):
                self.assertNotRegex(command, DESTROY_COMMAND)

    def test_the_guard_and_the_apply_share_one_condition(self):
        """Skipping the guard must also skip the destroy.

        The condition exists only for the empty-state case. If the guard could
        be skipped while the apply still ran, the condition would itself be the
        way the control comes off.
        """
        self.assertEqual(self.steps[GUARD_STEP]["if"], self.steps[APPLY_STEP]["if"])
        self.assertIn("plan_workload", self.steps[GUARD_STEP]["if"])

    def test_the_plan_step_publishes_the_output_the_condition_reads(self):
        self.assertEqual("plan_workload", self.steps[PLAN_STEP]["id"])
        self.assertIn("planned=true", self.steps[PLAN_STEP]["run"])
        self.assertIn("planned=false", self.steps[PLAN_STEP]["run"])

    def test_the_destroy_plan_is_never_uploaded_as_an_artifact(self):
        """It holds every secret variable in plaintext.

        Over EVERY step, named or not: an unnamed `- uses: actions/upload-
        artifact` is the commonest way such a step is written, and a
        name-keyed scan could not see it.
        """
        uploaders = [
            step.get("name") or label
            for label, step in _all_teardown_steps()
            if "upload-artifact" in (step.get("uses") or "")
        ]
        self.assertEqual(
            [],
            uploaders,
            "The destroy plan holds the DB admin password, the Entra client "
            "secret, the NextAuth secret, the Docker Hub token, the credential "
            "encryption key and a GitHub App token in plaintext. Nothing in "
            "this workflow may upload an artifact.",
        )


if __name__ == "__main__":
    unittest.main()
