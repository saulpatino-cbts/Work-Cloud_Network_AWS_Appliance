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

What that means here. This repository has SIX `removed` blocks — three
addresses in each of the two workload roots:

    module.storage.aws_s3_bucket.static_site
    module.observability.aws_cloudwatch_log_group.worker
    module.observability.aws_cloudwatch_log_group.contributor_insights

Each is a type `210-deploy`'s `PROTECTED_RESOURCE_TYPES` covers, which is why
the blocks exist: without `destroy = false` the plan would delete them and the
deploy guard would refuse every apply. On the teardown path none of them is
protected, and for all three that is the wanted outcome — deleting them is
what a teardown is for. The danger is not the behaviour, it is a reader who
believes the block is a general promise. `removed_block_findings` fails the
build on any `removed` block whose comment does not say otherwise.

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
import subprocess
import sys
import unittest

import yaml


GUARD = Path(__file__).with_name("refuse_destructive_plan.py")
ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
IDENTITY_MAIN = TERRAFORM_DIR / "modules" / "identity" / "main.tf"
TEARDOWN_WORKFLOW = ROOT / ".github" / "workflows" / "330-teardown.yml"
PROTECTED_TYPES = "aws_cloudwatch_log_group,aws_db_instance,aws_s3_bucket"
DATABASE = "module.data.aws_db_instance.postgres"

#: A minimal document the guard accepts as a Terraform plan. `terraform show
#: -json` always emits `format_version`; it omits `resource_changes` entirely
#: when the plan changes no resource (both checked on Terraform v1.17.2), so
#: the guard keys its fail-closed check off the former, never the latter.
PLAN_FORMAT_VERSION = "1.2"


class DestructivePlanTests(unittest.TestCase):
    def run_guard(self, address, resource_type, actions, *, types=PROTECTED_TYPES, addresses=()):
        plan = {
            "format_version": PLAN_FORMAT_VERSION,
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
        for document in ({}, [], "a string", 12, None, {"resource_changes": []}):
            with self.subTest(document=document):
                result = self.run_guard_on(document)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn("not a Terraform plan document", result.stderr)

    def test_a_real_plan_with_no_resource_changes_is_accepted(self):
        """The no-op release must still pass.

        `terraform show -json` omits `resource_changes` when a plan changes no
        resource — verified on Terraform v1.17.2, whose top-level keys in that
        case are format_version, configuration, planned_values, prior_state,
        output_changes, applyable, complete, errored and timestamp. Keying the
        check above off `resource_changes` instead of `format_version` would
        refuse every no-op deploy.
        """
        result = self.run_guard_on({"format_version": PLAN_FORMAT_VERSION})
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
        for path in sorted(directory.rglob("*.tf"))
        if ".terraform" not in path.parts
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
        """Three addresses in each of the two workload roots.

        A caveat guard that silently stopped matching `removed` blocks would
        pass for the wrong reason, so the count is pinned rather than assumed.
        """
        total = sum(
            len(REMOVED_BLOCK.findall(text)) for text in _terraform_sources().values()
        )
        self.assertEqual(6, total)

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
RESOURCE_DECLARATION = re.compile(r'(?m)^resource\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_]+)"')
MODULE_IDENTITY_ADDRESS = re.compile(r"module\.identity\.[A-Za-z0-9_.]+")
STATE_RM_STEP = "Keep the deploy identity out of the destroy"
GUARD_STEP = "Refuse a workload destroy that would delete the deploy identity"
APPLY_STEP = "Terraform apply the workload destroy plan"
PLAN_STEP = "Terraform plan -destroy (workload)"


def declared_deploy_identity_addresses(text):
    """Deploy-identity addresses `modules/identity` actually declares."""
    found = set()
    for resource_type, name in RESOURCE_DECLARATION.findall(text):
        for rule_type, rule_name in DEPLOY_IDENTITY_RULES:
            if resource_type == rule_type and rule_name.match(name):
                found.add(f"module.identity.{resource_type}.{name}")
    return found


def _teardown_steps():
    document = yaml.safe_load(TEARDOWN_WORKFLOW.read_text(encoding="utf-8"))
    steps = {}
    for job in (document.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            if isinstance(step, dict) and step.get("name"):
                steps[step["name"]] = step
    return steps


class DeployIdentityContractTests(unittest.TestCase):
    """The survive-teardown set is the same in all three places it appears."""

    def setUp(self):
        self.steps = _teardown_steps()
        self.declared = declared_deploy_identity_addresses(
            IDENTITY_MAIN.read_text(encoding="utf-8")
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

        Counted over executable step bodies with shell comments stripped: the
        prose above and beside these steps necessarily quotes the command it
        is explaining, and a comment destroys nothing.
        """
        running = []
        for name, step in self.steps.items():
            body = step.get("run")
            if not isinstance(body, str):
                continue
            code = "\n".join(
                line for line in body.splitlines() if not line.lstrip().startswith("#")
            )
            if "terraform destroy -auto-approve" in code:
                running.append(name)
        self.assertEqual(["Terraform destroy (platform)"], running)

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
        """It holds every secret variable in plaintext."""
        for name, step in self.steps.items():
            uses = step.get("uses") or ""
            if "upload-artifact" in uses:
                self.fail(f"{name} uploads an artifact from the teardown job")


if __name__ == "__main__":
    unittest.main()
