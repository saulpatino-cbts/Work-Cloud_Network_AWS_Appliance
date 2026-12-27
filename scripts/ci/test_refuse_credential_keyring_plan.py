"""Tests for refuse_credential_keyring_plan.py (AWS #181), on mocked plan JSON."""

import base64
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import refuse_credential_keyring_plan as guard  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "refuse_credential_keyring_plan.py"
VAULT_ENTRY_CURRENT = "module.runtime.aws_secretsmanager_secret.credential_encryption_key"
VAULT_ENTRY_PREVIOUS = "module.runtime.aws_secretsmanager_secret.credential_encryption_keys_previous"


def key(seed: int) -> str:
    return base64.b64encode(bytes([seed]) * 32).decode()


A, B, C, D = key(1), key(2), key(3), key(4)


def version(value, version_id):
    return {"secret_string": value, "version_id": version_id}


def change(address, actions, before, after, unknown=None):
    return {
        "address": address,
        "change": {"actions": actions, "before": before, "after": after, "after_unknown": unknown or {}},
    }


def plan(*changes, prior=()):
    document = {"format_version": "1.2", "planned_values": {}, "resource_changes": list(changes)}
    if prior:
        document["prior_state"] = {
            "values": {
                "root_module": {
                    "child_modules": [
                        {
                            "address": "module.runtime",
                            "resources": [{"address": address, "values": values} for address, values in prior],
                        }
                    ]
                }
            }
        }
    return document


def update(current_before, current_after, previous_before, previous_after, ids=("c1", "p1")):
    """An existing environment: both versions exist; actions follow the values."""

    cur_id, prev_id = ids

    def actions(before, after):
        return ["no-op"] if before == after else ["delete", "create"]

    return plan(
        change(guard.CURRENT, actions(current_before, current_after),
               version(current_before, cur_id), version(current_after, cur_id)),
        change(guard.PREVIOUS, actions(previous_before, previous_after),
               version(previous_before, prev_id), version(previous_after, prev_id)),
    )


class KeyringGuardTests(unittest.TestCase):
    def assertRefused(self, document, fragment, confirmed=""):
        with self.assertRaises(guard.Refusal) as raised:
            guard.check(document, confirmed)
        self.assertIn(fragment, str(raised.exception))
        for value in (A, B, C, D):
            self.assertNotIn(value, str(raised.exception))

    def test_unchanged_keyring_passes(self):
        guard.check(update(A, A, "none", "none"), "")
        guard.check(update(A, A, B, B), "")

    def test_staging_a_new_key_passes(self):
        info = guard.check(update(A, A, "none", B), "")
        self.assertIn("1 key(s) staged decrypt-only.", info)

    def test_promoting_a_staged_key_and_keeping_the_old_one_passes(self):
        guard.check(update(A, B, B, A), "")
        guard.check(update(A, B, f"{C},{B}", f"{C},{A}"), "")

    def test_current_change_that_loses_the_outgoing_key_is_refused(self):
        self.assertRefused(update(A, B, B, "none"), "outgoing key is not in")

    def test_current_change_to_an_unstaged_key_is_refused(self):
        self.assertRefused(update(A, B, "none", A), "was not staged")

    def test_dropping_a_previous_key_needs_the_current_keyring_version(self):
        document = update(B, B, A, "none", ids=("cur-9", "prev-4"))
        self.assertRefused(document, "`cur-9+prev-4`")
        self.assertRefused(document, "different version", confirmed="cur-9+prev-3")
        info = guard.check(document, "cur-9+prev-4")
        self.assertIn("1 previous credential key(s) retired under confirmation `cur-9+prev-4`.", info)

    def test_promoting_a_key_is_not_a_drop(self):
        guard.check(update(A, B, f"{B},{C}", f"{A},{C}"), "")

    def test_promotion_with_an_extra_drop_still_needs_confirmation(self):
        self.assertRefused(update(A, B, f"{B},{C}", A), "1 previous credential key(s) would be removed")

    def test_previous_list_containing_the_current_key_is_refused(self):
        self.assertRefused(update(A, A, "none", A), "contains the planned current key")

    def test_noncanonical_or_duplicate_previous_entries_are_refused(self):
        noncanonical = B[:42] + "B="  # same bytes as a canonical key ending in 'A'
        self.assertRefused(update(A, A, "none", noncanonical), "not canonical")
        self.assertRefused(update(A, A, "none", f"{B},{B}"), "more than once")
        self.assertRefused(update(A, A, "none", f"{B}, {C}"), "not canonical")

    def test_unknown_values_are_refused_when_a_live_value_exists(self):
        document = update(A, A, "none", "none")
        document["resource_changes"][0]["change"]["after_unknown"] = {"secret_string": True}
        document["resource_changes"][0]["change"]["after"] = {}
        self.assertRefused(document, "unknown until apply")

    def test_first_deploy_creates_both_secrets(self):
        document = plan(
            change(VAULT_ENTRY_CURRENT, ["create"], None, {}),
            change(VAULT_ENTRY_PREVIOUS, ["create"], None, {}),
            change(guard.CURRENT, ["create"], None, {}, unknown={"secret_string": True, "version_id": True}),
            change(guard.PREVIOUS, ["create"], None, version("none", None), unknown={"version_id": True}),
        )
        guard.check(document, "")

    def test_existing_environment_gains_the_previous_secret(self):
        document = plan(
            change(VAULT_ENTRY_PREVIOUS, ["create"], None, {}),
            change(guard.PREVIOUS, ["create"], None, version("none", None), unknown={"version_id": True}),
            prior=[(guard.CURRENT, version(A, "c1")), (VAULT_ENTRY_CURRENT, {})],
        )
        guard.check(document, "")

    def test_rotating_in_the_same_deploy_that_adds_the_previous_secret_is_refused(self):
        document = plan(
            change(VAULT_ENTRY_PREVIOUS, ["create"], None, {}),
            change(guard.CURRENT, ["delete", "create"], version(A, "c1"), version(B, None)),
            change(guard.PREVIOUS, ["create"], None, version(A, None), unknown={"version_id": True}),
        )
        self.assertRefused(document, "was not staged")

    def test_version_created_over_an_existing_secret_is_refused(self):
        document = plan(
            change(guard.CURRENT, ["create"], None, version(A, None)),
            change(guard.PREVIOUS, ["no-op"], version("none", "p1"), version("none", "p1")),
            prior=[(VAULT_ENTRY_CURRENT, {})],
        )
        self.assertRefused(document, "already exists")

    def test_delete_without_replacement_is_refused(self):
        document = update(A, A, "none", "none")
        document["resource_changes"][1]["change"].update(actions=["delete"], after=None)
        self.assertRefused(document, "deleted without replacement")

    def test_missing_resources_and_non_plans_fail_closed(self):
        self.assertRefused(plan(), "neither the plan nor the prior state")
        self.assertRefused({"format_version": "1.2", "values": {}}, "not a Terraform plan")
        self.assertRefused([], "not a Terraform plan")

    def test_unchanged_resources_absent_from_resource_changes_are_read_from_prior_state(self):
        document = plan(prior=[(guard.CURRENT, version(A, "c1")), (guard.PREVIOUS, version(B, "p1"))])
        guard.check(document, "")


def api_definitions(with_previous: bool) -> str:
    secrets = [{"name": "CREDENTIAL_ENCRYPTION_KEY", "valueFrom": "arn:aws:secretsmanager:r:1:secret:p/credential-encryption-key-x"}]
    if with_previous:
        secrets.append(
            {"name": "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS", "valueFrom": "arn:aws:secretsmanager:r:1:secret:p/credential-encryption-keys-previous-x"}
        )
    return json.dumps([{"name": "api", "secrets": secrets}])


def with_mode(document, before, after, api_previous=None):
    """Add the ai_mode output change and, optionally, the api task definition's prior value."""
    document["output_changes"] = {"ai_mode": {"actions": ["update"], "before": before, "after": after}}
    if api_previous is not None:
        defs = api_definitions(api_previous)
        document["resource_changes"].append(
            change(guard.API_TASK, ["delete", "create"], {"container_definitions": defs}, {"container_definitions": "[]"})
        )
    return document


class ModeChangeTests(unittest.TestCase):
    assertRefused = KeyringGuardTests.assertRefused

    def test_byo_to_saas_with_previous_keys_is_refused(self):
        self.assertRefused(with_mode(update(A, A, B, B), "byo-api", "saas", api_previous=True), "previous-keys list still holds 1 key(s)")

    def test_byo_to_saas_with_the_api_still_naming_the_secret_is_refused(self):
        self.assertRefused(with_mode(update(A, A, "none", "none"), "byo-api", "saas", api_previous=True), "still names")

    def test_byo_to_saas_after_cleanup_passes(self):
        info = guard.check(with_mode(update(A, A, "none", "none"), "byo-api", "saas", api_previous=False), "")
        self.assertTrue(any("already cleaned up" in line for line in info))

    def test_greenfield_unchanged_and_saas_to_byo_pass(self):
        guard.check(with_mode(update(A, A, B, B), None, "saas"), "")
        guard.check(with_mode(update(A, A, B, B), "byo-api", "byo-api", api_previous=True), "")
        info = guard.check(with_mode(update(A, A, B, B), "saas", "byo-api"), "")
        self.assertFalse(any("cleaned up" in line for line in info))

    def test_mode_change_with_a_key_change_is_refused(self):
        self.assertRefused(with_mode(update(A, B, B, A), "saas", "byo-api"), "Deploy the key rotation and the mode change separately")

    def test_unreadable_mode_or_api_definition_is_refused(self):
        self.assertRefused(with_mode(update(A, A, "none", "none"), "byo-api", 3), "not readable")
        document = with_mode(update(A, A, "none", "none"), "byo-api", "saas", api_previous=False)
        document["resource_changes"][-1]["change"]["before"]["container_definitions"] = "{not json"
        self.assertRefused(document, "container_definitions is not readable")
        del document["resource_changes"][-1]["change"]["before"]["container_definitions"]
        self.assertRefused(document, "prior `container_definitions` is not readable")


class CommandLineTests(unittest.TestCase):
    def run_guard(self, document, **env):
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=document if isinstance(document, str) else json.dumps(document),
            capture_output=True,
            text=True,
            env={**os.environ, "PLAN_LABEL": "dev/workload", **env},
            check=False,
        )

    def test_refusal_exits_one_without_printing_a_key(self):
        result = self.run_guard(update(A, B, B, "none"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::dev/workload:", result.stderr)
        for value in (A, B):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_pass_exits_zero_and_confirmation_is_read_from_the_environment(self):
        result = self.run_guard(
            update(B, B, A, "none", ids=("c2", "p7")),
            CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION="c2+p7",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(A, result.stdout)

    def test_unreadable_json_fails_closed(self):
        result = self.run_guard("not json")
        self.assertEqual(result.returncode, 1)
        self.assertIn("could not be read", result.stderr)


if __name__ == "__main__":
    unittest.main()
