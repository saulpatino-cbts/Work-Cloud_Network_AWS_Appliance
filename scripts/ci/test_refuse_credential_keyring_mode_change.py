"""Tests for refuse_credential_keyring_mode_change.py (AWS #181), on mocked state JSON."""

import base64
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import refuse_credential_keyring_mode_change as guard  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "refuse_credential_keyring_mode_change.py"
A = base64.b64encode(bytes([1]) * 32).decode()
B = base64.b64encode(bytes([2]) * 32).decode()


def resource(module, rtype, name, attributes):
    return {"module": module, "mode": "managed", "type": rtype, "name": name, "instances": [{"attributes": attributes}]}


def state(mode="byo-api", previous="none", api_previous=False, generated=A, extra=()):
    secrets = [{"name": "CREDENTIAL_ENCRYPTION_KEY", "valueFrom": "arn:aws:secretsmanager:r:1:secret:p/credential-encryption-key-x"}]
    if api_previous:
        secrets.append({"name": "OTHER", "valueFrom": "arn:aws:secretsmanager:r:1:secret:p/credential-encryption-keys-previous-x"})
    resources = [
        resource("module.runtime", "aws_secretsmanager_secret_version", "credential_encryption_key", {"secret_string": A}),
        resource("module.compute", "aws_ecs_task_definition", "api", {"container_definitions": json.dumps([{"name": "api", "secrets": secrets}])}),
        *extra,
    ]
    if generated is not None:
        resources.append(resource(None, "random_bytes", "credential_encryption_key", {"base64": generated}))
    if previous is not None:
        resources.append(
            resource("module.runtime", "aws_secretsmanager_secret_version", "credential_encryption_keys_previous", {"secret_string": previous})
        )
    document = {"version": 4, "resources": resources, "outputs": {}}
    if mode is not None:
        document["outputs"]["ai_mode"] = {"value": mode, "type": "string"}
    return json.dumps(document)


class StateModeGuardTests(unittest.TestCase):
    def assertRefused(self, raw, requested, fragment, key=""):
        with self.assertRaises(guard.Refusal) as raised:
            guard.check_state(raw, requested, key)
        self.assertIn(fragment, str(raised.exception))
        for value in (A, B):
            self.assertNotIn(value, str(raised.exception))

    def test_greenfield_passes(self):
        self.assertIn("greenfield", guard.check_state("", "saas")[0])
        self.assertIn("greenfield", guard.check_state(json.dumps({"version": 4, "resources": []}), "saas")[0])

    def test_unchanged_mode_and_requested_byo_pass(self):
        guard.check_state(state(mode="byo-api", previous=B, api_previous=True), "byo-api")
        guard.check_state(state(mode="saas", previous=B), "saas")

    def test_completed_cleanup_passes(self):
        info = guard.check_state(state(previous="none"), "saas")
        self.assertIn("already cleaned up", info[0])
        guard.check_state(state(previous=None), "saas")

    def test_byo_to_saas_with_previous_keys_is_refused(self):
        self.assertRefused(state(previous=f"{A},{B}"), "saas", "still holds 2 key(s)")

    def test_byo_to_saas_with_the_api_still_naming_the_secret_is_refused(self):
        self.assertRefused(state(previous="none", api_previous=True), "saas", "still names")

    def test_malformed_state_fails_closed(self):
        self.assertRefused("not json", "saas", "not JSON")
        self.assertRefused(json.dumps([]), "saas", "not a Terraform state")
        self.assertRefused(json.dumps({"resources": {}}), "saas", "not a Terraform state")
        self.assertRefused(state(mode=None), "saas", "no readable `ai_mode` output")
        broken = json.loads(state())
        broken["resources"][1]["instances"][0]["attributes"]["container_definitions"] = "{oops"
        self.assertRefused(json.dumps(broken), "saas", "container_definitions is not readable")
        self.assertRefused(state(), "", "neither")

    def test_present_resource_with_a_missing_attribute_fails_closed(self):
        for index, name in ((0, "secret_string"), (1, "container_definitions")):
            broken = json.loads(state())
            broken["resources"][index]["instances"][0]["attributes"][name] = None
            self.assertRefused(json.dumps(broken), "saas", f"`{name}` is missing")
        broken = json.loads(state())
        del broken["resources"][-1]["instances"][0]["attributes"]["secret_string"]
        self.assertRefused(json.dumps(broken), "saas", "`secret_string` is missing")

    def test_mode_change_with_a_key_change_is_refused(self):
        self.assertRefused(state(), "saas", "changes the current credential key", key=B)
        self.assertRefused(state(generated=B), "saas", "changes the current credential key")
        self.assertRefused(state(mode="saas"), "byo-api", "changes the current credential key", key=B)
        self.assertRefused(state(generated=None), "saas", "no generated key")
        guard.check_state(state(generated=None), "saas", A)

    def test_saas_to_byo_does_not_claim_a_cleanup(self):
        info = guard.check_state(state(mode="saas", previous=B), "byo-api")
        self.assertIn("saas -> byo-api", info[0])
        self.assertNotIn("cleaned up", info[0])


class CommandLineTests(unittest.TestCase):
    def run_guard(self, raw, mode, key=""):
        return subprocess.run(
            [sys.executable, str(SCRIPT)],
            input=raw,
            capture_output=True,
            text=True,
            env={**os.environ, "STATE_LABEL": "dev/workload", "AI_MODE": mode, "REQUESTED_CREDENTIAL_KEY": key},
            check=False,
        )

    def test_refusal_exits_one_without_printing_a_key(self):
        result = self.run_guard(state(previous=f"{A},{B}"), "saas")
        self.assertEqual(result.returncode, 1)
        self.assertIn("::error::dev/workload:", result.stderr)
        for value in (A, B):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_key_change_refusal_exits_one_without_printing_a_key(self):
        result = self.run_guard(state(), "saas", key=B)
        self.assertEqual(result.returncode, 1)
        for value in (A, B):
            self.assertNotIn(value, result.stdout + result.stderr)

    def test_pass_exits_zero(self):
        result = self.run_guard(state(previous="none"), "saas")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(A, result.stdout)


if __name__ == "__main__":
    unittest.main()
