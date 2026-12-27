"""
Refuse a BYO -> SaaS AI mode change while previous credential keys remain (AWS #181).

In `byo-api` mode the api container receives CREDENTIAL_ENCRYPTION_KEY and,
while a rotation is in flight, CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS (CORE #165);
in `saas` mode the workload root injects neither into the api. Flipping a live
environment to `saas` while the previous-keys list is non-empty, or while the
api task definition still names the previous-keys secret, would take the
keyring away from the container that re-encrypts stored credentials before the
rotation has been finished and confirmed. Finish the rotation first: re-encrypt,
retire the previous keys under confirmation, deploy, then change the mode
(README 'Credential encryption key rotation').

210-deploy runs this against the committed workload state BEFORE the platform
apply, so a refused mode change touches nothing:

  terraform state pull | python3 refuse_credential_keyring_mode_change.py

refuse_credential_keyring_plan.py applies the same rule again to each saved
workload plan (and also refuses a mode change combined with a key change).

Allows: a greenfield workload (empty state or no resources), an unchanged
mode, a requested mode other than `saas`, and a completed cleanup (previous
list empty and no api reference). Fails closed on a state it cannot read.
Never prints a key: only counts, modes and addresses.

Environment:
  AI_MODE      the requested ai_mode (required).
  STATE_LABEL  optional name for messages.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from credential_keyring_plan_reader import Refusal  # noqa: E402

PREVIOUS_ENV_NAME = "CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS"
PREVIOUS_SECRET_SUFFIX = "/credential-encryption-keys-previous"
NONE_SENTINEL = "none"
SAAS = "saas"
BYO = "byo-api"
API_TASK = ("module.compute", "aws_ecs_task_definition", "api")
PREVIOUS_VERSION = ("module.runtime", "aws_secretsmanager_secret_version", "credential_encryption_keys_previous")


def api_references_previous(container_definitions) -> bool:
    """True when any container in the api task definition names the previous-keys secret."""
    if container_definitions is None:
        return False
    try:
        containers = json.loads(container_definitions) if isinstance(container_definitions, str) else None
    except ValueError:
        containers = None
    if not isinstance(containers, list):
        raise Refusal("the api task definition's container_definitions is not readable.")
    for container in containers:
        if not isinstance(container, dict):
            raise Refusal("the api task definition's container_definitions is not readable.")
        secrets = container.get("secrets") or []
        if not isinstance(secrets, list):
            raise Refusal("the api task definition's container secrets are not readable.")
        for secret in secrets:
            if not isinstance(secret, dict):
                raise Refusal("the api task definition's container secrets are not readable.")
            value_from = secret.get("valueFrom")
            if secret.get("name") == PREVIOUS_ENV_NAME or (
                isinstance(value_from, str) and PREVIOUS_SECRET_SUFFIX in value_from
            ):
                return True
    return False


def previous_list_size(value) -> int:
    """Number of entries in the stored previous-keys value; 0 for the sentinel."""
    if value is None or value in ("", NONE_SENTINEL):
        return 0
    if not isinstance(value, str):
        raise Refusal("the stored previous-keys value is not readable.")
    return len(value.split(","))


def mode_change_refusal(before_mode, after_mode, api_attached: bool, previous_count: int) -> None:
    """Raise Refusal for a byo-api -> saas flip while the keyring is still in use."""
    if before_mode != BYO or after_mode != SAAS:
        return
    reasons = []
    if previous_count:
        reasons.append(f"the previous-keys list still holds {previous_count} key(s)")
    if api_attached:
        reasons.append(f"the api task definition still names {PREVIOUS_ENV_NAME}")
    if reasons:
        raise Refusal(
            "ai_mode would change from byo-api to saas while "
            + " and ".join(reasons)
            + ". Finish the credential key rotation first: re-encrypt, retire the previous keys under "
            "CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION, deploy, and only then change the mode "
            "(README 'Credential encryption key rotation')."
        )


def _state_attributes(state: dict, key: tuple):
    module, rtype, name = key
    for resource in state["resources"]:
        if not isinstance(resource, dict):
            raise Refusal("a state resource entry is not readable.")
        if (
            resource.get("mode", "managed") == "managed"
            and resource.get("module") == module
            and resource.get("type") == rtype
            and resource.get("name") == name
        ):
            instances = resource.get("instances")
            if not isinstance(instances, list) or len(instances) != 1:
                raise Refusal(f"{module}.{rtype}.{name}: the state does not hold exactly one instance.")
            attributes = instances[0].get("attributes") if isinstance(instances[0], dict) else None
            if not isinstance(attributes, dict):
                raise Refusal(f"{module}.{rtype}.{name}: the state attributes are not readable.")
            return attributes
    return None


def check_state(raw: str, requested_mode: str) -> list:
    """Return informational lines; raise Refusal to refuse."""
    if requested_mode not in (SAAS, BYO):
        raise Refusal(f"the requested ai_mode `{requested_mode}` is neither `{SAAS}` nor `{BYO}`.")
    if not raw.strip():
        return ["the workload has no state yet (greenfield); nothing to check."]
    try:
        state = json.loads(raw)
    except ValueError:
        raise Refusal("the workload state is not JSON.") from None
    if not isinstance(state, dict) or not isinstance(state.get("resources", []), list):
        raise Refusal("the workload state is not a Terraform state document.")
    if not state.get("resources"):
        return ["the workload state holds no resources (greenfield); nothing to check."]
    if requested_mode != SAAS:
        return [f"requested ai_mode is {requested_mode}; no saas mode change to check."]

    outputs = state.get("outputs")
    deployed = outputs.get("ai_mode") if isinstance(outputs, dict) else None
    before_mode = deployed.get("value") if isinstance(deployed, dict) else None
    if before_mode not in (SAAS, BYO):
        raise Refusal("the workload state has no readable `ai_mode` output, so a mode change cannot be ruled out.")
    if before_mode == requested_mode:
        return [f"ai_mode stays {before_mode}."]

    previous = _state_attributes(state, PREVIOUS_VERSION)
    count = previous_list_size(previous.get("secret_string") if previous is not None else None)
    api = _state_attributes(state, API_TASK)
    attached = api_references_previous(api.get("container_definitions") if api is not None else None)
    mode_change_refusal(before_mode, requested_mode, attached, count)
    return [f"ai_mode changes {before_mode} -> {requested_mode}; the credential keyring is already cleaned up."]


def main() -> int:
    label = os.environ.get("STATE_LABEL", "state")
    requested = os.environ.get("AI_MODE", "").strip()
    try:
        if len(sys.argv) > 1:
            raw = Path(sys.argv[1]).read_text(encoding="utf-8")
        else:
            raw = sys.stdin.read()
    except (OSError, ValueError):
        print(f"::error::{label}: the workload state could not be read; refusing.", file=sys.stderr)
        return 1
    try:
        info = check_state(raw, requested)
    except Refusal as refusal:
        print(f"::error::{label}: credential keyring mode guard refused: {refusal}", file=sys.stderr)
        return 1
    for line in info:
        print(f"{label}: {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
