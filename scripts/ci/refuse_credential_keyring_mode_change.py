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

Since AWS #231 the api receives the cloud keyring in no mode (web only), so
the api reference check only matters for state deployed before #231; the
rule is kept as a conservative "no mode change mid-rotation" gate.

210-deploy runs this against the committed workload state BEFORE the platform
apply, so a refused mode change touches nothing:

  terraform state pull | python3 refuse_credential_keyring_mode_change.py

refuse_credential_keyring_plan.py applies the same rule again to each saved
workload plan (and also refuses a mode change combined with a key change).

It also refuses any mode change whose requested current credential key
differs from the deployed one, so the saved-plan guard's "rotation and mode
change in separate deploys" rule is enforced before the platform apply too.
The requested key is REQUESTED_CREDENTIAL_KEY or, when that is empty, the
generated key Terraform falls back to (random_bytes.credential_encryption_key
in the state).

Allows: a greenfield workload (empty state or no resources), an unchanged
mode, a flip to `byo-api` with an unchanged key, and a byo-api -> saas flip
after a completed cleanup (previous list empty and no api reference). Fails
closed on a state it cannot read, including a present resource whose
attribute is missing or null. Never prints a key: only counts, modes and
addresses.

Environment:
  AI_MODE                   the requested ai_mode (required).
  REQUESTED_CREDENTIAL_KEY  the CNA_CREDENTIAL_ENCRYPTION_KEY secret; may be empty.
  STATE_LABEL               optional name for messages.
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
CURRENT_VERSION = ("module.runtime", "aws_secretsmanager_secret_version", "credential_encryption_key")
GENERATED_KEY = (None, "random_bytes", "credential_encryption_key")


UNREADABLE_DEFINITIONS = "the api task definition's container_definitions is not readable."
UNREADABLE_SECRETS = "the api task definition's container secrets are not readable."


def _list_of_dicts(value, message: str) -> list:
    """The value when it is a list of objects; refuse otherwise."""
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise Refusal(message)
    return value


def _parse_containers(container_definitions) -> list:
    if not isinstance(container_definitions, str):
        raise Refusal(UNREADABLE_DEFINITIONS)
    try:
        containers = json.loads(container_definitions)
    except ValueError:
        raise Refusal(UNREADABLE_DEFINITIONS) from None
    return _list_of_dicts(containers, UNREADABLE_DEFINITIONS)


def _names_previous(secret: dict) -> bool:
    value_from = secret.get("valueFrom")
    return secret.get("name") == PREVIOUS_ENV_NAME or (
        isinstance(value_from, str) and PREVIOUS_SECRET_SUFFIX in value_from
    )


def api_references_previous(container_definitions) -> bool:
    """True when any container in the api task definition names the previous-keys secret."""
    if container_definitions is None:
        return False
    secrets = [
        secret
        for container in _parse_containers(container_definitions)
        for secret in _list_of_dicts(container.get("secrets") or [], UNREADABLE_SECRETS)
    ]
    return any(_names_previous(secret) for secret in secrets)


def previous_list_size(value) -> int:
    """Number of entries in the stored previous-keys value; 0 for the sentinel."""
    if value is None or value in ("", NONE_SENTINEL):
        return 0
    if not isinstance(value, str):
        raise Refusal("the stored previous-keys value is not readable.")
    return len(value.split(","))


def mode_change_info(before_mode, after_mode) -> str:
    """Informational line for an allowed mode change; claims a cleanup only for byo-api -> saas."""
    if before_mode == BYO and after_mode == SAAS:
        return f"ai_mode changes {before_mode} -> {after_mode}; the credential keyring is already cleaned up."
    return f"ai_mode changes {before_mode} -> {after_mode}; the current credential key is unchanged."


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


def _address(key: tuple) -> str:
    module, rtype, name = key
    return f"{module}.{rtype}.{name}" if module else f"{rtype}.{name}"


def _required(attributes, key: tuple, name: str):
    """The attribute of a present resource; refuse when it is missing or null."""
    if attributes is None:
        return None
    value = attributes.get(name)
    if value is None:
        raise Refusal(f"{_address(key)}: `{name}` is missing from the state, so the credential keyring cannot be checked.")
    return value


def _matches(resource, key: tuple) -> bool:
    if not isinstance(resource, dict):
        raise Refusal("a state resource entry is not readable.")
    module, rtype, name = key
    return (resource.get("mode", "managed"), resource.get("module"), resource.get("type"), resource.get("name")) == (
        "managed",
        module,
        rtype,
        name,
    )


def _single_instance_attributes(resource: dict, key: tuple) -> dict:
    instances = resource.get("instances")
    if not isinstance(instances, list) or len(instances) != 1:
        raise Refusal(f"{_address(key)}: the state does not hold exactly one instance.")
    attributes = instances[0].get("attributes") if isinstance(instances[0], dict) else None
    if not isinstance(attributes, dict):
        raise Refusal(f"{_address(key)}: the state attributes are not readable.")
    return attributes


def _state_attributes(state: dict, key: tuple):
    match = next((resource for resource in state["resources"] if _matches(resource, key)), None)
    return None if match is None else _single_instance_attributes(match, key)


def _key_change_refusal(state: dict, before_mode: str, requested_mode: str, requested_key: str) -> None:
    current = _state_attributes(state, CURRENT_VERSION)
    if current is None:
        raise Refusal(
            "the workload state holds no current credential key version, so a key change alongside the "
            "mode change cannot be ruled out."
        )
    deployed_key = _required(current, CURRENT_VERSION, "secret_string")
    if not requested_key:
        generated = _state_attributes(state, GENERATED_KEY)
        if generated is None:
            raise Refusal(
                "CNA_CREDENTIAL_ENCRYPTION_KEY is empty and the state holds no generated key, so a key change "
                "alongside the mode change cannot be ruled out."
            )
        requested_key = _required(generated, GENERATED_KEY, "base64")
    if requested_key != deployed_key:
        raise Refusal(
            f"ai_mode would change from {before_mode} to {requested_mode} in the same deploy that changes the "
            "current credential key. Deploy the key rotation and the mode change separately."
        )


def check_state(raw: str, requested_mode: str, requested_key: str = "") -> list:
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
    outputs = state.get("outputs")
    deployed = outputs.get("ai_mode") if isinstance(outputs, dict) else None
    before_mode = deployed.get("value") if isinstance(deployed, dict) else None
    if before_mode not in (SAAS, BYO):
        raise Refusal("the workload state has no readable `ai_mode` output, so a mode change cannot be ruled out.")
    if before_mode == requested_mode:
        return [f"ai_mode stays {before_mode}."]

    previous = _state_attributes(state, PREVIOUS_VERSION)
    count = previous_list_size(_required(previous, PREVIOUS_VERSION, "secret_string"))
    api = _state_attributes(state, API_TASK)
    attached = api_references_previous(_required(api, API_TASK, "container_definitions"))
    mode_change_refusal(before_mode, requested_mode, attached, count)
    _key_change_refusal(state, before_mode, requested_mode, requested_key)
    return [mode_change_info(before_mode, requested_mode)]


def main() -> int:
    label = os.environ.get("STATE_LABEL", "state")
    requested = os.environ.get("AI_MODE", "").strip()
    requested_key = os.environ.get("REQUESTED_CREDENTIAL_KEY", "")
    try:
        if len(sys.argv) > 1:
            raw = Path(sys.argv[1]).read_text(encoding="utf-8")
        else:
            raw = sys.stdin.read()
    except (OSError, ValueError):
        print(f"::error::{label}: the workload state could not be read; refusing.", file=sys.stderr)
        return 1
    try:
        info = check_state(raw, requested, requested_key)
    except Refusal as refusal:
        print(f"::error::{label}: credential keyring mode guard refused: {refusal}", file=sys.stderr)
        return 1
    for line in info:
        print(f"{label}: {line}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
