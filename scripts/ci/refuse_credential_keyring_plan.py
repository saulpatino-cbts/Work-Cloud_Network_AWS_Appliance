"""
Refuse a workload plan that would lose a credential-encryption key (AWS #181).

The app encrypts stored credentials with CREDENTIAL_ENCRYPTION_KEY and can
still decrypt with every key in CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS (CORE #165).
Both live in Secrets Manager, written by modules/runtime from the workload
root's values. A plan that overwrites the current key without keeping the old
one in the previous list, or that drops a previous key while rows may still be
encrypted with it, makes that data unreadable, and nothing in AWS can undo it
once the tasks roll. 210-deploy runs this on each workload plan, right after
refuse_destructive_plan.py, in apply_platform and again in apply.

Usage:
  terraform show -json tfplan | python3 refuse_credential_keyring_plan.py
  python3 refuse_credential_keyring_plan.py plan.json

Rules, each refusing the plan:

1. A change of the current key keeps the outgoing key in the previous list
   after the apply.
2. A change of the current key promotes a key that was already in the
   previous list before the apply -- staged, decrypt-only, by an earlier
   deploy, so every replica could already read what the new key writes.
3. Dropping any other key from the previous list needs
   CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION to equal the keyring
   version before the apply: `<current version id>+<previous version id>`,
   the Secrets Manager version IDs of the two secret versions, also the
   workload output `credential_keyring_version`. The operator sets it after a
   clean re-encryption dry run (README 'Credential encryption key rotation');
   any later change of either secret makes the confirmation stale.
4. A key secret version is never created over a secret that already exists
   outside this plan (lost or edited state would overwrite a live key), never
   deleted without replacement, and its values are never unknown when there
   is a live value to protect.
5. A change of the `ai_mode` output from byo-api to saas is refused while the
   previous-keys list before the apply is non-empty or the api task definition
   still names the previous-keys secret, and any mode change is refused in the
   same plan as a change of the current key. 210 also runs
   refuse_credential_keyring_mode_change.py on the committed state before the
   platform apply; this is the second check, on the saved plan.

Fails closed on anything it cannot read. Never prints a key: only addresses,
actions, counts and version IDs, which are identifiers, not values.

Environment:
  PLAN_LABEL                                      optional name for messages.
  CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION optional retire confirmation.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from credential_keyring_plan_reader import Change, Refusal, prior_state_resources  # noqa: E402
from refuse_credential_keyring_mode_change import (  # noqa: E402
    api_references_previous,
    mode_change_info,
    mode_change_refusal,
)

API_TASK = "module.compute.aws_ecs_task_definition.api"
CURRENT = "module.runtime.aws_secretsmanager_secret_version.credential_encryption_key"
PREVIOUS = "module.runtime.aws_secretsmanager_secret_version.credential_encryption_keys_previous"
SECRET_OF = {
    CURRENT: "module.runtime.aws_secretsmanager_secret.credential_encryption_key",
    PREVIOUS: "module.runtime.aws_secretsmanager_secret.credential_encryption_keys_previous",
}
# modules/runtime/locals.tf credential_keys_previous_none: the stored value
# while the previous list is empty.
NONE_SENTINEL = "none"
# Canonical standard Base64 of exactly 32 bytes (the two unused bits are zero).
KEY_PATTERN = re.compile(r"^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$")
CONFIRM_ENV = "CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION"


def _parse_list(value, where: str) -> list:
    if not isinstance(value, str) or value in (NONE_SENTINEL, ""):
        return []
    keys = value.split(",")
    bad = sum(1 for key in keys if not KEY_PATTERN.match(key))
    if bad:
        raise Refusal(f"{where} holds {bad} entr{'y' if bad == 1 else 'ies'} that are not canonical Base64 32-byte keys.")
    if len(set(keys)) != len(keys):
        raise Refusal(f"{where} lists a key more than once.")
    return keys


def _require_plan(plan) -> None:
    missing = [key for key in ("format_version", "planned_values") if not isinstance(plan, dict) or key not in plan]
    if missing:
        raise Refusal(
            "input is not a Terraform plan document (missing "
            + ", ".join(f"`{key}`" for key in missing)
            + "); check that `terraform show -json` was given the plan file."
        )


def _require_safe_lifecycle(item: Change, plan: dict, prior: dict) -> None:
    if not item.present:
        raise Refusal(f"{item.address} is in neither the plan nor the prior state; this is not the workload plan this guard was written for.")
    if "delete" in item.actions and "create" not in item.actions:
        raise Refusal(f"{item.address} would be deleted without replacement.")
    if not item.creates:
        return
    secret = Change(SECRET_OF[item.address], plan, prior)
    if not secret.present:
        raise Refusal(f"{SECRET_OF[item.address]} is in neither the plan nor the prior state.")
    if not secret.creates:
        raise Refusal(
            f"{item.address} would be created over {SECRET_OF[item.address]}, which already exists. "
            "Terraform has lost track of the live value (state edited or restored), and this apply would "
            "overwrite it. Import the live secret version into state before deploying."
        )


def _known(item: Change, before, after, what: str) -> None:
    if before is not None and after is Ellipsis:
        raise Refusal(f"{item.address}: the new value is unknown until apply, so {what} cannot be checked.")


def _check_rotation(before_key, after_key, before_prev: list, after_prev: list) -> list:
    if before_key is None or after_key == before_key:
        return []
    if before_key not in after_prev:
        raise Refusal(
            "the current credential key changes and the outgoing key is not in the planned "
            "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS. Every credential it encrypted would become unreadable. "
            "Put the outgoing key in CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS in the same deploy, or restore "
            "CNA_CREDENTIAL_ENCRYPTION_KEY (README 'Credential encryption key rotation')."
        )
    if after_key not in before_prev:
        raise Refusal(
            "the current credential key changes to a key that was not staged. Add the new key to "
            "CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS alone and deploy first, so every replica can decrypt "
            "with it before any replica encrypts with it (README 'Credential encryption key rotation', step 2)."
        )
    return ["the current credential key rotates to a staged key and the outgoing key is kept decrypt-only."]


def _check_retirement(dropped: list, version: str, confirmed: str) -> list:
    if not dropped:
        return []
    if confirmed != version:
        state = "it is unset" if not confirmed else "it is set to a different version"
        raise Refusal(
            f"{len(dropped)} previous credential key(s) would be removed. A removed key can no longer decrypt "
            "anything it encrypted. Run the re-encryption dry run until it reports stale=0 failed=0, then set the "
            f"environment variable {CONFIRM_ENV} to the current keyring version `{version}` and deploy again "
            f"({state}; README 'Credential encryption key rotation', step 8)."
        )
    return [f"{len(dropped)} previous credential key(s) retired under confirmation `{version}`."]


def _check_mode_change(plan: dict, prior: dict, before_key, after_key, before_prev: list) -> list:
    outputs = plan.get("output_changes")
    entry = outputs.get("ai_mode") if isinstance(outputs, dict) else None
    if entry is None:
        return []
    if not isinstance(entry, dict):
        raise Refusal("the plan's `ai_mode` output change is not readable.")
    before_mode, after_mode = entry.get("before"), entry.get("after")
    if before_mode is None or before_mode == after_mode:
        return []
    if not isinstance(before_mode, str) or not isinstance(after_mode, str):
        raise Refusal("the plan's `ai_mode` output change is not readable.")
    api = Change(API_TASK, plan, prior)
    definitions = None
    if api.before is not None:
        definitions = api.before.get("container_definitions") if isinstance(api.before, dict) else None
        if definitions is None:
            raise Refusal(f"{API_TASK}: the prior `container_definitions` is not readable from the plan.")
    mode_change_refusal(before_mode, after_mode, api_references_previous(definitions), len(before_prev))
    if before_key is not None and after_key != before_key:
        raise Refusal(
            f"ai_mode changes from {before_mode} to {after_mode} in the same plan that changes the current "
            "credential key. Deploy the key rotation and the mode change separately."
        )
    return [mode_change_info(before_mode, after_mode)]


def check(plan, confirmed: str) -> list:
    """Return informational lines; raise Refusal to refuse."""
    _require_plan(plan)
    prior = prior_state_resources(plan)
    current = Change(CURRENT, plan, prior)
    previous = Change(PREVIOUS, plan, prior)
    for item in (current, previous):
        _require_safe_lifecycle(item, plan, prior)

    before_key = current.before_value("secret_string")
    after_key = current.after_value("secret_string")
    before_prev_raw = previous.before_value("secret_string")
    after_prev_raw = previous.after_value("secret_string")
    _known(current, before_key, after_key, "the outgoing key")
    _known(previous, before_prev_raw, after_prev_raw, "dropped keys")

    before_prev = _parse_list(before_prev_raw, "the previous-keys list before this apply")
    after_prev = _parse_list(after_prev_raw, "the planned previous-keys list")
    if after_key in after_prev:
        raise Refusal("the planned previous-keys list contains the planned current key.")

    mode_info = _check_mode_change(plan, prior, before_key, after_key, before_prev)
    info = _check_rotation(before_key, after_key, before_prev, after_prev)
    promoted = {after_key} if info else set()
    info += mode_info
    dropped = [key for key in before_prev if key not in after_prev and key not in promoted]
    if dropped:
        version = f"{current.before_value('version_id')}+{previous.before_value('version_id')}"
        info += _check_retirement(dropped, version, confirmed)

    added = [key for key in after_prev if key not in before_prev and key != before_key]
    if added:
        info.append(f"{len(added)} key(s) staged decrypt-only.")
    info.append(f"previous-keys list: {len(before_prev)} -> {len(after_prev)} key(s).")
    return info


def _read_plan():
    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as handle:
            return json.load(handle)
    return json.load(sys.stdin)


def main() -> int:
    label = os.environ.get("PLAN_LABEL", "plan")
    confirmed = os.environ.get(CONFIRM_ENV, "").strip()
    try:
        plan = _read_plan()
    except (OSError, ValueError):
        print(f"::error::{label}: the plan JSON could not be read; refusing.", file=sys.stderr)
        return 1
    try:
        info = check(plan, confirmed)
    except Refusal as refusal:
        print(f"::error::{label}: credential keyring guard refused the plan: {refusal}", file=sys.stderr)
        return 1
    for line in info:
        print(f"{label}: {line}")
    print(f"{label}: no credential-encryption key is lost by this plan.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
