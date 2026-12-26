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


class Refusal(Exception):
    """A reason to refuse the plan. Messages never contain a key."""


def _prior_state_resources(plan: dict) -> dict:
    found = {}

    def walk(module):
        if not isinstance(module, dict):
            return
        for resource in module.get("resources") or []:
            if isinstance(resource, dict) and isinstance(resource.get("address"), str):
                found[resource["address"]] = resource
        for child in module.get("child_modules") or []:
            walk(child)

    prior = plan.get("prior_state")
    if isinstance(prior, dict):
        walk((prior.get("values") or {}).get("root_module"))
    return found


class Change:
    """One resource's before/after, from resource_changes or, when Terraform
    left an unchanged resource out of resource_changes, from prior_state."""

    def __init__(self, address: str, plan: dict, prior: dict):
        self.address = address
        entry = next(
            (rc for rc in plan.get("resource_changes") or [] if isinstance(rc, dict) and rc.get("address") == address),
            None,
        )
        if entry is not None:
            change = entry.get("change")
            if not isinstance(change, dict) or not isinstance(change.get("actions"), list):
                raise Refusal(f"{address}: the plan entry has no readable change.")
            self.actions = set(change["actions"])
            self.before = change.get("before")
            self.after = change.get("after")
            self.after_unknown = change.get("after_unknown")
        elif address in prior:
            values = prior[address].get("values")
            self.actions = {"no-op"}
            self.before = self.after = values
            self.after_unknown = {}
        else:
            self.actions = None
            self.before = self.after = self.after_unknown = None

    @property
    def present(self) -> bool:
        return self.actions is not None

    @property
    def creates(self) -> bool:
        return self.before is None and self.present and "create" in self.actions

    def before_value(self, key: str):
        if self.before is None:
            return None
        if not isinstance(self.before, dict) or not isinstance(self.before.get(key), str):
            raise Refusal(f"{self.address}: the prior `{key}` is not readable from the plan.")
        return self.before[key]

    def after_value(self, key: str):
        if self.present and "delete" in self.actions and "create" not in self.actions:
            return None
        unknown = self.after_unknown if isinstance(self.after_unknown, dict) else {}
        if unknown.get(key) is True:
            return Ellipsis
        if not isinstance(self.after, dict) or not isinstance(self.after.get(key), str):
            raise Refusal(f"{self.address}: the planned `{key}` is not readable from the plan.")
        return self.after[key]


def _parse_list(value: str, where: str) -> list:
    if value == NONE_SENTINEL or value == "":
        return []
    keys = value.split(",")
    bad = sum(1 for key in keys if not KEY_PATTERN.match(key))
    if bad:
        raise Refusal(f"{where} holds {bad} entr{'y' if bad == 1 else 'ies'} that are not canonical Base64 32-byte keys.")
    if len(set(keys)) != len(keys):
        raise Refusal(f"{where} lists a key more than once.")
    return keys


def check(plan, confirmed: str) -> list:
    """Return informational lines; raise Refusal to refuse."""
    missing = [key for key in ("format_version", "planned_values") if not isinstance(plan, dict) or key not in plan]
    if missing:
        raise Refusal(
            "input is not a Terraform plan document (missing "
            + ", ".join(f"`{key}`" for key in missing)
            + "); check that `terraform show -json` was given the plan file."
        )

    prior = _prior_state_resources(plan)
    current = Change(CURRENT, plan, prior)
    previous = Change(PREVIOUS, plan, prior)
    for item in (current, previous):
        if not item.present:
            raise Refusal(f"{item.address} is in neither the plan nor the prior state; this is not the workload plan this guard was written for.")
        if "delete" in item.actions and "create" not in item.actions:
            raise Refusal(f"{item.address} would be deleted without replacement.")
        if item.creates:
            secret = Change(SECRET_OF[item.address], plan, prior)
            if not secret.present:
                raise Refusal(f"{SECRET_OF[item.address]} is in neither the plan nor the prior state.")
            if not secret.creates:
                raise Refusal(
                    f"{item.address} would be created over {SECRET_OF[item.address]}, which already exists. "
                    "Terraform has lost track of the live value (state edited or restored), and this apply would "
                    "overwrite it. Import the live secret version into state before deploying."
                )

    info = []
    before_key = current.before_value("secret_string")
    after_key = current.after_value("secret_string")
    before_prev_raw = previous.before_value("secret_string")
    after_prev_raw = previous.after_value("secret_string")

    if before_key is not None and after_key is Ellipsis:
        raise Refusal(f"{CURRENT}: the new value is unknown until apply, so the outgoing key cannot be checked.")
    if before_prev_raw is not None and after_prev_raw is Ellipsis:
        raise Refusal(f"{PREVIOUS}: the new value is unknown until apply, so dropped keys cannot be checked.")

    before_prev = _parse_list(before_prev_raw, "the previous-keys list before this apply") if before_prev_raw is not None else []
    after_prev = (
        _parse_list(after_prev_raw, "the planned previous-keys list")
        if isinstance(after_prev_raw, str)
        else []
    )
    if isinstance(after_key, str) and after_key in after_prev:
        raise Refusal("the planned previous-keys list contains the planned current key.")

    rotating = before_key is not None and after_key != before_key
    if rotating:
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
        info.append("the current credential key rotates to a staged key and the outgoing key is kept decrypt-only.")

    promoted = {after_key} if rotating else set()
    dropped = [key for key in before_prev if key not in after_prev and key not in promoted]
    if dropped:
        version = f"{current.before_value('version_id')}+{previous.before_value('version_id')}"
        if confirmed != version:
            raise Refusal(
                f"{len(dropped)} previous credential key(s) would be removed. A removed key can no longer decrypt "
                "anything it encrypted. Run the re-encryption dry run until it reports stale=0 failed=0, then set the "
                f"environment variable {CONFIRM_ENV} to the current keyring version `{version}` and deploy again "
                f"({'it is unset' if not confirmed else 'it is set to a different version'}; "
                "README 'Credential encryption key rotation', step 8)."
            )
        info.append(f"{len(dropped)} previous credential key(s) retired under confirmation `{version}`.")

    added = [key for key in after_prev if key not in before_prev and key != before_key]
    if added:
        info.append(f"{len(added)} key(s) staged decrypt-only.")
    info.append(f"previous-keys list: {len(before_prev)} -> {len(after_prev)} key(s).")
    return info


def main() -> int:
    label = os.environ.get("PLAN_LABEL", "plan")
    confirmed = os.environ.get(CONFIRM_ENV, "").strip()
    try:
        if len(sys.argv) > 1:
            with open(sys.argv[1], encoding="utf-8") as handle:
                plan = json.load(handle)
        else:
            plan = json.load(sys.stdin)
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
