"""
Plan-reading helpers for refuse_credential_keyring_plan.py (AWS #181).

Reads one resource's before/after out of `terraform show -json` output, from
resource_changes or, for an unchanged resource Terraform left out of it, from
prior_state. Refuses (raises Refusal) on anything it cannot read; messages
name addresses and attributes only, never values.
"""

from __future__ import annotations


class Refusal(Exception):
    """A reason to refuse the plan. Messages never contain a key."""


def prior_state_resources(plan: dict) -> dict:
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
