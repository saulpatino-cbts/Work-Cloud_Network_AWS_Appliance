"""
Fingerprint a saved Terraform plan so a human approval can be bound to it.

Why this exists (board AWS #68, AWS `R-017`)
--------------------------------------------
A GitHub environment gate runs *before* a job starts. In `210-deploy` the
production reviewer therefore used to approve the `apply` job before that job
had planned anything: the job then re-planned the platform, applied it, planned
the workload and applied that too, all after the gate. What a human approved
was a set of inputs and an action count from an earlier, speculative plan —
never the plan that was applied. Between the approval and the apply, drift, a
concurrent change or a different refresh result could change the plan and
nothing would notice.

The fix splits the apply in two. The first job applies the platform, produces
the final workload plan, fingerprints it with this script and publishes the
fingerprint plus a value-free table of addresses and actions. The reviewer's
approval then gates the *second* job, which re-plans the workload and refuses
to apply unless its own plan fingerprints to the value the first job recorded.

Why a fingerprint and not the plan file
---------------------------------------
Board AWS `R-010` forbids uploading an unencrypted plan artifact, and a workload
plan holds every `TF_VAR_*` secret in plaintext. So the plan file never leaves
the runner. A SHA-256 digest is one-way, so the hashed material may safely
include the variable values and the planned attribute values — which is what
makes the binding tight — while the only things published are the digest and a
table of resource addresses and actions, neither of which is a value.

What is hashed
--------------
The effective change set, canonicalised:

  * every `resource_changes` entry whose actions are not exactly `["no-op"]`,
    with its address, type, index, provider, actions, before/after values,
    unknown and sensitive masks, replace paths and import target;
  * every `output_changes` entry whose actions are not exactly `["no-op"]`;
  * the plan's `variables` (values included — hashed, never printed);
  * `format_version` and `terraform_version`.

No-op entries are excluded deliberately. Including them would hash the full
prior state of every unchanged resource, so any drift anywhere — including in
an attribute no release touches — would break the gate without changing what
the apply would do. A resource that moves between no-op and a real action
appears in (or vanishes from) the hashed set, so the transition is still
caught.

Usage:
  terraform show -json tfplan | python3 plan_fingerprint.py
  python3 plan_fingerprint.py plan.json

stdout carries the fingerprint and nothing else, so a shell can capture it with
`FP=$(terraform show -json tfplan | python3 plan_fingerprint.py)`. Diagnostics
go to stderr; the human-readable table goes to the file named by
`GITHUB_STEP_SUMMARY`.

Environment:
  PLAN_LABEL           optional name for messages and the summary heading
                       (e.g. "prod/workload").
  GITHUB_STEP_SUMMARY  optional path; when set, a value-free table of planned
                       addresses and actions is appended to it.

Exit status is 0 when a fingerprint was produced, 1 otherwise.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys

#: Hashed from each resource change. `before`/`after` carry values and are
#: included on purpose: the digest is one-way and never published, so a change
#: that keeps the same address and action but a different value is still
#: caught. `after_unknown` and the sensitive masks are structural, and a
#: difference in them is a real difference in what the apply will do.
CHANGE_FIELDS = (
    "actions",
    "before",
    "after",
    "after_unknown",
    "before_sensitive",
    "after_sensitive",
    "replace_paths",
    "importing",
)

#: Hashed from each resource_changes entry, alongside its `change` block.
RESOURCE_FIELDS = (
    "address",
    "module_address",
    "mode",
    "type",
    "name",
    "index",
    "provider_name",
    "deposed",
    "action_reason",
)


def _is_noop(change: dict) -> bool:
    return list(change.get("actions") or []) == ["no-op"]


def effective_change_set(plan: dict) -> dict:
    """The part of a plan document that decides what an apply will do."""
    resources = []
    for entry in plan.get("resource_changes") or []:
        change = entry.get("change") or {}
        if _is_noop(change):
            continue
        record = {field: entry.get(field) for field in RESOURCE_FIELDS}
        record["change"] = {field: change.get(field) for field in CHANGE_FIELDS}
        resources.append(record)
    # Sorted so the digest does not depend on the order Terraform happened to
    # walk the graph in. `deposed` disambiguates two entries at one address.
    resources.sort(key=lambda record: (str(record["address"]), str(record["deposed"])))

    outputs = {
        name: {field: change.get(field) for field in CHANGE_FIELDS}
        for name, change in (plan.get("output_changes") or {}).items()
        if not _is_noop(change)
    }

    return {
        "format_version": plan.get("format_version"),
        "terraform_version": plan.get("terraform_version"),
        "resource_changes": resources,
        "output_changes": outputs,
        "variables": plan.get("variables") or {},
    }


def fingerprint(plan: dict) -> str:
    canonical = json.dumps(
        effective_change_set(plan),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def summary_table(plan: dict, digest: str, label: str) -> str:
    """A value-free account of the plan, safe to publish (board AWS R-010).

    Addresses and actions only. A reviewer reading this cannot see what any
    attribute changes to — that is the price of not publishing the plan — but
    the digest above it covers the values, so a value-only change still fails
    the gate at apply time.
    """
    rows = [
        (str(entry.get("address")), "+".join((entry.get("change") or {}).get("actions") or []))
        for entry in effective_change_set(plan)["resource_changes"]
    ]
    lines = [
        f"### Workload plan awaiting approval — {label}",
        "",
        f"Plan fingerprint: `{digest}`",
        "",
        "The apply job re-plans and refuses to apply anything that does not "
        "fingerprint to this value. Values are not published: a plan holds "
        "every secret variable in plaintext (board AWS R-010).",
        "",
    ]
    if rows:
        lines += ["| Action | Resource |", "| --- | --- |"]
        lines += [f"| `{action}` | `{address}` |" for address, action in rows]
    else:
        lines.append("No resource changes.")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    label = os.environ.get("PLAN_LABEL", "plan")

    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as handle:
            raw = handle.read()
    else:
        raw = sys.stdin.read()

    try:
        plan = json.loads(raw)
    except ValueError as error:
        print(
            f"::error::{label}: input is not JSON ({error}). Refusing rather "
            "than fingerprinting nothing — check that `terraform show -json` "
            "succeeded and that the pipeline runs under `set -o pipefail`.",
            file=sys.stderr,
        )
        return 1

    # Fail closed on anything that is not a plan document, for the reasons
    # scripts/ci/refuse_destructive_plan.py sets out at length: `{}`, `[]`, a
    # scalar or a STATE document would otherwise each produce a perfectly
    # stable fingerprint of nothing at all, and two such fingerprints would
    # match each other and let the apply through.
    missing = [
        key
        for key in ("format_version", "planned_values")
        if not isinstance(plan, dict) or key not in plan
    ]
    if missing:
        print(
            f"::error::{label}: input is not a Terraform plan document "
            f"(missing {', '.join('`' + key + '`' for key in missing)}). "
            "Refusing rather than fingerprinting a document that was never a "
            "plan — `terraform show -json` without the plan file prints the "
            "state instead.",
            file=sys.stderr,
        )
        return 1

    digest = fingerprint(plan)

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(summary_table(plan, digest, label))

    # stdout is the fingerprint and nothing else: a caller captures it.
    print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
