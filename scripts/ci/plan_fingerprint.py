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

Neutralised variables -- the inputs that cannot agree between the two jobs
--------------------------------------------------------------------------
One of this appliance's workload inputs cannot be the same in the publishing
job and in the applying job, because it is a property of the job rather than
of the release:

  * `github_token` -- `apply_platform` and `apply` each run their own
    `Generate GitHub App Token` step, so each mints a fresh GitHub App
    installation token and passes it as `TF_VAR_github_token`. The value
    differs on every run. It only configures the `github` provider; this
    appliance declares no `github_*` resource or data source, so it reaches no
    resource attribute either.

`terraform show -json` records every root variable's value in `variables`,
`sensitive = true` ones included -- `sensitive` suppresses printing, not the
JSON document. Hashing that map wholesale therefore made `ACTUAL` differ from
`APPROVED_FINGERPRINT` on every production deploy and the gate failed closed
every time (board AWS #169). A guard that fires on nothing real is a guard
that gets switched off, so `PLAN_NEUTRALISED_VARIABLES` names the inputs to
fold out and this script replaces each named variable's value -- in its own
`variables` entry and in every *string value* elsewhere in the hashed material
that contains it -- with a stable `<neutralised:NAME>` token before hashing.
Mapping keys are not rewritten: a token appearing as a key would break the
gate rather than loosen it, which is the safe direction. The names are printed
in the published summary, because a reviewer is entitled to know exactly which
inputs the digest does not cover.

Folding a name out costs more than the value: the entry is rewritten whatever
its type and whatever else it carried, so the digest becomes blind to that
variable's presence, type and value together. And the cross-document
substitution is only length-gated, not structure-aware, so folding out a short
structured value -- a region, an account id, an IP -- would erase it from every
ARN, tag and rule attribute that embeds it. Both are acceptable for an opaque
per-job token that reaches no attribute. Neither is acceptable for an input
that identifies a resource, so read this paragraph before adding a name.

Folding out genuinely weakens the binding, so the list stays as short as the
facts allow, and anything that *can* agree between the two jobs must agree
instead. The two `Terraform plan (workload) -- post-platform` steps are
byte-identical down to their `env:` blocks and
`scripts/ci/test_workflow_regressions.py` keeps them so; a future input that
is time- or runner-derived must be pinned once by the publishing job and
adopted by the applying job through a job output, never added to this list.
This appliance has no `deploy_runner_ip` root variable -- the Azure sibling
folds one out because its deny-by-default data-plane firewall needs a runner
lease that reaches a resource tag; AWS has no such input and must not grow
one.

The mechanism is ported unchanged from the Azure appliance (AZURE #126, its PR
#128), which hit the identical defect and notified this repository. The two
copies of this file are still not byte-identical -- each docstring argues from
its own appliance's inputs -- so neither repository should pretend they are,
and neither lists this file in `scripts/ci/sibling_shared_files.py`, which
works on whole files. Changing the algorithm in
one is a cross-repo notification, not a local edit. What detects drift is
behavioural rather than textual (AWS #171, AZURE #132):
`PlanFingerprintVectorTests` in `test_workflow_regressions.py` requires the
digests recorded in `plan_fingerprint_vectors.json`, which both copies
produced when they were recorded. The vector file is byte-identical in both
repositories and is a row in `sibling_shared_files.py`, so neither side can
re-record it alone. It proves this copy still agrees with them; only the same
file and test in the sibling can prove that copy does.

Usage:
  terraform show -json tfplan | python3 plan_fingerprint.py
  python3 plan_fingerprint.py plan.json

stdout carries the fingerprint and nothing else, so a shell can capture it with
`FP=$(terraform show -json tfplan | python3 plan_fingerprint.py)`. Diagnostics
go to stderr; the human-readable table goes to the file named by
`GITHUB_STEP_SUMMARY`.

Environment:
  PLAN_LABEL                   optional name for messages and the summary
                               heading (e.g. "prod/workload").
  PLAN_NEUTRALISED_VARIABLES   optional comma-separated root-variable names
                               whose values are replaced by a stable token
                               before hashing. The publishing step and the
                               binding step must set it identically, or the
                               two digests are taken over different material
                               and the comparison means nothing.
  GITHUB_STEP_SUMMARY          optional path; when set, a value-free table of
                               planned addresses and actions is appended to
                               it.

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

#: A neutralised value is only substituted as a substring when it is at least
#: this long. Replacing a one- or two-character value everywhere would erase
#: unrelated material from the digest and quietly destroy the binding; a short
#: or empty value therefore has its own `variables` entry replaced and nothing
#: else. Seven is the shortest possible IPv4 address ("1.1.1.1").
MIN_NEUTRALISED_LENGTH = 7


def neutralised_names(raw):
    """The variable names named by PLAN_NEUTRALISED_VARIABLES, in order."""
    return [name.strip() for name in (raw or "").split(",") if name.strip()]


def _token(name):
    return f"<neutralised:{name}>"


def _substitute(node, replacements):
    """Replace every neutralised value found inside `node`, recursively."""
    if isinstance(node, str):
        for value, token in replacements:
            if value in node:
                node = node.replace(value, token)
        return node
    if isinstance(node, list):
        return [_substitute(item, replacements) for item in node]
    if isinstance(node, dict):
        return {key: _substitute(item, replacements) for key, item in node.items()}
    return node


class SentinelCollision(ValueError):
    """A plan already contains a `<neutralised:NAME>` token of its own.

    The token is an ordinary string with no escaping, so a planned attribute
    whose value is literally `<neutralised:github_token>` would fingerprint
    the same as one carrying the real token: two materially different plans
    with one digest, which is a way past the approval gate. Nothing in this
    appliance plans such a value today -- `github_token` configures the
    `github` provider and reaches no attribute -- so refusing is free, and it
    stays free for anyone who later adds a `github_*` resource. Both
    appliances now carry this refusal: the shared vector corpus
    (`plan_fingerprint_vectors.json`) records it as an expected outcome, and
    both copies produced it (AWS #171, AZURE #132).
    """


def _contains_token(node, tokens):
    if isinstance(node, str):
        return any(token in node for token in tokens)
    if isinstance(node, list):
        return any(_contains_token(item, tokens) for item in node)
    if isinstance(node, dict):
        return any(
            _contains_token(key, tokens) or _contains_token(item, tokens)
            for key, item in node.items()
        )
    return False


def neutralise(change_set, names):
    """Fold the named variables out of a change set before it is hashed.

    Returns the change set with each named variable's own entry replaced by its
    token, and with every occurrence of its value elsewhere replaced too. A
    name that the plan does not carry is still written as a token, so a plan
    that gained the variable and one that never had it do not agree by
    accident.
    """
    if not names:
        return change_set

    tokens = [_token(name) for name in names]
    if _contains_token(change_set, tokens):
        raise SentinelCollision(
            "the plan already contains one of %s, so folding a variable out "
            "would make two different plans fingerprint alike" % ", ".join(tokens)
        )

    variables = dict(change_set.get("variables") or {})
    replacements = []
    for name in names:
        entry = variables.get(name)
        value = entry.get("value") if isinstance(entry, dict) else None
        if isinstance(value, str) and len(value) >= MIN_NEUTRALISED_LENGTH:
            replacements.append((value, _token(name)))
        variables[name] = {"value": _token(name)}

    # Longest first: if one neutralised value contains another, substituting
    # the shorter one first would leave a different result depending on the
    # order the names happened to be listed in.
    replacements.sort(key=lambda pair: len(pair[0]), reverse=True)

    neutralised = _substitute(
        {key: item for key, item in change_set.items() if key != "variables"},
        replacements,
    )
    neutralised["variables"] = variables
    return neutralised


def _is_noop(change: dict) -> bool:
    return list(change.get("actions") or []) == ["no-op"]


def effective_change_set(plan: dict, names=()) -> dict:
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

    return neutralise(
        {
            "format_version": plan.get("format_version"),
            "terraform_version": plan.get("terraform_version"),
            "resource_changes": resources,
            "output_changes": outputs,
            "variables": plan.get("variables") or {},
        },
        list(names),
    )


def fingerprint(plan: dict, names=()) -> str:
    canonical = json.dumps(
        effective_change_set(plan, names),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
    )
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def summary_table(plan: dict, digest: str, label: str, names=()) -> str:
    """A value-free account of the plan, safe to publish (board AWS R-010).

    Addresses and actions only. A reviewer reading this cannot see what any
    attribute changes to — that is the price of not publishing the plan — but
    the digest above it covers the values, so a value-only change still fails
    the gate at apply time.
    """
    names = list(names)
    rows = [
        (str(entry.get("address")), "+".join((entry.get("change") or {}).get("actions") or []))
        for entry in effective_change_set(plan, names)["resource_changes"]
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
    if names:
        lines += [
            "Not covered by the fingerprint, because they cannot agree between "
            "the two jobs by design: "
            + ", ".join(f"`{name}`" for name in names)
            + ".",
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
    names = neutralised_names(os.environ.get("PLAN_NEUTRALISED_VARIABLES"))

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

    try:
        digest = fingerprint(plan, names)
    except SentinelCollision as error:
        print(
            f"::error::{label}: {error}. Refusing rather than publishing a "
            "digest that two different plans could share.",
            file=sys.stderr,
        )
        return 1

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as handle:
            handle.write(summary_table(plan, digest, label, names))

    # stdout is the fingerprint and nothing else: a caller captures it.
    print(digest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
