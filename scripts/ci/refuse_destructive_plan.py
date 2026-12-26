"""
Refuse a Terraform plan that would destroy a resource holding irreplaceable data.

210-deploy runs this on each saved plan right before `terraform apply` (platform
and workload). A release must never delete or replace the log store or the
database: on Azure that is what a stale state layout would have done to the Log
Analytics workspace (TODO.md → T-103, "applying without migrating state first
makes workload destroy the workspace"), and no release has a reason to
destroy the database. If a plan does, the apply is refused and a human decides
— by fixing state (`terraform state rm` / `import`) or, knowingly, by removing
the type from the protected list for that one run.

330-teardown runs it too, on each saved DESTROY plan, with a different protected
set. See "The two paths protect different things" below: the distinction is not
cosmetic, and configuring the teardown path with the deploy path's types would
refuse every teardown.

Usage:
  terraform show -json tfplan | python3 refuse_destructive_plan.py
  python3 refuse_destructive_plan.py plan.json

The two paths protect different things
--------------------------------------
On the DEPLOY path the protected set is resource TYPES — a release has no reason
to delete a log group, the database or a bucket, whatever their address.

On the TEARDOWN path that set is useless: a destroy plan carries `["delete"]`
for *every* address in state (reproduced on Terraform v1.17.2), so protecting
those types there would refuse every teardown. What must survive a teardown is
a small, named set of ADDRESSES — the deploy identity 330 removes from state
first, which the destroy must never reach. `PROTECTED_RESOURCE_ADDRESSES` is
how the teardown path is configured, and `scripts/ci/test_refuse_destructive_plan.py`
pins both the wiring and the contents of that set.

Environment:
  PROTECTED_RESOURCE_TYPES  comma-separated Terraform resource types that must
                            never be deleted or replaced by this plan, e.g.
                            "azurerm_log_analytics_workspace,azurerm_postgresql_flexible_server"
                            or "aws_cloudwatch_log_group,aws_db_instance".
  PLAN_LABEL                optional name for messages (e.g. "dev/workload").
  PROTECTED_RESOURCE_ADDRESSES  optional comma-separated exact Terraform resource
                               addresses, independent of protected types.
                               Quoted instance keys are unsupported and refused.

Exit status is 0 when no protected resource is destroyed, 1 otherwise; output is
plain text so it reads well in a workflow log.
"""

from __future__ import annotations

import json
import os
import sys

#: The only `terraform show -json` plan schema this guard understands. It is
#: what the CLI pinned in `.github/actions/setup-terraform/action.yml` emits
#: (v1.17.3 -> "1.2"); `scripts/ci/test_refuse_destructive_plan.py` fails if
#: the pin moves without this constant being re-checked (AWS #52, mirroring
#: Azure #153). An unknown version fails closed: every apply refuses until a
#: human confirms the new schema still carries what this guard reads.
PLAN_FORMAT_VERSION = "1.2"


def main() -> int:
    types = {t.strip() for t in os.environ.get("PROTECTED_RESOURCE_TYPES", "").split(",") if t.strip()}
    raw_addresses = os.environ.get("PROTECTED_RESOURCE_ADDRESSES", "")
    if '"' in raw_addresses:
        print("::error::PROTECTED_RESOURCE_ADDRESSES does not support quoted instance keys; use protected resource types.", file=sys.stderr)
        return 1
    addresses = {
        address.strip()
        for address in raw_addresses.split(",")
        if address.strip()
    }
    label = os.environ.get("PLAN_LABEL", "plan")
    if not types and not addresses:
        print(f"::error::No protected resource types or addresses configured for {label}.", file=sys.stderr)
        return 1

    if len(sys.argv) > 1:
        with open(sys.argv[1], encoding="utf-8") as f:
            plan = json.load(f)
    else:
        plan = json.load(sys.stdin)

    # Fail closed on anything that is not a Terraform plan document.
    #
    # Without this the guard reports success on `{}`, on `[]`, on `null`, and
    # on any JSON fragment: `plan.get("resource_changes")` is None, no change
    # is examined, and the apply (or the destroy) proceeds unguarded. The
    # shapes that produce one are ordinary, not exotic — a `terraform show`
    # that failed inside a pipeline without `pipefail`, a truncated redirect, a
    # plan file for a different working directory.
    #
    # Two markers are needed, and the obvious third one is wrong:
    #
    #   * `format_version` rules out `{}`, `[]`, a scalar and a JSON fragment.
    #   * `planned_values` rules out a STATE document. `terraform show -json`
    #     with no plan-file argument prints the state, whose top-level keys are
    #     `format_version`, `terraform_version` and `values` — so
    #     `format_version` alone lets a state document through, and a state
    #     document has no `resource_changes`, so the guard would report a pass
    #     having examined nothing. Dropping the filename is exactly the slip
    #     this check is here to catch.
    #   * `resource_changes` must NOT be used: `terraform show -json` omits it
    #     entirely when the plan changes no resource, so requiring it would
    #     refuse every no-op release. `planned_values` is present even then.
    #
    # All three behaviours checked on Terraform v1.17.2. On top of presence,
    # `format_version` must be exactly PLAN_FORMAT_VERSION and
    # `planned_values.root_module` must be an object (AWS #52, as Azure #153).
    if not isinstance(plan, dict):
        missing = ["format_version", "planned_values"]
    else:
        missing = []
        if plan.get("format_version") != PLAN_FORMAT_VERSION:
            missing.append("format_version")
        planned_values = plan.get("planned_values")
        if not isinstance(planned_values, dict):
            missing.append("planned_values")
        elif not isinstance(planned_values.get("root_module"), dict):
            missing.append("planned_values.root_module")
    if missing:
        print(
            f"::error::{label}: input is not a Terraform plan document "
            f"(missing or invalid {', '.join('`' + key + '`' for key in missing)}; "
            f"`format_version` must be {PLAN_FORMAT_VERSION!r}). "
            "Refusing rather than reporting a pass on a plan that was never "
            "read — check that `terraform show -json` was given the plan file "
            "(without it, it prints the state instead).",
            file=sys.stderr,
        )
        return 1

    offending = []
    for change in plan.get("resource_changes") or []:
        actions = set((change.get("change") or {}).get("actions") or [])
        if "delete" in actions and (
            change.get("type") in types or change.get("address") in addresses
        ):
            kind = "replaced" if "create" in actions else "destroyed"
            offending.append((change.get("address", "?"), change.get("type"), kind))

    if offending:
        for address, rtype, kind in offending:
            print(
                f"::error::{label}: {address} ({rtype}) would be {kind}. "
                "This plan is refused — it would delete data a release must never delete. "
                "Fix the state (terraform state rm / import — see the CNA Total Workboard) or knowingly lift the guard for one run.",
                file=sys.stderr,
            )
        return 1

    print(f"{label}: no protected resource ({', '.join(sorted(types | addresses))}) is destroyed or replaced.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
