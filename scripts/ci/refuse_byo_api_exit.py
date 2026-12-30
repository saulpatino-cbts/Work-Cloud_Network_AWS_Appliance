#!/usr/bin/env python3
"""Refuse a byo-api -> saas release until the BYO credentials are confirmed removed (AWS #243).

Leaving byo-api revokes the api roles' BYO grant, and a saas environment
cannot run the BYO cutover or the web job's `--verify` against the BYO key
ring (README 'Leaving `byo-api`'). So the stored BYO credentials have to be
removed on Admin -> AI Engine while the environment is still in byo-api.
Nothing in the pipeline can see whether an admin did that, so a release that
changes ai_mode from byo-api to saas is refused until a human records it:
the variable CNA_BYO_EXIT_CONFIRMED set to exactly `true` (the owner decision
on #243, the same confirm-then-proceed pattern as #181).

The deployed mode is read from two records, and either one naming byo-api is
enough to count as leaving it:

* the workload state's `ai_mode` output (stdin, `terraform state pull`), the
  same source the #181 mode guard reads;
* the release catalog's latest record (CATALOG_FILE, `.ai_mode`), which is
  what 230 and the teardown replay.

A greenfield (no resources and no `ai_mode` output, no catalog record) passes; a
state with no resources that still carries an `ai_mode` output is judged by
that output, which must be `saas` or `byo-api` (AWS #248). A state with resources
but no readable `ai_mode` output, or a catalog record that is not JSON, fails
closed. 230 passes the recorded mode through unchanged, so it never trips this.

Both records can say saas while byo-api is still live: a byo-api apply that
failed half way, or a release that rolled the services but never recorded the
mode. So a saas request also reads two lasting sources (AWS #245, the owner's
decision update):

* live ECS, first: every web and api deployment with running or pending tasks,
  and every web and api task that has not stopped (draining ones included),
  read from `describe-services`, `list-tasks` (desired RUNNING and STOPPED)
  and `describe-tasks`; the mode is the task definition's CNA_AI_MODE. A
  definition with no readable CNA_AI_MODE counts as byo-api.
* the SSM parameter `/<NAME_PREFIX>/byo-api-active`, second, for when ECS has
  no tasks. Terraform does not manage it. `check` writes it on every byo-api
  request, before any apply, so a failed apply cannot lose it, and on every
  saas request that sees byo-api in any source, before it refuses or allows;
  only `clear` removes it, after a confirmed saas release is recorded, once
  every web and api task and deployment runs a saas task definition.

Any ECS or SSM read error other than a missing cluster, service, task or
parameter fails the run, even when the exit is confirmed.
The ECS reads live in `byo_api_live.py` and the marker in `byo_api_marker.py`.

Subcommands (argv[1]):
  check   (default) the guard; stdin is the workload state. It writes the
          marker whenever the request or a source is byo-api.
  drain   before a saas release is recorded: wait until no live web or api
          task runs byo-api (writing a missing marker), else fail.
  clear   after a confirmed saas release is recorded: remove the marker if
          nothing live is byo-api.
  seed    330, before a destroy: write the marker if the state (stdin), the
          catalog or live ECS is byo-api or cannot be read. Normally never
          fails; with a different NEXT_NAME_PREFIX, carry evidence to that
          prefix and fail if the required write fails.
  report  print whether the marker exists; never fails (330 teardown).

Environment:
  AI_MODE                 the requested ai_mode (required for check and clear).
  CNA_BYO_EXIT_CONFIRMED  empty or `false` refuses; `true` allows; any other
                          value fails the run.
  CATALOG_FILE            path of the release catalog's latest.json; may be absent.
  NAME_PREFIX             `cna-<env>-<region short>`; names the ECS cluster and
                          services (compute module locals) and the marker.
  NEXT_NAME_PREFIX        optional next deployment prefix for seed carryforward.
  CLEAR_WAIT_SECONDS      how long `drain` waits for old tasks to drain (480).
  STATE_LABEL             optional name for messages.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

# scripts/ci is on sys.path: Python puts the running script's directory first.
from byo_api_live import BYO, CONFIRM_VARIABLE, SAAS, Refusal, live_not_saas, names, parse_confirmation, run_aws
from byo_api_marker import clear, drain, lasting_sources, marker_present, report, write_marker

RECOVERY = (
    "Recovery: while the environment is still in byo-api, run 210 with ai_mode=byo-api (with every provider "
    "it ever allowed back in CNA_BYO_AI_PROVIDERS) so the Admin -> AI Engine page shows the stored BYO "
    "credentials, freeze BYO credential saves until the saas release has finished, and have an admin remove "
    "every stored BYO AI credential on that page (or the owner accepts losing "
    f"them); then set {CONFIRM_VARIABLE} to `true` on the GitHub environment this job runs in (`dev`, or `hub` "
    "for prod), run 210 with ai_mode=saas, and delete the variable once the release has succeeded "
    "(README 'Leaving `byo-api`')."
)


def state_mode(raw: str):
    """The deployed ai_mode from a state document; None for a greenfield."""
    if not raw.strip():
        return None
    try:
        state = json.loads(raw)
    except ValueError:
        raise Refusal("the workload state is not JSON.") from None
    if not isinstance(state, dict) or not isinstance(state.get("resources", []), list):
        raise Refusal("the workload state is not a Terraform state document.")
    outputs = state.get("outputs")
    recorded = isinstance(outputs, dict) and "ai_mode" in outputs
    if not state.get("resources") and not recorded:
        # A greenfield only when there are no resources AND no ai_mode output (AWS #248, Azure #198).
        return None
    deployed = outputs.get("ai_mode") if recorded else None
    mode = deployed.get("value") if isinstance(deployed, dict) else None
    if mode not in (SAAS, BYO):
        raise Refusal("the workload state has no readable `ai_mode` output, so leaving byo-api cannot be ruled out.")
    return mode


def catalog_mode(path: str):
    """The ai_mode in the release catalog's latest record; None when there is no record or no mode."""
    if not path:
        return None
    catalog = Path(path)
    try:
        text = catalog.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeDecodeError):
        raise Refusal("the release catalog's latest record is not readable JSON.") from None
    try:
        record = json.loads(text)
    except json.JSONDecodeError:
        raise Refusal("the release catalog's latest record is not readable JSON.") from None
    if not isinstance(record, dict):
        raise Refusal("the release catalog's latest record is not a JSON object.")
    mode = record.get("ai_mode")
    if mode is None:
        return None
    if mode not in (SAAS, BYO):
        raise Refusal(f"the release catalog's latest record names an unknown ai_mode `{mode}`.")
    return mode


def check(requested: str, confirmation: str, raw_state: str, catalog_path: str, hooks=(None, None)) -> tuple:
    """Return (informational lines, whether a `true` confirmation went unused); raise Refusal to refuse.

    `hooks` is (lasting, on_byo). `lasting` reads the live ECS and marker sources; it is
    called only for a saas request. `on_byo` is called, before any refusal or decision, whenever the request or a
    source is byo-api (it writes the lasting marker); it returns a line to print."""
    lasting, on_byo = hooks
    confirmed = parse_confirmation(confirmation)
    if requested not in (SAAS, BYO):
        raise Refusal(f"the requested ai_mode `{requested}` is neither `{SAAS}` nor `{BYO}`.")
    recorded, errors, noted = {}, [], []
    for source, read in (
        ("workload state", lambda: state_mode(raw_state() if callable(raw_state) else raw_state)),
        ("release catalog", lambda: catalog_mode(catalog_path)),
    ):
        try:
            recorded[source] = read()
        except Refusal as error:
            errors.append(str(error))
    if on_byo is not None and (requested == BYO or BYO in recorded.values()):
        try:
            noted.append(on_byo())
        except Refusal as error:
            errors.append(str(error))
    if requested == SAAS and lasting is not None:
        try:
            recorded.update(lasting())
        except Refusal as error:
            errors.append(str(error))
    leaving = [source for source, mode in recorded.items() if mode == BYO] if requested == SAAS else []
    if on_byo is not None and leaving and not noted:
        try:
            noted.append(on_byo())
        except Refusal as error:
            errors.append(str(error))
    if errors:
        raise Refusal("; ".join(errors))
    if not leaving:
        return [*noted, "this release does not leave byo-api."], confirmed
    if not confirmed:
        raise Refusal(
            "ai_mode would change from byo-api (recorded in the "
            + " and ".join(leaving)
            + ") to saas, and nothing confirms that the stored BYO AI credentials were removed. "
            + RECOVERY
        )
    return [
        *noted,
        f"ai_mode changes byo-api -> saas; {CONFIRM_VARIABLE}=true confirms the BYO credentials were removed. "
        "Delete the variable after this release.",
    ], False


MARKER_COMMANDS = {"clear": clear, "drain": drain, "report": report}


def _marker_command(command: str, aws, env, label: str) -> int:
    """`clear`, `drain` or `report`: the marker lifecycle in byo_api_marker."""
    try:
        code, lines = MARKER_COMMANDS[command](aws, env)
    except Refusal as refusal:
        print(f"::error::{label}: BYO marker {command} failed: {refusal}", file=sys.stderr)
        return 1
    for line in lines:
        print(line if line.startswith("::") else f"{label}: {line}")
    return code


def _read_state(stdin) -> str:
    try:
        return stdin.read()
    except (OSError, ValueError):
        raise Refusal("the workload state could not be read.") from None


def _marker_writer(aws, env):
    """A callback that writes the marker and says so."""
    marker = names(env.get("NAME_PREFIX", ""))["marker"]

    def write() -> str:
        write_marker(aws, marker)
        return f"wrote the BYO marker {marker}: this release or a deployed source is byo-api."

    return write


def _guard(aws, env, stdin) -> tuple:
    """Run the check, writing the marker whenever byo-api is seen. (lines, unused confirmation); Refusal to refuse."""
    return check(
        env.get("AI_MODE", "").strip(),
        env.get(CONFIRM_VARIABLE, ""),
        lambda: _read_state(stdin),
        env.get("CATALOG_FILE", ""),
        (lambda: lasting_sources(aws, env.get("NAME_PREFIX", "")), _marker_writer(aws, env)),
    )


def _live_mode(aws, env) -> str:
    target = names(env.get("NAME_PREFIX", ""))
    return BYO if live_not_saas(aws, target["cluster"], target["services"], {}) else SAAS


def _seed_sources(aws, env, stdin) -> tuple:
    """Read each source on its own, so one unreadable source never hides another that says byo-api."""
    readers = (
        ("workload state", lambda: state_mode(_read_state(stdin))),
        ("release catalog", lambda: catalog_mode(env.get("CATALOG_FILE", ""))),
        ("live ECS", lambda: _live_mode(aws, env)),
    )
    seen, unread = [], []
    for source, read in readers:
        try:
            if read() == BYO:
                seen.append(source)
        except Refusal as refusal:
            unread.append(f"{source}: {refusal}")
    return seen, unread


def _seed_command(aws, env, stdin, label: str) -> int:
    """Seed the deployed marker, and carry evidence to a different next prefix when requested."""
    seen, unread = _seed_sources(aws, env, stdin)
    prefix = env.get("NAME_PREFIX", "")
    next_prefix = env.get("NEXT_NAME_PREFIX", "")
    carry = bool(next_prefix and next_prefix != prefix)
    marker_evidence = False
    marker_unreadable = False
    result = 0
    if carry:
        try:
            marker_evidence = marker_present(aws, names(prefix)["marker"])
        except Refusal as refusal:
            marker_evidence = True
            marker_unreadable = True
            print(f"::warning::{label}: could not read the deployed BYO marker: {refusal}")
        if seen or unread or marker_evidence:
            try:
                write_marker(aws, names(next_prefix)["marker"])
                print(f"{label}: carried BYO evidence to the next deployment prefix.")
            except Refusal as refusal:
                print(f"::error::{label}: could not preserve the BYO marker at the next deployment prefix: {refusal}", file=sys.stderr)
                result = 1
    for line in unread:
        print(f"::warning::{label}: could not read {line}")
    if not seen and not unread:
        if marker_unreadable:
            print(f"{label}: the deployed BYO marker could not be read; the original marker is not reseeded.")
        elif marker_evidence:
            print(f"{label}: the deployed BYO marker already exists; the original marker is not reseeded.")
        else:
            print(f"{label}: no readable source says byo-api; the BYO marker is not seeded.")
        return result
    try:
        reason = f"{', '.join(seen)} say byo-api" if seen else "a source could not be read"
        print(f"{label}: {reason}; {_marker_writer(aws, env)()}")
    except Refusal as refusal:
        print(f"::warning::{label}: the BYO marker could not be seeded before the destroy: {refusal}")
    return result


def _check_command(aws, env, stdin, label: str) -> int:
    try:
        info, unused_confirmation = _guard(aws, env, sys.stdin if stdin is None else stdin)
    except Refusal as refusal:
        print(f"::error::{label}: BYO exit guard refused: {refusal}", file=sys.stderr)
        return 1
    for line in info:
        print(f"{label}: {line}")
    if unused_confirmation:
        print(
            f"::warning::{CONFIRM_VARIABLE} is `true` but this release does not leave byo-api; delete it so it "
            "cannot approve a later exit."
        )
    return 0


def main(argv=None, env=None, stdin=None, aws=run_aws) -> int:
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ if env is None else env
    command = argv[0] if argv else "check"
    label = env.get("STATE_LABEL", "state")
    if command in MARKER_COMMANDS:
        return _marker_command(command, aws, env, label)
    if command == "check":
        return _check_command(aws, env, stdin, label)
    if command == "seed":
        return _seed_command(aws, env, sys.stdin if stdin is None else stdin, label)
    print(f"::error::unknown subcommand `{command}`.", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
