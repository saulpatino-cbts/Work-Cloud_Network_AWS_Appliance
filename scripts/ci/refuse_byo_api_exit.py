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

A greenfield (empty state, no catalog record) passes; a state with no resources
that still carries a readable `ai_mode` output is judged by that output. A state with resources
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
  request, before any apply, so a failed apply cannot lose it; only `clear`
  removes it, after a confirmed saas release, once every web and api task and
  deployment runs a saas task definition.

Any ECS or SSM read error other than a missing cluster, service, task or
parameter fails the run, even when the exit is confirmed.

Subcommands (argv[1]):
  check   (default) the guard; stdin is the workload state. On a byo-api request
          it then writes the marker.
  clear   after a saas release: remove the marker once nothing live is byo-api.
  report  print whether the marker exists; never fails (330 teardown).

Environment:
  AI_MODE                 the requested ai_mode (required for check and clear).
  CNA_BYO_EXIT_CONFIRMED  empty or `false` refuses; `true` allows; any other
                          value fails the run.
  CATALOG_FILE            path of the release catalog's latest.json; may be absent.
  NAME_PREFIX             `cna-<env>-<region short>`; names the ECS cluster and
                          services (compute module locals) and the marker.
  CLEAR_WAIT_SECONDS      how long `clear` waits for old tasks to drain (480).
  STATE_LABEL             optional name for messages.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path

SAAS = "saas"
BYO = "byo-api"
CONFIRM_VARIABLE = "CNA_BYO_EXIT_CONFIRMED"

RECOVERY = (
    "Recovery: while the environment is still in byo-api, put every provider it ever allowed back in "
    "CNA_BYO_AI_PROVIDERS so none is hidden, freeze BYO credential saves until the saas release has finished, "
    "and have an admin remove every stored BYO AI credential on Admin -> AI Engine (or the owner accepts losing "
    f"them); then set {CONFIRM_VARIABLE} to `true` on the GitHub environment this job runs in (`dev`, or `hub` "
    "for prod), run 210 with ai_mode=saas, and delete the variable once the release has succeeded "
    "(README 'Leaving `byo-api`')."
)


MARKER_VALUE = BYO
DESCRIBE_TASKS_BATCH = 100
POLL_SECONDS = 15
DEFAULT_CLEAR_WAIT_SECONDS = 480
NOT_FOUND = ("ClusterNotFoundException", "ServiceNotFoundException")


class Refusal(Exception):
    """A reason to refuse the release."""


def names(prefix: str) -> dict:
    """The ECS cluster, the web and api services, and the marker for one environment."""
    if not prefix.strip():
        raise Refusal("NAME_PREFIX is not set, so the live ECS services and the BYO marker cannot be read.")
    return {
        "cluster": f"{prefix}-cluster",
        "services": (f"{prefix}-web", f"{prefix}-api"),
        "marker": f"/{prefix}/byo-api-active",
    }


def run_aws(args: list) -> tuple:
    """Run one AWS CLI call; return (exit code, stdout, stderr)."""
    try:
        done = subprocess.run(
            ["aws", *args, "--output", "json"], capture_output=True, text=True, check=False, timeout=120
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return 255, "", str(error)
    return done.returncode, done.stdout, done.stderr


def _call(aws, args: list, what: str, tolerated=()) -> object:
    """Parsed JSON of one call; None when the error is a tolerated not-found; Refusal otherwise."""
    code, out, err = aws(args)
    if code != 0:
        if any(marker in err for marker in tolerated):
            return None
        hint = " Re-run the bootstrap so the deploy role holds the new grant." if "AccessDenied" in err else ""
        raise Refusal(f"{what} failed (exit {code}), so a live byo-api environment cannot be ruled out.{hint}")
    try:
        return json.loads(out) if out.strip() else {}
    except ValueError:
        raise Refusal(f"{what} did not return JSON.") from None


def _failures(document: dict, what: str) -> None:
    unexpected = [f for f in document.get("failures") or [] if f.get("reason") != "MISSING"]
    if unexpected:
        raise Refusal(f"{what} reported failures ({', '.join(str(f.get('reason')) for f in unexpected)}).")


def task_definition_mode(aws, arn: str, cache: dict):
    """CNA_AI_MODE of a task definition: byo-api if any container says so, None if none says."""
    if arn not in cache:
        document = _call(aws, ["ecs", "describe-task-definition", "--task-definition", arn], f"reading {arn}")
        modes = set()
        for container in (document or {}).get("taskDefinition", {}).get("containerDefinitions") or []:
            for variable in container.get("environment") or []:
                if variable.get("name") == "CNA_AI_MODE":
                    modes.add(variable.get("value"))
        cache[arn] = BYO if BYO in modes else (SAAS if modes == {SAAS} else None)
    return cache[arn]


def live_task_definitions(aws, cluster: str, services: tuple) -> list:
    """(where, task definition ARN) for every live web and api deployment and task."""
    found = []
    described = _call(
        aws,
        ["ecs", "describe-services", "--cluster", cluster, "--services", *services],
        "ecs describe-services",
        NOT_FOUND,
    )
    if described is None:
        return found
    _failures(described, "ecs describe-services")
    for service in described.get("services") or []:
        name = service.get("serviceName", "?")
        if service.get("status") == "INACTIVE":
            continue
        for deployment in service.get("deployments") or []:
            if (deployment.get("runningCount") or 0) + (deployment.get("pendingCount") or 0) > 0:
                found.append((f"{name} deployment {deployment.get('status', '?')}", deployment.get("taskDefinition")))
        arns = []
        for desired in ("RUNNING", "STOPPED"):
            listed = _call(
                aws,
                ["ecs", "list-tasks", "--cluster", cluster, "--service-name", name, "--desired-status", desired],
                f"ecs list-tasks {name} {desired}",
                NOT_FOUND,
            )
            arns.extend((listed or {}).get("taskArns") or [])
        for start in range(0, len(arns), DESCRIBE_TASKS_BATCH):
            tasks = _call(
                aws,
                ["ecs", "describe-tasks", "--cluster", cluster, "--tasks", *arns[start : start + DESCRIBE_TASKS_BATCH]],
                f"ecs describe-tasks {name}",
                NOT_FOUND,
            )
            if tasks is None:
                continue
            _failures(tasks, f"ecs describe-tasks {name}")
            for task in tasks.get("tasks") or []:
                if task.get("lastStatus") != "STOPPED":
                    found.append((f"{name} task {task.get('lastStatus', '?')}", task.get("taskDefinitionArn")))
    return found


def live_not_saas(aws, cluster: str, services: tuple, cache: dict) -> list:
    """Where live ECS still runs a task definition that is byo-api or names no mode."""
    return sorted(
        {where for where, arn in live_task_definitions(aws, cluster, services) if task_definition_mode(aws, arn, cache) != SAAS}
    )


def marker_present(aws, marker: str) -> bool:
    return _call(aws, ["ssm", "get-parameter", "--name", marker], f"ssm get-parameter {marker}", ("ParameterNotFound",)) is not None


def write_marker(aws, marker: str) -> None:
    _call(
        aws,
        ["ssm", "put-parameter", "--name", marker, "--type", "String", "--value", MARKER_VALUE, "--overwrite"],
        f"ssm put-parameter {marker}",
    )


def delete_marker(aws, marker: str) -> None:
    _call(aws, ["ssm", "delete-parameter", "--name", marker], f"ssm delete-parameter {marker}", ("ParameterNotFound",))


def lasting_sources(aws, prefix: str) -> dict:
    """The live ECS and marker sources, read only for a saas request."""
    target = names(prefix)
    live = live_not_saas(aws, target["cluster"], target["services"], {})
    return {
        "live ECS (" + ", ".join(live) + ")" if live else "live ECS": BYO if live else None,
        f"SSM marker {target['marker']}": BYO if marker_present(aws, target["marker"]) else None,
    }


def parse_confirmation(value: str) -> bool:
    """True only for the literal `true`; False for empty or `false`; refuse anything else."""
    if value in ("", "false"):
        return False
    if value == "true":
        return True
    raise Refusal(
        f"{CONFIRM_VARIABLE} must be empty, `false` or `true` (exactly, lower case); refusing to guess what it means."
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
    deployed = outputs.get("ai_mode") if isinstance(outputs, dict) else None
    mode = deployed.get("value") if isinstance(deployed, dict) else None
    if not state.get("resources"):
        # No resources is a greenfield, unless an ai_mode output survived: then it is the record.
        return mode if mode in (SAAS, BYO) else None
    if mode not in (SAAS, BYO):
        raise Refusal("the workload state has no readable `ai_mode` output, so leaving byo-api cannot be ruled out.")
    return mode


def catalog_mode(path: str):
    """The ai_mode in the release catalog's latest record; None when there is no record or no mode."""
    if not path:
        return None
    catalog = Path(path)
    if not catalog.is_file():
        return None
    try:
        record = json.loads(catalog.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        raise Refusal("the release catalog's latest record is not readable JSON.") from None
    if not isinstance(record, dict):
        raise Refusal("the release catalog's latest record is not a JSON object.")
    mode = record.get("ai_mode")
    if mode is None:
        return None
    if mode not in (SAAS, BYO):
        raise Refusal(f"the release catalog's latest record names an unknown ai_mode `{mode}`.")
    return mode


def check(requested: str, confirmation: str, raw_state: str, catalog_path: str, lasting=None) -> tuple:
    """Return (informational lines, whether a `true` confirmation went unused); raise Refusal to refuse.

    `lasting` reads the live ECS and marker sources; it is called only for a saas request."""
    confirmed = parse_confirmation(confirmation)
    if requested not in (SAAS, BYO):
        raise Refusal(f"the requested ai_mode `{requested}` is neither `{SAAS}` nor `{BYO}`.")
    recorded = {"workload state": state_mode(raw_state), "release catalog": catalog_mode(catalog_path)}
    if requested == SAAS and lasting is not None:
        recorded.update(lasting())
    leaving = [source for source, mode in recorded.items() if mode == BYO]
    if requested != SAAS or not leaving:
        return ["this release does not leave byo-api."], confirmed
    if not confirmed:
        raise Refusal(
            "ai_mode would change from byo-api (recorded in the "
            + " and ".join(leaving)
            + ") to saas, and nothing confirms that the stored BYO AI credentials were removed. "
            + RECOVERY
        )
    return [
        f"ai_mode changes byo-api -> saas; {CONFIRM_VARIABLE}=true confirms the BYO credentials were removed. "
        "Delete the variable after this release."
    ], False


def clear(aws, env: dict, sleep=time.sleep, clock=time.monotonic) -> tuple:
    """Remove the marker after a saas release once nothing live is byo-api; (exit code, lines)."""
    if env.get("AI_MODE", "").strip() != SAAS:
        return 0, ["this release is not saas; the BYO marker stays."]
    target = names(env.get("NAME_PREFIX", ""))
    if not marker_present(aws, target["marker"]):
        return 0, [f"no BYO marker at {target['marker']}; nothing to clear."]
    if not parse_confirmation(env.get(CONFIRM_VARIABLE, "")):
        return 0, [
            f"::warning::the BYO marker {target['marker']} exists but {CONFIRM_VARIABLE} is not `true`; it stays."
        ]
    wait = int(env.get("CLEAR_WAIT_SECONDS") or DEFAULT_CLEAR_WAIT_SECONDS)
    deadline = clock() + wait
    cache: dict = {}
    while True:
        live = live_not_saas(aws, target["cluster"], target["services"], cache)
        if not live:
            delete_marker(aws, target["marker"])
            return 0, [f"every live web and api task runs a saas task definition; removed {target['marker']}."]
        if clock() >= deadline:
            return 1, [
                f"::error::after {wait}s these still run a byo-api task definition: {', '.join(live)}. The BYO "
                f"marker {target['marker']} stays, so the next saas release still needs {CONFIRM_VARIABLE}=true. "
                "Once `aws ecs list-tasks` shows no old web or api task, either run 210 with ai_mode=saas and the "
                f"variable set again, or remove it by hand: aws ssm delete-parameter --name {target['marker']}."
            ]
        sleep(POLL_SECONDS)


def report(aws, env: dict) -> tuple:
    """Say whether the marker exists; never fails."""
    try:
        target = names(env.get("NAME_PREFIX", ""))
        present = marker_present(aws, target["marker"])
    except Refusal as refusal:
        return 0, [f"::warning::the BYO marker could not be read: {refusal}"]
    if not present:
        return 0, [f"no BYO marker at {target['marker']}."]
    return 0, [
        f"::warning::the BYO marker {target['marker']} is kept: a database restored from a final snapshot can "
        f"still hold BYO AI credentials. The next saas 210 needs {CONFIRM_VARIABLE}=true once (it then removes "
        f"the marker); if no snapshot is kept, aws ssm delete-parameter --name {target['marker']} removes it now."
    ]


def main(argv=None, env=None, stdin=None, aws=run_aws) -> int:
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ if env is None else env
    command = argv[0] if argv else "check"
    label = env.get("STATE_LABEL", "state")
    if command in ("clear", "report"):
        try:
            code, lines = (clear if command == "clear" else report)(aws, env)
        except Refusal as refusal:
            print(f"::error::{label}: BYO marker {command} failed: {refusal}", file=sys.stderr)
            return 1
        for line in lines:
            print(line if line.startswith("::") else f"{label}: {line}")
        return code
    if command != "check":
        print(f"::error::unknown subcommand `{command}`.", file=sys.stderr)
        return 2
    try:
        raw = (sys.stdin if stdin is None else stdin).read()
    except (OSError, ValueError):
        print(f"::error::{label}: the workload state could not be read; refusing.", file=sys.stderr)
        return 1
    requested = env.get("AI_MODE", "").strip()
    try:
        info, unused_confirmation = check(
            requested,
            env.get(CONFIRM_VARIABLE, ""),
            raw,
            env.get("CATALOG_FILE", ""),
            lambda: lasting_sources(aws, env.get("NAME_PREFIX", "")),
        )
        if requested == BYO:
            target = names(env.get("NAME_PREFIX", ""))
            write_marker(aws, target["marker"])
            info.append(f"wrote the BYO marker {target['marker']} before any byo-api apply.")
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


if __name__ == "__main__":
    sys.exit(main())
