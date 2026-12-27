#!/usr/bin/env python3
"""The lasting SSM BYO marker for the byo-api exit guard (AWS #245).

`/<NAME_PREFIX>/byo-api-active` lives outside Terraform, so a failed apply
cannot remove it. `refuse_byo_api_exit.py check` writes it before any byo-api
apply; `clear` removes it only after a confirmed saas release, once every web
and api task runs a saas task definition; `report` (330 teardown) only says
whether it exists. A read error other than ParameterNotFound is a Refusal.
"""

from __future__ import annotations

import time

from byo_api_live import BYO, CONFIRM_VARIABLE, SAAS, Refusal, _call, live_not_saas, names, parse_confirmation

MARKER_VALUE = BYO
POLL_SECONDS = 15
DEFAULT_CLEAR_WAIT_SECONDS = 480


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
