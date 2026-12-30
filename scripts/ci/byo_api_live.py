#!/usr/bin/env python3
"""The lasting byo-api sources for the byo-api exit guard (AWS #245).

It reads the live ECS web and api task definitions; `byo_api_marker.py`
holds the SSM marker. Any AWS error other than a missing cluster, service or
parameter is a Refusal: a guard that cannot read a source must not pass.
"""

from __future__ import annotations

import json
import subprocess

SAAS = "saas"
BYO = "byo-api"
CONFIRM_VARIABLE = "CNA_BYO_EXIT_CONFIRMED"
DESCRIBE_TASKS_BATCH = 100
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


def _container_modes(container: dict, arn: str) -> list:
    """The literal CNA_AI_MODE values of one container; refuse a mode supplied through `secrets`."""
    if any(secret.get("name") == "CNA_AI_MODE" for secret in container.get("secrets") or []):
        raise Refusal(
            f"{arn} supplies CNA_AI_MODE through `secrets` (a valueFrom reference), so the mode it runs "
            "cannot be verified; a live byo-api task cannot be ruled out."
        )
    return [v.get("value") for v in container.get("environment") or [] if v.get("name") == "CNA_AI_MODE"]


def task_definition_mode(aws, arn: str, container_name: str, cache: dict, on_byo=None):
    """CNA_AI_MODE of the named application container, or None when it cannot be read inline."""
    key = (arn, container_name)
    if key not in cache:
        document = _call(aws, ["ecs", "describe-task-definition", "--task-definition", arn], f"reading {arn}")
        containers = (document or {}).get("taskDefinition", {}).get("containerDefinitions") or []
        errors = []
        app_containers = [container for container in containers if container_name and container.get("name") == container_name]
        app_modes = [
            value.get("value")
            for container in app_containers
            for value in container.get("environment") or []
            if value.get("name") == "CNA_AI_MODE"
        ]
        app_proves_saas = (
            len(app_containers) == 1
            and not app_containers[0].get("environmentFiles")
            and not any(secret.get("name") == "CNA_AI_MODE" for secret in app_containers[0].get("secrets") or [])
            and app_modes == [SAAS]
        )
        if on_byo is not None and not app_proves_saas and any(
            secret.get("name") == "CNA_AI_MODE" for container in containers for secret in container.get("secrets") or []
        ):
            try:
                on_byo()
            except Refusal as error:
                errors.append(str(error))
        try:
            apps = [(container, _container_modes(container, arn)) for container in containers]
        except Refusal as error:
            errors.append(str(error))
        if errors:
            raise Refusal("; ".join(errors))
        apps = [(container, modes) for container, modes in apps if container_name and container.get("name") == container_name]
        mode = None
        if len(apps) == 1 and not apps[0][0].get("environmentFiles"):
            modes = apps[0][1]
            if modes in ([SAAS], [BYO]):
                mode = modes[0]
        cache[key] = mode
    return cache[key]


def _deployment_definitions(service: dict) -> list:
    """(where, task definition) for the PRIMARY deployment and every deployment with running or pending tasks.

    The PRIMARY counts even with no tasks: ECS starts its task definition again
    when it replaces a failed task or scales up."""
    name = service.get("serviceName", "?")
    return [
        (f"{name} deployment {deployment.get('status', '?')}", deployment.get("taskDefinition"))
        for deployment in service.get("deployments") or []
        if deployment.get("status") == "PRIMARY"
        or (deployment.get("runningCount") or 0) + (deployment.get("pendingCount") or 0) > 0
    ]


def _task_definitions(aws, cluster: str, name: str, arns: list):
    """Yield (where, task definition) for every listed task that has not reached STOPPED."""
    errors = []
    for start in range(0, len(arns), DESCRIBE_TASKS_BATCH):
        batch = arns[start : start + DESCRIBE_TASKS_BATCH]
        try:
            tasks = _call(aws, ["ecs", "describe-tasks", "--cluster", cluster, "--tasks", *batch], f"ecs describe-tasks {name}", NOT_FOUND)
        except Refusal as error:
            errors.append(str(error))
            continue
        if tasks is None:
            continue
        yield from (
            (f"{name} task {task.get('lastStatus', '?')}", task.get("taskDefinitionArn"))
            for task in tasks.get("tasks") or []
            if task.get("lastStatus") != "STOPPED"
        )
        try:
            _failures(tasks, f"ecs describe-tasks {name}")
        except Refusal as error:
            errors.append(str(error))
    if errors:
        raise Refusal("; ".join(errors))


def _require_services(described, cluster: str, services: tuple) -> None:
    """After a release applied the workload, a missing or INACTIVE service means the wrong names or a
    workload that is not fully deployed, not a drain."""
    found = {
        service.get("serviceName")
        for service in (described or {}).get("services") or []
        if service.get("status") == "ACTIVE"
    }
    missing = [name for name in services if name not in found]
    if described is None or missing:
        raise Refusal(
            f"the ECS cluster {cluster} or the ACTIVE services {', '.join(missing or services)} were not found after the "
            "release applied them, so NAME_PREFIX does not name the deployed workload (did AWS_REGION_SHORT change "
            "during the run?); a live byo-api task cannot be ruled out."
        )


def _require_agreeing_reads(described: dict, services: tuple) -> None:
    """Greenfield only when neither service exists: one live and one not-found is a split read, not a greenfield.

    An INACTIVE (deleted) service counts as not-found here; its stopping tasks are still read."""
    present = {
        service.get("serviceName")
        for service in described.get("services") or []
        if service.get("status") != "INACTIVE"
    }
    found = [name for name in services if name in present]
    if found and len(found) != len(services):
        absent = [name for name in services if name not in present]
        raise Refusal(
            f"ecs describe-services found {', '.join(found)} but not {', '.join(absent)}; a greenfield needs both "
            "to be absent, so a live byo-api environment cannot be ruled out. If a failed first apply left the "
            "environment partly created and it holds no data to keep, fix the original failure, reset it with "
            f"330-teardown and run 210 again with {CONFIRM_VARIABLE}=true if the precautionary BYO marker was "
            "seeded; remove the confirmation after the release. An environment with data needs an owner-approved "
            "recovery plan."
        )


def live_task_definitions(aws, cluster: str, services: tuple, deployed: bool = False):
    """Yield (where, task definition ARN, application container) for every live deployment and task.

    `deployed` (after this run applied the workload) makes a missing cluster or service a refusal."""
    described = _call(
        aws,
        ["ecs", "describe-services", "--cluster", cluster, "--services", *services],
        "ecs describe-services",
        NOT_FOUND,
    )
    errors = []
    if deployed:
        try:
            _require_services(described, cluster, services)
        except Refusal as error:
            errors.append(str(error))
    if described is None:
        if errors:
            raise Refusal("; ".join(errors))
        return
    for validate in (lambda: _failures(described, "ecs describe-services"), lambda: _require_agreeing_reads(described, services)):
        try:
            validate()
        except Refusal as error:
            errors.append(str(error))
    # An INACTIVE (deleted) service is read too: its tasks can still be STOPPING.
    container_names = dict(zip(services, ("cna-web", "cna-api")))
    for service in described.get("services") or []:
        name = service.get("serviceName", "?")
        yield from ((where, arn, container_names.get(name)) for where, arn in _deployment_definitions(service))
        for desired in ("RUNNING", "STOPPED"):
            try:
                listed = _call(
                    aws,
                    ["ecs", "list-tasks", "--cluster", cluster, "--service-name", name, "--desired-status", desired],
                    f"ecs list-tasks {name} {desired}",
                    NOT_FOUND,
                )
                yield from (
                    (where, arn, container_names.get(name))
                    for where, arn in _task_definitions(aws, cluster, name, (listed or {}).get("taskArns") or [])
                )
            except Refusal as error:
                errors.append(str(error))
    if errors:
        raise Refusal("; ".join(errors))


def live_not_saas(aws, cluster: str, services: tuple, cache: dict, deployed: bool = False, on_non_saas=None) -> list:
    """Where live ECS still runs a task definition that is byo-api or names no mode."""
    found, errors = set(), []
    saved = False
    failed = set()

    def save_evidence():
        nonlocal saved
        if on_non_saas is not None and not saved:
            saved = True
            on_non_saas()

    try:
        for where, arn, container in live_task_definitions(aws, cluster, services, deployed):
            key = (arn, container)
            if key in failed:
                continue
            try:
                if task_definition_mode(aws, arn, container, cache, save_evidence) != SAAS:
                    found.add(where)
                    save_evidence()
            except Refusal as error:
                failed.add(key)
                errors.append(str(error))
    except Refusal as error:
        errors.append(str(error))
    if errors:
        raise Refusal("; ".join(errors))
    return sorted(found)


def parse_confirmation(value: str) -> bool:
    """True only for the literal `true`; False for empty or `false`; refuse anything else."""
    if value in ("", "false"):
        return False
    if value == "true":
        return True
    raise Refusal(
        f"{CONFIRM_VARIABLE} must be empty, `false` or `true` (exactly, lower case); refusing to guess what it means."
    )
