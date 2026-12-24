#!/usr/bin/env bash
# Invoked only by the create-time Terraform provisioner. It inherits the
# workflow's checked OIDC session; ECS resolves its own secrets at launch.
set -euo pipefail

: "${MIGRATION_REGION:?}" "${MIGRATION_CLUSTER:?}" "${MIGRATION_TASK_DEFINITION:?}"
: "${MIGRATION_TASK_FAMILY:?}" "${MIGRATION_RUN_ID:?}"
: "${MIGRATION_DATABASE_ID:?}" "${MIGRATION_SUBNETS:?}" "${MIGRATION_SECURITY_GROUP:?}"
: "${MIGRATION_PROJECT:?}" "${MIGRATION_LOG_GROUP:?}" "${MIGRATION_TOKEN:?}"

if [[ ! "$MIGRATION_RUN_ID" =~ ^[1-9][0-9]*$ ||
      "$MIGRATION_RUN_ID" != "${GITHUB_RUN_ID:-}" || "${GITHUB_RUN_ATTEMPT:-}" != "1" ]]; then
  echo "::error::Migration attempt does not match a fresh GitHub Actions run. Start a fresh 210." >&2
  exit 1
fi

export AWS_PAGER=""
aws_here() { aws --region "$MIGRATION_REGION" "$@"; }

describe_prior_tasks() {
  local expected observed
  expected=$(printf '%s\n' "$@" | jq -Rsc 'split("\n")[:-1] | sort') || return 1
  if ! observed=$(aws_here ecs describe-tasks --cluster "$MIGRATION_CLUSTER" --tasks "$@" --output json); then
    echo "::error::Could not describe prior migrator tasks: $*." >&2
    return 1
  fi
  if ! jq -e --argjson expected "$expected" '
    ((.failures // []) == []) and
    (([.tasks[].taskArn] | sort) == $expected) and
    all(.tasks[]; .lastStatus | type == "string" and length > 0)
  ' <<< "$observed" >/dev/null; then
    echo "::error::Could not confirm the state of every prior migrator task: $*." >&2
    return 1
  fi
  printf '%s\n' "$observed"
}

report_active_prior_tasks() {
  jq -r --arg logs "$MIGRATION_LOG_GROUP" '
    .tasks[] | select(.lastStatus != "STOPPED") |
      "Prior migrator: \(.taskArn) (startedBy=\(.startedBy // "unknown"), desired=\(.desiredStatus // "unknown"), last=\(.lastStatus)). Logs: \($logs), stream migrator/cna-migrator/\(.taskArn | split("/") | last)."
  ' <<< "$1"
}

wait_for_prior_tasks() {
  local desired listed lines observed offset
  local -a candidates batch active
  # ECS lists by desired status, not lastStatus. RUNNING includes tasks
  # still starting; STOPPED can still be shutting down after StopTask.
  # Scan the family across revisions, including launches that lost their ARN.
  for desired in RUNNING STOPPED; do
    if ! listed=$(aws_here ecs list-tasks --cluster "$MIGRATION_CLUSTER" \
      --family "$MIGRATION_TASK_FAMILY" --desired-status "$desired" --output json); then
      echo "::error::Could not list prior migrators in $MIGRATION_TASK_FAMILY (desired=$desired)." >&2
      return 1
    fi
    lines=$(jq -r '
      if (.taskArns | type == "array" and all(.[]; type == "string" and startswith("arn:")))
      then .taskArns[] else error("Invalid ECS task list") end
    ' <<< "$listed")
    [[ -n "$lines" ]] || continue
    mapfile -t candidates <<< "$lines"

    # list-tasks auto-paginates; DescribeTasks accepts at most 100 ARNs.
    for ((offset=0; offset<${#candidates[@]}; offset+=100)); do
      batch=("${candidates[@]:offset:100}")
      observed=$(describe_prior_tasks "${batch[@]}")
      lines=$(jq -r '.tasks[] | select(.lastStatus != "STOPPED") | .taskArn' <<< "$observed")
      [[ -n "$lines" ]] || continue
      report_active_prior_tasks "$observed"
      mapfile -t active <<< "$lines"
      # Let an older migration finish rather than killing it mid-migration.
      # Whether or not the waiter succeeds, require a fresh, complete describe.
      if ! aws_here ecs wait tasks-stopped --cluster "$MIGRATION_CLUSTER" --tasks "${active[@]}"; then
        echo "::warning::Waiter did not confirm prior migrators stopped; checking their reported status." >&2
      fi
      observed=$(describe_prior_tasks "${active[@]}")
      if ! jq -e 'all(.tasks[]; .lastStatus == "STOPPED")' <<< "$observed" >/dev/null; then
        report_active_prior_tasks "$observed"
        echo "::error::A prior migrator is still active. Confirm it stops before starting a fresh 210." >&2
        return 1
      fi
    done
  done
}

task_arn=""
cleanup() {
  local status=$?
  if [[ "$status" != 0 && -n "$task_arn" ]]; then
    if aws_here ecs stop-task --cluster "$MIGRATION_CLUSTER" --task "$task_arn" \
      --reason "210 migration did not complete the waiter" >/dev/null; then
      echo "::warning::Stop requested for $task_arn, but not confirmed. A fresh 210 checks prior tasks before launching." >&2
    else
      echo "::warning::Could not stop $task_arn; check it before retrying 210." >&2
    fi
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

aws_here rds wait db-instance-available --db-instance-identifier "$MIGRATION_DATABASE_ID"

# ECS reads are eventually consistent, not an atomic lock. The Core entrypoint
# also uses Prisma migrate deploy with its PostgreSQL advisory lock enabled.
wait_for_prior_tasks

echo "Starting database migration using $MIGRATION_TASK_DEFINITION."
started=$(aws_here ecs run-task \
  --cluster "$MIGRATION_CLUSTER" \
  --launch-type FARGATE \
  --task-definition "$MIGRATION_TASK_DEFINITION" \
  --network-configuration "awsvpcConfiguration={subnets=[$MIGRATION_SUBNETS],securityGroups=[$MIGRATION_SECURITY_GROUP],assignPublicIp=DISABLED}" \
  --client-token "$MIGRATION_TOKEN" \
  --started-by "210-deploy-${MIGRATION_RUN_ID}" \
  --tags "key=Project,value=$MIGRATION_PROJECT" \
  --output json)
task_arn=$(jq -r '.tasks[0].taskArn // empty' <<< "$started")
if [[ -z "$task_arn" ]] || ! jq -e '
  (.tasks | length == 1) and (.failures | length == 0)
' <<< "$started" >/dev/null; then
  echo "::error::ECS did not start exactly one migration task without failures." >&2
  exit 1
fi
echo "Migrator: $task_arn. Logs: $MIGRATION_LOG_GROUP, stream migrator/cna-migrator/${task_arn##*/}."

# The standard waiter polls for about ten minutes. Retain the three windows
# from 210 for slow first pulls; never proceed without a successful waiter.
for attempt in 1 2 3; do
  if aws_here ecs wait tasks-stopped --cluster "$MIGRATION_CLUSTER" --tasks "$task_arn"; then
    break
  fi
  if [[ "$attempt" == 3 ]]; then
    echo "::error::ECS did not confirm the migrator stopped after three waiter attempts." >&2
    exit 1
  fi
done

stopped_task_arn="$task_arn"
task_arn="" # The waiter confirmed it stopped; no StopTask is needed from here on.
described=$(aws_here ecs describe-tasks --cluster "$MIGRATION_CLUSTER" --tasks "$stopped_task_arn" --output json)
if ! jq -e --arg task "$stopped_task_arn" --arg definition "$MIGRATION_TASK_DEFINITION" '
  (.failures | length == 0) and (.tasks | length == 1) and
  (.tasks[0] | .taskArn == $task and .taskDefinitionArn == $definition and
    .lastStatus == "STOPPED" and
    ([.containers[] | select(.name == "cna-migrator") | .exitCode] == [0]))
' <<< "$described" >/dev/null; then
  echo "::error::ECS did not report exit code 0 for cna-migrator on the requested task definition. Check the CloudWatch stream above." >&2
  exit 1
fi
echo "Database migration completed."
