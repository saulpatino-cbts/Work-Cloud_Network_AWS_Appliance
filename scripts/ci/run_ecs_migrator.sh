#!/usr/bin/env bash
# Invoked only by the create-time Terraform provisioner. It inherits the
# workflow's checked OIDC session; ECS resolves its own secrets at launch.
set -euo pipefail

: "${MIGRATION_REGION:?}" "${MIGRATION_CLUSTER:?}" "${MIGRATION_TASK_DEFINITION:?}"
: "${MIGRATION_TASK_FAMILY:?}" "${MIGRATION_RUN_ID:?}"
: "${MIGRATION_DATABASE_ID:?}" "${MIGRATION_SUBNETS:?}" "${MIGRATION_SECURITY_GROUP:?}"
: "${MIGRATION_PROJECT:?}" "${MIGRATION_LOG_GROUP:?}" "${MIGRATION_TOKEN:?}"
: "${MIGRATION_WEB_SERVICE:?}" "${MIGRATION_DRAIN_TIMEOUT_SECONDS:?}"
: "${MIGRATION_NAME_PREFIX:?}" "${MIGRATION_VPC_ID:?}"
MIGRATION_DRAIN_POLL_SECONDS="${MIGRATION_DRAIN_POLL_SECONDS:-15}"
if [[ ! "$MIGRATION_DRAIN_TIMEOUT_SECONDS" =~ ^[0-9]+$ || ! "$MIGRATION_DRAIN_POLL_SECONDS" =~ ^[0-9]+$ ]]; then
  echo "::error::MIGRATION_DRAIN_TIMEOUT_SECONDS and MIGRATION_DRAIN_POLL_SECONDS must be whole seconds." >&2
  exit 1
fi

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
  # still starting, PENDING is listed too, and STOPPED can still be shutting
  # down after StopTask. An older migrator is never killed here: it must stop.
  # Scan the family across revisions, including launches that lost their ARN.
  for desired in RUNNING PENDING STOPPED; do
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

# CORE #341 drain gate. The Core migrator reconciles the break-glass local
# admin on every run, and an older web build lacks the revocation lock, so no
# web rollout may be in flight while it runs. Terraform runs this script before
# either service is updated (migrations.tf), so the web serving now is the
# previous release; what must be gone is anything older still rolling or
# draining (a failed or unfinished 210/220 rollout). The previous release keeps
# serving while the migrator runs: draining it too would need downtime, and on
# AWS no break-glass local admin is ever seeded (README, AWS #213), so
# there is no local-admin login for that older web to race against the
# revocation. The web service must hold
# exactly one deployment with no rollout in progress, and no target may be
# draining in any web target group: the ones the service names now, and every
# other group in the VPC named as a web target group of this environment
# (compute locals.tf `web_target_group_name`: `-web`, `-tls` or `-<hash7>`).
# The second set matters after a target-group replacement (a web_tls_mode
# flip): the service then names only the new group, while the outgoing one,
# kept by create_before_destroy until the end of the apply, can still hold
# draining targets, including on a retry after a partial apply. Prints what is
# still pending and returns 1; returns 2 when the state cannot be read. A
# missing or inactive service (greenfield) passes.
check_web_drained() {
  local described target_groups target_group health draining pending listed
  if ! described=$(aws_here ecs describe-services --cluster "$MIGRATION_CLUSTER" \
    --services "$MIGRATION_WEB_SERVICE" --output json); then
    echo "::error::Could not describe the web service $MIGRATION_WEB_SERVICE." >&2
    return 2
  fi
  if jq -e '
    ((.services // []) == [] and (.failures | type == "array" and length > 0) and
      all(.failures[]; .reason == "MISSING")) or
    ((.failures // []) == [] and (.services | length == 1) and .services[0].status == "INACTIVE")
  ' <<< "$described" >/dev/null; then
    echo "Web service $MIGRATION_WEB_SERVICE does not exist yet; nothing to drain."
    return 0
  fi
  if ! jq -e '
    ((.failures // []) == []) and (.services | length == 1) and
    (.services[0].deployments | type == "array" and length > 0)
  ' <<< "$described" >/dev/null; then
    echo "::error::Could not confirm the deployments of the web service $MIGRATION_WEB_SERVICE." >&2
    return 2
  fi
  if ! jq -e '
    .services[0] | .status == "ACTIVE" and (.deployments | length == 1) and
      ((.deployments[0].rolloutState // "COMPLETED") == "COMPLETED")
  ' <<< "$described" >/dev/null; then
    jq -r '.services[0] | "Web service \(.serviceName // "?") is \(.status // "?") with \(.deployments | length) deployment(s): " +
      ([.deployments[] | "\(.id // "?") \(.status // "?") rollout=\(.rolloutState // "none") running=\(.runningCount // "?")/\(.desiredCount // "?") \(.taskDefinition // "?")"] | join("; "))
    ' <<< "$described"
    return 1
  fi
  # The web service always declares a target group (compute main.tf); an empty
  # or malformed list is unreadable state, not proof that nothing is draining.
  if ! target_groups=$(jq -r '
    if (.services[0].loadBalancers | type == "array" and length > 0 and
        all(.[]; .targetGroupArn | type == "string" and startswith("arn:")))
    then .services[0].loadBalancers[].targetGroupArn else error("Invalid web load balancer list") end
  ' <<< "$described"); then
    echo "::error::Could not read the web service target groups." >&2
    return 2
  fi
  if ! listed=$(aws_here elbv2 describe-target-groups --output json) ||
     ! listed=$(jq -r --arg prefix "$MIGRATION_NAME_PREFIX-" --arg vpc "$MIGRATION_VPC_ID" '
       if (.TargetGroups | type == "array" and
           all(.[]; (.TargetGroupArn | type == "string" and startswith("arn:")) and
             (.TargetGroupName | type == "string")))
       then .TargetGroups[] | select(.VpcId == $vpc and (.TargetGroupName | startswith($prefix)) and
         (.TargetGroupName | ltrimstr($prefix) | test("^(web|tls|[0-9a-f]{7})$"))) | .TargetGroupArn
       else error("Invalid target group list") end
     ' <<< "$listed"); then
    echo "::error::Could not list the web target groups in $MIGRATION_VPC_ID." >&2
    return 2
  fi
  target_groups=$(printf '%s\n%s\n' "$target_groups" "$listed" | sed '/^$/d' | sort -u)
  draining=""
  while IFS= read -r target_group; do
    [[ -n "$target_group" ]] || continue
    if ! health=$(aws_here elbv2 describe-target-health --target-group-arn "$target_group" --output json) ||
       ! jq -e '.TargetHealthDescriptions | type == "array" and
         all(.[]; .TargetHealth.State | type == "string" and length > 0)' <<< "$health" >/dev/null; then
      echo "::error::Could not read target health for $target_group." >&2
      return 2
    fi
    if ! pending=$(jq -r --arg tg "$target_group" '
      .TargetHealthDescriptions[] | select(.TargetHealth.State == "draining") |
        "Draining web target \(.Target.Id):\(.Target.Port // "?") in \($tg)"
    ' <<< "$health"); then
      echo "::error::Could not parse target health for $target_group." >&2
      return 2
    fi
    [[ -z "$pending" ]] || draining+="${pending}"$'\n'
  done <<< "$target_groups"
  if [[ -n "$draining" ]]; then
    printf '%s' "$draining"
    return 1
  fi
  echo "Web service $MIGRATION_WEB_SERVICE has one completed deployment and no draining targets."
}

# Probes once, then sleeps no further than the deadline before each retry. A
# probe only counts as clean if it finished by the deadline (a slow AWS
# response cannot carry a pass past it). Only a timeout of 0 is a single probe
# that counts however long it takes; a positive timeout never passes late.
# Timed in microseconds: bash's SECONDS is too coarse.
now_us() { local t="${EPOCHREALTIME:?bash 5 or later is required}"; echo "$((10#${t//[!0-9]/}))"; }

wait_for_web_drained() {
  local start deadline status remaining first=1
  start=$(now_us)
  deadline=$((start + MIGRATION_DRAIN_TIMEOUT_SECONDS * 1000000))
  while :; do
    status=0
    check_web_drained || status=$?
    remaining=$((deadline - $(now_us)))
    case "$status" in
      0)
        if (( (first && MIGRATION_DRAIN_TIMEOUT_SECONDS == 0) || remaining >= 0 )); then return 0; fi
        echo "The web service was confirmed drained only after the ${MIGRATION_DRAIN_TIMEOUT_SECONDS}s deadline." ;;
      2) return 1 ;;
    esac
    first=0
    if (( remaining <= 0 )); then
      echo "::error::Older web traffic is still rolling or draining after ${MIGRATION_DRAIN_TIMEOUT_SECONDS}s (see above); the migrator was not started. Let the web rollout finish and retry 210. 220-fast-redeploy cannot help: it refuses every web image (AWS #240). If a bad image keeps the rollout from finishing, settle $MIGRATION_WEB_SERVICE yourself: aws ecs update-service --force-new-deployment once the cause is fixed, or --task-definition <revision> only for a revision whose image passes the migration floor; then aws ecs wait services-stable and run a fresh 210." >&2
      return 1
    fi
    if (( MIGRATION_DRAIN_POLL_SECONDS * 1000000 < remaining )); then
      sleep "$MIGRATION_DRAIN_POLL_SECONDS"
    else
      sleep "$((remaining / 1000000)).$(printf '%06d' $((remaining % 1000000)))"
    fi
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
wait_for_web_drained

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
