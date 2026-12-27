#!/usr/bin/env bash
# AWS #231 (core #346). Invoked only by the create-time Terraform provisioners
# in modules/compute/keyring_check.tf, during a byo-api 210 apply. It runs one
# of the web image's `reencrypt-credentials.mjs` gates as a one-off ECS task
# and fails the apply -- before either service rolls -- unless the container
# exits 0. KEYRING_CHECK_LABEL names the gate:
#   keyring-check  `--check-keyrings`: both keyrings valid and disjoint. No
#                  database. Runs before the schema migration.
#   byo-readiness  `--byo` (dry run): every stored BYO value decrypts with the
#                  BYO keyring alone. Reads the database, writes nothing. Runs
#                  after the migration; it fails until the owner's quiesced
#                  BYO cutover has re-encrypted legacy rows.
# ECS resolves the keys from Secrets Manager at launch; no key value ever
# passes through this script or its logs.
set -euo pipefail

: "${KEYRING_CHECK_REGION:?}" "${KEYRING_CHECK_CLUSTER:?}" "${KEYRING_CHECK_TASK_DEFINITION:?}"
: "${KEYRING_CHECK_CONTAINER:?}" "${KEYRING_CHECK_RUN_ID:?}" "${KEYRING_CHECK_SUBNETS:?}"
: "${KEYRING_CHECK_SECURITY_GROUP:?}" "${KEYRING_CHECK_PROJECT:?}" "${KEYRING_CHECK_LOG_GROUP:?}"
: "${KEYRING_CHECK_TOKEN:?}" "${KEYRING_CHECK_LABEL:?}"

case "$KEYRING_CHECK_LABEL" in
  keyring-check)
    gate="keyring preflight (--check-keyrings)"
    passed="Cloud and BYO keyrings are valid and disjoint."
    refused="The web image's --check-keyrings did not exit 0: a keyring is malformed or the two rings overlap." ;;
  byo-readiness)
    gate="BYO readiness check (--byo dry run)"
    passed="Every stored BYO value decrypts with the BYO keyring alone."
    refused="The web image's --byo dry run did not exit 0: stored BYO values are not readable with the BYO keyring alone. Neither service rolled; run the quiesced BYO cutover, then a fresh 210." ;;
  *)
    echo "::error::Unknown keyring gate '$KEYRING_CHECK_LABEL'." >&2
    exit 1 ;;
esac

if [[ ! "$KEYRING_CHECK_RUN_ID" =~ ^[1-9][0-9]*$ || "$KEYRING_CHECK_RUN_ID" != "${GITHUB_RUN_ID:-}" ]]; then
  echo "::error::The $gate does not match this GitHub Actions run. Start a fresh 210." >&2
  exit 1
fi

export AWS_PAGER=""
aws_here() { aws --region "$KEYRING_CHECK_REGION" "$@"; }

task_arn=""
cleanup() {
  local status=$?
  if [[ "$status" != 0 && -n "$task_arn" ]]; then
    if ! aws_here ecs stop-task --cluster "$KEYRING_CHECK_CLUSTER" --task "$task_arn" \
      --reason "210 $KEYRING_CHECK_LABEL did not complete the waiter" >/dev/null; then
      echo "::warning::Could not stop $task_arn; it writes nothing and stops on its own." >&2
    fi
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "Starting the $gate using $KEYRING_CHECK_TASK_DEFINITION."
started=$(aws_here ecs run-task \
  --cluster "$KEYRING_CHECK_CLUSTER" \
  --launch-type FARGATE \
  --task-definition "$KEYRING_CHECK_TASK_DEFINITION" \
  --network-configuration "awsvpcConfiguration={subnets=[$KEYRING_CHECK_SUBNETS],securityGroups=[$KEYRING_CHECK_SECURITY_GROUP],assignPublicIp=DISABLED}" \
  --client-token "$KEYRING_CHECK_TOKEN" \
  --started-by "210-${KEYRING_CHECK_LABEL}-${KEYRING_CHECK_RUN_ID}" \
  --tags "key=Project,value=$KEYRING_CHECK_PROJECT" \
  --output json)
task_arn=$(jq -r '.tasks[0].taskArn // empty' <<< "$started")
if [[ -z "$task_arn" ]] || ! jq -e '
  (.tasks | length == 1) and (.failures | length == 0)
' <<< "$started" >/dev/null; then
  echo "::error::ECS did not start exactly one $KEYRING_CHECK_LABEL task without failures." >&2
  exit 1
fi
echo "$KEYRING_CHECK_LABEL: $task_arn. Logs: $KEYRING_CHECK_LOG_GROUP, stream $KEYRING_CHECK_LABEL/$KEYRING_CHECK_CONTAINER/${task_arn##*/}."

# Three standard waiter windows (about ten minutes each) for a slow first pull;
# never proceed without a successful waiter.
for attempt in 1 2 3; do
  if aws_here ecs wait tasks-stopped --cluster "$KEYRING_CHECK_CLUSTER" --tasks "$task_arn"; then
    break
  fi
  if [[ "$attempt" == 3 ]]; then
    echo "::error::ECS did not confirm the $KEYRING_CHECK_LABEL task stopped after three waiter attempts." >&2
    exit 1
  fi
done

stopped_task_arn="$task_arn"
task_arn=""
described=$(aws_here ecs describe-tasks --cluster "$KEYRING_CHECK_CLUSTER" --tasks "$stopped_task_arn" --output json)
if ! jq -e --arg task "$stopped_task_arn" --arg definition "$KEYRING_CHECK_TASK_DEFINITION" --arg container "$KEYRING_CHECK_CONTAINER" '
  (.failures | length == 0) and (.tasks | length == 1) and
  (.tasks[0] | .taskArn == $task and .taskDefinitionArn == $definition and
    .lastStatus == "STOPPED" and
    ([.containers[] | select(.name == $container) | .exitCode] == [0]))
' <<< "$described" >/dev/null; then
  # The image's messages name a variable or a row count, never a key.
  echo "::error::$refused Check the CloudWatch stream above; see README 'BYO key encryption keyring'." >&2
  exit 1
fi
echo "$passed"
