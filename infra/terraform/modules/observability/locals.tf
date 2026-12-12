locals {
  api_log_group_name = "/ecs/${var.name_prefix}/api"
  web_log_group_name = "/ecs/${var.name_prefix}/web"

  # ECS cluster/service and RDS instance names are deterministic from
  # name_prefix (see compute + database modules), so the alarms can reference
  # them by dimension even though observability applies BEFORE compute — the
  # alarms simply report INSUFFICIENT_DATA until those resources exist.
  cluster_name   = "${var.name_prefix}-cluster"
  db_instance_id = "${var.name_prefix}-psql"

  services = {
    api = "${var.name_prefix}-api"
    web = "${var.name_prefix}-web"
  }

  alarm_services = var.enable_alarms ? local.services : {}

  # One of the two branches always has a value: aws_sns_topic.alarms is created
  # whenever var.sns_topic_arn is null, so the topic ARN is never null and
  # local.alarm_actions is never the empty list. That is the point of board AWS
  # ARCH-08 (#77) — an alarm with no action notifies nobody while still reading
  # as monitoring. The earlier `!= null ? [...] : []` form left an empty-action
  # path in the configuration; scripts/ci/test_alarm_delivery.py now fails the
  # build if the actions of any alarm can resolve to [].
  alarms_topic_arn = var.sns_topic_arn != null ? var.sns_topic_arn : one(aws_sns_topic.alarms[*].arn)
  alarm_actions    = [local.alarms_topic_arn]

  # Custom metric namespace for application-level metric filters (mirrors
  # Azure Application Insights custom metrics).
  custom_metric_namespace = "CNA/${var.name_prefix}"

  # X-Ray daemon log group name (consumed by compute module for sidecar config).
  xray_log_group_name = "/ecs/${var.name_prefix}/xray-daemon"
}
