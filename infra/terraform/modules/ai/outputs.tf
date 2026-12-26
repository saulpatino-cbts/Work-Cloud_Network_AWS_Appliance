output "task_bedrock_policy_json" {
  description = "IAM policy JSON granting bedrock:InvokeModel and InvokeModelWithResponseStream on the configured model or system profile, the application inference profile by its real ARN, provisioned throughput, and the foundation model in destination Regions only when reached through one of those profiles. Consumed by the identity module and attached to the ECS task role."
  value       = data.aws_iam_policy_document.bedrock_invoke.json
}

output "inference_profile_arn" {
  description = "Bedrock inference profile ARN, or null when the profile is disabled. The application should invoke this ARN instead of the raw model ARN for stable routing."
  value       = one(aws_bedrock_inference_profile.chat[*].arn)
}

output "inference_profile_id" {
  description = "Bedrock inference profile ID, or null when the profile is disabled."
  value       = one(aws_bedrock_inference_profile.chat[*].id)
}

output "inference_profile_name" {
  description = "Bedrock inference profile name (app-facing stable identifier), or null when disabled."
  value       = var.enable_inference_profile ? local.inference_profile_name : null
}

output "provisioned_model_arn" {
  description = "Bedrock provisioned model throughput ARN, or null when disabled."
  value       = one(aws_bedrock_provisioned_model_throughput.chat[*].provisioned_model_arn)
}

output "guardrail_id" {
  description = "Bedrock guardrail ID, or null when enable_guardrail is false."
  value       = one(aws_bedrock_guardrail.this[*].guardrail_id)
}

output "guardrail_arn" {
  description = "Bedrock guardrail ARN, or null when enable_guardrail is false."
  value       = one(aws_bedrock_guardrail.this[*].guardrail_arn)
}

output "chat_model_arn" {
  description = "Bedrock ARN for the customer-selected foundation model or system-defined inference-profile source."
  value       = local.chat_model_arn
}

output "processing_scope" {
  description = "Where requests through the configured source can be processed: regional (the foundation model's Region), geography (a geographic cross-Region profile) or global (any commercial Region). The application inference profile inherits the scope of the source it copies."
  value       = local.processing_scope

  precondition {
    condition     = local.processing_scope != "global" || var.allow_global_inference
    error_message = "The Bedrock source has global processing scope (a global. inference profile, or a profile prefix that is not a documented geography), so requests may be processed in any commercial AWS Region. Choose a foundation-model ID or a geographic profile (us., eu., apac., jp., au., ca., in., us-gov.), or set bedrock_allow_global_inference = true to opt in explicitly (AWS #177)."
  }
}
