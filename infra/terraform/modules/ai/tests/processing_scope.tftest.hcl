# AWS #177 (parity with Azure #138): the Bedrock source is classified as
# regional, geography or global, and a global source is refused unless the
# owner opts in. Model IDs here are placeholders; no real model is assumed.
mock_provider "aws" {
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }

  mock_data "aws_region" {
    defaults = { name = "eu-west-1" }
  }

  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

override_resource {
  target          = aws_bedrock_inference_profile.chat
  override_during = plan
  values          = { arn = "arn:aws:bedrock:eu-west-1:111111111111:application-inference-profile/test" }
}

variables {
  name_prefix = "cna-dev-euw1"
  environment = "dev"
}

run "foundation_model_id_is_regional" {
  command = plan

  variables {
    model_ids = ["vendor.text-model-v1:0"]
  }

  assert {
    condition     = output.processing_scope == "regional"
    error_message = "A foundation-model ID must be regional."
  }

  assert {
    condition     = length(local.routed_foundation_model_arns) == 0
    error_message = "A regional source must not be granted the model in other Regions."
  }
}

run "foundation_model_arn_is_regional" {
  command = plan

  variables {
    model_ids = ["arn:aws:bedrock:eu-west-1::foundation-model/vendor.text-model-v1:0"]
  }

  assert {
    condition     = output.processing_scope == "regional"
    error_message = "A foundation-model ARN must be regional."
  }
}

run "geographic_profile_id_is_geography" {
  command = plan

  variables {
    model_ids = ["eu.vendor.text-model-v1:0"]
  }

  assert {
    condition     = output.processing_scope == "geography"
    error_message = "An eu. profile must be geography-scoped."
  }

  assert {
    condition     = local.routed_foundation_model_arns == ["arn:aws:bedrock:*::foundation-model/vendor.text-model-v1:0"]
    error_message = "A geography source gets the Regional model ARN through the profile, and never the Region-less global ARN."
  }
}

run "india_profile_arn_is_geography" {
  command = plan

  variables {
    model_ids = ["arn:aws:bedrock:ap-south-1:111111111111:inference-profile/in.vendor.text-model-v1:0"]
  }

  assert {
    condition     = output.processing_scope == "geography"
    error_message = "An in. profile ARN must be geography-scoped."
  }
}

run "global_profile_is_refused_by_default" {
  command = plan

  variables {
    model_ids = ["global.vendor.text-model-v1:0"]
  }

  expect_failures = [output.processing_scope]
}

run "unknown_profile_prefix_fails_closed" {
  command = plan

  variables {
    model_ids = ["arn:aws:bedrock:eu-west-1:111111111111:inference-profile/zz.vendor.text-model-v1:0"]
  }

  expect_failures = [output.processing_scope]
}

run "global_profile_is_allowed_with_opt_in" {
  command = plan

  variables {
    model_ids              = ["global.vendor.text-model-v1:0"]
    allow_global_inference = true
  }

  assert {
    condition     = output.processing_scope == "global"
    error_message = "With the opt-in, a global. profile must report global scope."
  }

  assert {
    condition = local.routed_foundation_model_arns == [
      "arn:aws:bedrock:*::foundation-model/vendor.text-model-v1:0",
      "arn:aws:bedrock:::foundation-model/vendor.text-model-v1:0",
    ]
    error_message = "A global source needs the Regional and the Region-less model ARN through the profile."
  }
}
