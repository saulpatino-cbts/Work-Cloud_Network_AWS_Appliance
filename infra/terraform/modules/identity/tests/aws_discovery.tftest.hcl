mock_provider "aws" {
  override_during = plan

  mock_data "aws_caller_identity" {
    defaults = { account_id = "111111111111" }
  }

  mock_data "aws_partition" {
    defaults = { partition = "aws-us-gov" }
  }

  mock_data "aws_region" {
    defaults = { name = "us-gov-west-1" }
  }

  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }

  mock_data "aws_iam_policy" {
    defaults = {
      policy = <<-JSON
        {"Version":"2012-10-17","Statement":[
          {"Effect":"Allow","Action":["ec2:*"],"Resource":["*"]},
          {"Sid":"ApiTaskDiscoveryCeiling","Effect":"Allow","Action":["sts:AssumeRole"],"Resource":["arn:aws-us-gov:iam::????????????:role/CNA-Assessment-Scanner"],"Condition":{"ArnEquals":{"aws:PrincipalArn":"arn:aws-us-gov:iam::111111111111:role/cna-dev-ugw1-ecs-api-task"}}},
          {"Effect":"Deny","Action":["sts:AssumeRole"],"Resource":["arn:aws-us-gov:iam::111111111111:role/*"]}
        ]}
      JSON
    }
  }
}

override_resource {
  target          = aws_iam_role.ecs_api_task
  override_during = plan
  values          = { id = "cna-dev-ugw1-ecs-api-task" }
}

override_resource {
  target          = aws_iam_role.ecs_task
  override_during = plan
  values          = { id = "cna-dev-ugw1-ecs-task" }
}

variables {
  name_prefix             = "cna-dev-ugw1"
  environment             = "dev"
  project_name            = "cna"
  github_owner            = "example"
  github_repository       = "appliance"
  tfstate_bucket_name     = "example-tfstate"
  tfstate_lock_table_name = "example-tflock"
}

run "client_hosted_allows_scanner_roles_elsewhere_in_the_customer_org" {
  command = plan

  assert {
    condition     = aws_iam_role_policy.ecs_api_task_discovery.role == "cna-dev-ugw1-ecs-api-task"
    error_message = "Discovery trust must not be added to the existing shared task role."
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.ecs_api_task_discovery.policy) == jsondecode(jsonencode({
      Version = "2012-10-17"
      Statement = [
        {
          Sid      = "AssumeClientScannerRoles"
          Effect   = "Allow"
          Action   = "sts:AssumeRole"
          Resource = "arn:aws-us-gov:iam::????????????:role/CNA-Assessment-Scanner"
        },
        {
          Sid      = "IdentifyCaller"
          Effect   = "Allow"
          Action   = "sts:GetCallerIdentity"
          Resource = "*"
        },
        {
          Sid      = "NeverAssumeIntoOwnAccount"
          Effect   = "Deny"
          Action   = "sts:AssumeRole"
          Resource = "*"
          Condition = {
            StringEquals = { "aws:ResourceAccount" = "111111111111" }
          }
        }
      ]
    }))
    error_message = "Client-hosted policy must allow only the partition's exact scanner role, with the hosting account always denied and no organization or ExternalId condition."
  }
}

run "vendor_hosted_adds_only_the_same_org_deny" {
  command = plan

  variables {
    aws_discovery_vendor_hosted = true
  }

  override_data {
    target = data.aws_iam_policy.discovery_boundary
    values = {
      policy = <<-JSON
        {"Version":"2012-10-17","Statement":[
          {"Sid":"ApiTaskDiscoveryCeiling","Effect":"Allow","Action":["sts:AssumeRole"],"Resource":["arn:aws-us-gov:iam::????????????:role/CNA-Assessment-Scanner"],"Condition":{"ArnEquals":{"aws:PrincipalArn":"arn:aws-us-gov:iam::111111111111:role/cna-dev-ugw1-ecs-api-task"}}},
          {"Effect":"Deny","Action":["sts:AssumeRole"],"Resource":["arn:aws-us-gov:iam::111111111111:role/*"]},
          {"Effect":"Deny","Action":["sts:AssumeRole"],"Resource":["*"],"Condition":{"StringEquals":{"aws:ResourceOrgID":"$${aws:PrincipalOrgID}"}}}
        ]}
      JSON
    }
  }

  assert {
    condition = (
      jsondecode(aws_iam_role_policy.ecs_api_task_discovery.policy).Statement[0].Resource == "arn:aws-us-gov:iam::????????????:role/CNA-Assessment-Scanner" &&
      jsondecode(aws_iam_role_policy.ecs_api_task_discovery.policy).Statement[2].Condition.StringEquals["aws:ResourceAccount"] == "111111111111"
    )
    error_message = "Vendor-hosted mode must retain the exact scanner scope and hosting-account deny."
  }

  assert {
    condition = try(jsondecode(aws_iam_role_policy.ecs_api_task_discovery.policy).Statement[3] == jsondecode(jsonencode({
      Sid      = "NeverAssumeIntoOwnOrganization"
      Effect   = "Deny"
      Action   = "sts:AssumeRole"
      Resource = "*"
      Condition = {
        StringEquals = { "aws:ResourceOrgID" = "$${aws:PrincipalOrgID}" }
      }
    })), false) && length(jsondecode(aws_iam_role_policy.ecs_api_task_discovery.policy).Statement) == 4
    error_message = "Vendor-hosted mode must add exactly one deny for resources in the role's own organization."
  }
}

run "legacy_boundary_blocks_api_rollout" {
  command = plan

  override_data {
    target = data.aws_iam_policy.discovery_boundary
    values = {
      policy = "{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"ec2:*\"],\"Resource\":[\"*\"]}]}"
    }
  }

  expect_failures = [aws_iam_role.ecs_api_task]
}

run "vendor_workload_rejects_client_hosted_boundary" {
  command = plan

  variables {
    aws_discovery_vendor_hosted = true
  }

  expect_failures = [aws_iam_role.ecs_api_task]
}

run "unexpected_wildcard_deny_blocks_api_rollout" {
  command = plan

  override_data {
    target = data.aws_iam_policy.discovery_boundary
    values = {
      policy = <<-JSON
        {"Version":"2012-10-17","Statement":[
          {"Sid":"ApiTaskDiscoveryCeiling","Effect":"Allow","Action":["sts:AssumeRole"],"Resource":["arn:aws-us-gov:iam::????????????:role/CNA-Assessment-Scanner"],"Condition":{"ArnEquals":{"aws:PrincipalArn":"arn:aws-us-gov:iam::111111111111:role/cna-dev-ugw1-ecs-api-task"}}},
          {"Effect":"Deny","Action":["sts:AssumeRole"],"Resource":["arn:aws-us-gov:iam::111111111111:role/*"]},
          {"Effect":"Deny","Action":"sts:*","Resource":"*"}
        ]}
      JSON
    }
  }

  expect_failures = [aws_iam_role.ecs_api_task]
}
