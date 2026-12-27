<#
.SYNOPSIS
Creates the AWS-side prerequisites the appliance's workflows need and records
them as GitHub secrets and variables (REVIEW.md R-001 – R-003, TODO.md T-112).

.DESCRIPTION
The AWS counterpart of the Azure appliance's Initialize-CnaGitHubSecrets.ps1,
scoped to what is AWS-specific. In the account the AWS CLI is signed in to it
ensures, idempotently:

  1. The GitHub OIDC identity provider (token.actions.githubusercontent.com).
  2. The environment's deploy role, <project>-<env>-<region_short>-github-deploy,
     with the SAME environment-scoped trust policy the identity module declares
     (dev environment for dev; protected hub environment for prod) and an INLINE
     bootstrap deploy-write policy that mirrors the module's managed policy so
     the first Terraform apply can run.
     Terraform ignores inline policies it does not declare, so the two never
     fight; once the module's managed policy is attached by that first apply,
     re-run with -RemoveBootstrapPolicy to drop the inline copy.
  3. The selected environment's isolated Terraform state backend: a
     repository-, account-, region- and environment-specific versioned,
     SSE-KMS, public-access-blocked S3 bucket and DynamoDB lock table.
  4. The GitHub side: the dev / prod / hub environments, an environment-scoped
     AWS_DEPLOY_ROLE_ARN secret, AWS_TARGET_ACCOUNT_ID environment variable,
     and environment-scoped TFSTATE_BUCKET, TFSTATE_LOCK_TABLE, AWS_REGION
     and AWS_REGION_SHORT variables (prod uses the protected hub environment).

The OIDC provider and the deploy role are ALSO declared by
infra/terraform/modules/identity. Creating them here first is what lets CI
authenticate at all; the import blocks in each workload root's imports.tf
hand them to Terraform inside the first 210 apply, so it adopts rather than
duplicates them.

Secrets policy: this script never reads, prints or stores a credential value.
Cloud access is the operator's `aws` CLI session; GitHub access is `gh`. The
cloud-agnostic secrets the README lists (Docker Hub, the Entra sign-in app,
the runtime secrets of R-008) are entered separately — they are not AWS-side.

.PARAMETER Repo
Required GitHub deployment repository in owner/name form.

.PARAMETER Environment
Which environment's deploy role and isolated state backend to create: dev or
prod. Run once per environment using credentials for that exact account.

.PARAMETER ExpectedAccountId
Exact 12-digit AWS account ID expected from the active AWS CLI identity.

.PARAMETER OtherEnvironmentAccountId
Required AWS account ID for the other environment. Dev and prod must use
distinct accounts; the value is registered as a repository variable.

.PARAMETER OtherEnvironmentLockTable
Required DynamoDB lock table for the other environment. Dev and prod must use
distinct lock tables; the value is registered as a repository variable.

.PARAMETER ProjectName
Terraform var.project_name; first segment of every resource name. Keep the default:
no workflow passes another project_name to Terraform, and the deploy role's
Project-tag Deny statements refuse to touch resources tagged with any other value.

.PARAMETER Region
AWS region for the state backend and the environment (Terraform var.region).

.PARAMETER RegionShort
Short region code used in resource names (Terraform var.region_short).

.PARAMETER TfstateBucket
S3 bucket for Terraform state. Globally unique; defaults to
<project>-<environment>-tfstate-<account-id>-<region_short>-<repository-hash>.

.PARAMETER TfstateLockTable
DynamoDB table for state locking. Defaults to the same project/environment/
account/region/repository-specific name as the state bucket.

.PARAMETER ReplaceTfstateBackend
AWS #52. Only with this switch may a re-run point an environment whose
TFSTATE_BUCKET or TFSTATE_LOCK_TABLE is already recorded at a different
bucket or table. Without it the script refuses before creating anything,
because the new backend starts EMPTY: the next 210 would plan every resource
as new while the existing state is left behind. Move the state first.

.PARAMETER Route53ZoneId
Optional (AWS #51). The Route 53 hosted zone the workload's route53_zone_id
names. Only when it is supplied do the inline bootstrap policy and the
permissions boundary carry route53:ChangeResourceRecordSets, and then only on
that zone and only for _*.<CustomDomainName> CNAMEs. Requires
-CustomDomainName. Re-run with it before enabling the zone path on an
environment whose boundary was created without it.

.PARAMETER CustomDomainName
The CloudFront custom domain (the CNA_CUSTOM_DOMAIN_NAME repository variable's value). Required with
-Route53ZoneId and ignored without it.

.PARAMETER VendorEcrRepository
Optional (AWS #174). The vendor ECR repository the VENDOR_ECR_REPOSITORY
repository variable names (<12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>).
Only when it is supplied does the inline bootstrap policy carry
ecr:GetAuthorizationToken and the five ECR read actions on that one repository,
so 210, 220 and 320 can verify the vendor copies before the first apply. The
Terraform copy follows the workload's vendor_image_repository. The boundary
already allows ecr:*. The repository's own policy must still allow this role.

.PARAMETER VendorHostedDiscovery
Deny the API task's keyless AWS discovery into the appliance organization.
Use only when the appliance is vendor-hosted in an organization separate
from the customer, and set aws_discovery_vendor_hosted in the workload too.

.PARAMETER AwsProfile
Named AWS CLI profile to use instead of the default credential chain.

.PARAMETER RemoveBootstrapPolicy
After the first successful Terraform apply has attached the module's managed
deploy-write policy: delete the inline bootstrap copy from the role and exit.

.PARAMETER SkipGitHub
Create the AWS resources only; do not touch GitHub secrets, variables or
environments.

.PARAMETER ReportDirectory
Where the JSON run report is written (gitignored). No credential value is
ever included.

.EXAMPLE
./scripts/Initialize-CnaAwsGitHubSecrets.ps1 -Repo <owner>/<deployment-repo> -Environment dev -ExpectedAccountId <dev-12-digit-account-id> -OtherEnvironmentAccountId <prod-12-digit-account-id> -OtherEnvironmentLockTable <prod-lock-table> -Region <aws-region> -RegionShort <region-short>

.EXAMPLE
./scripts/Initialize-CnaAwsGitHubSecrets.ps1 -Repo <owner>/<deployment-repo> -Environment prod -ExpectedAccountId <prod-12-digit-account-id> -OtherEnvironmentAccountId <dev-12-digit-account-id> -OtherEnvironmentLockTable <dev-lock-table> -Region <aws-region> -RegionShort <region-short> -AwsProfile client-prod -WhatIf

.EXAMPLE
# After the first 210 apply has attached the Terraform-managed deploy-write policy:
./scripts/Initialize-CnaAwsGitHubSecrets.ps1 -Repo <owner>/<deployment-repo> -Environment dev -ExpectedAccountId <12-digit-account-id> -Region <aws-region> -RegionShort <region-short> -RemoveBootstrapPolicy
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string]$Repo,

    [Parameter(Mandatory = $true)]
    [ValidateSet("dev", "prod")]
    [string]$Environment,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9]{12}$')]
    [string]$ExpectedAccountId,

    [string]$OtherEnvironmentAccountId = "",

    [string]$OtherEnvironmentLockTable = "",

    [string]$ProjectName = "cna",

    # Your AWS region. No default on purpose; pass the exact target region.
    # AWS Regions: https://docs.aws.amazon.com/global-infrastructure/latest/regions/aws-regions.html
    [Parameter(Mandatory = $true)]
    [string]$Region,

    # Short lowercase code for your region (e.g. use1 for us-east-1), used in
    # resource names. No default on purpose.
    [Parameter(Mandatory = $true)]
    [string]$RegionShort,

    [string]$TfstateBucket = "",

    [string]$TfstateLockTable = "",
    [switch]$ReplaceTfstateBackend,

    # Both optional (AWS #51): only with them does the role get the one scoped
    # Route 53 write; no defaults, because the customer owns the zone.
    [string]$Route53ZoneId = "",

    [string]$CustomDomainName = "",

    # Optional (AWS #174): the vendor ECR repository CI verifies images in.
    [string]$VendorEcrRepository = "",

    [switch]$VendorHostedDiscovery,

    [string]$AwsProfile = "",

    [switch]$RemoveBootstrapPolicy,

    [switch]$SkipGitHub,

    [string]$ReportDirectory = ".reports/bootstrap"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Step { param([string]$Message) Write-Host ""; Write-Host "==> $Message" -ForegroundColor Cyan }
function Write-Ok { param([string]$Message) Write-Host "    [OK] $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "    [!] $Message" -ForegroundColor Yellow }
function Write-Info { param([string]$Message) Write-Host "    [INFO] $Message" -ForegroundColor DarkCyan }

function Assert-Command {
    param([string]$Name)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Name CLI not found. Install it and rerun this script."
    }
}

# Every AWS CLI call goes through here so the profile/region are applied once
# and JSON output is parsed uniformly. $AllowFailure returns $null instead of
# throwing, for existence probes.
function Invoke-Aws {
    param(
        [string[]]$Arguments,
        [switch]$AllowFailure,
        [switch]$NoOutput
    )
    $args = @($Arguments) + @("--region", $Region, "--output", "json")
    if (-not [string]::IsNullOrWhiteSpace($AwsProfile)) { $args += @("--profile", $AwsProfile) }
    $raw = & aws @args 2>&1
    if ($LASTEXITCODE -ne 0) {
        if ($AllowFailure) { return $null }
        throw "aws $($Arguments -join ' ') failed: $raw"
    }
    if ($NoOutput -or [string]::IsNullOrWhiteSpace(($raw | Out-String))) { return $null }
    return (($raw | Out-String) | ConvertFrom-Json)
}

# Existence probe for calls that return no body (head-bucket): success or not.
function Test-AwsCall {
    param([string[]]$Arguments)
    $args = @($Arguments) + @("--region", $Region)
    if (-not [string]::IsNullOrWhiteSpace($AwsProfile)) { $args += @("--profile", $AwsProfile) }
    & aws @args 2>&1 | Out-Null
    return ($LASTEXITCODE -eq 0)
}

function Write-TempJson {
    param([object]$Document)
    $path = [System.IO.Path]::GetTempFileName()
    $Document | ConvertTo-Json -Depth 10 | Set-Content -Path $path -Encoding UTF8
    return $path
}

# IAM validates the OIDC provider's thumbprint list on create even though it
# no longer relies on it for GitHub's issuer (it trusts the public root CAs).
# Compute the real root-CA SHA-1 from a TLS handshake rather than pasting a
# stale or placeholder value.
function Get-GitHubOidcRootThumbprint {
    $hostName = "token.actions.githubusercontent.com"
    $script:__cnaChainRoot = $null
    $client = [System.Net.Sockets.TcpClient]::new($hostName, 443)
    try {
        $callback = [System.Net.Security.RemoteCertificateValidationCallback]{
            param($sender, $certificate, $chain, $errors)
            if ($chain -and $chain.ChainElements.Count -gt 0) {
                $script:__cnaChainRoot = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
            }
            return $true
        }
        $ssl = [System.Net.Security.SslStream]::new($client.GetStream(), $false, $callback)
        try {
            $ssl.AuthenticateAsClient($hostName)
        } finally {
            $ssl.Dispose()
        }
    } finally {
        $client.Dispose()
    }
    $chainRoot = $script:__cnaChainRoot
    if (-not $chainRoot) { throw "Could not read the TLS certificate chain for $hostName." }
    return $chainRoot.GetCertHashString().ToLowerInvariant()
}

function Invoke-Gh {
    param([string[]]$Arguments)
    $out = & gh @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "gh $($Arguments -join ' ') failed: $out" }
    return $out
}

function Get-RegisteredRepositoryVariable {
    param([string]$RepoName, [string]$VariableName)
    $query = ".variables[] | select(.name == `"$VariableName`") | .value"
    $values = @(Invoke-Gh -Arguments @(
        "api", "--paginate", "repos/$RepoName/actions/variables", "--jq", $query
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($values.Count -gt 1) { throw "Multiple repository variables named $VariableName were returned." }
    if ($values.Count -eq 0) { return "" }
    return [string]$values[0]
}

function Get-RegisteredEnvironmentVariable {
    param([string]$RepoName, [string]$EnvironmentName, [string]$VariableName)
    & gh api "repos/$RepoName/environments/$EnvironmentName" --jq .name 2>$null | Out-Null
    if ($LASTEXITCODE -ne 0) { return "" }
    $query = ".variables[] | select(.name == `"$VariableName`") | .value"
    $values = @(Invoke-Gh -Arguments @(
        "api", "--paginate", "repos/$RepoName/environments/$EnvironmentName/variables", "--jq", $query
    ) | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
    if ($values.Count -gt 1) { throw "Multiple $EnvironmentName environment variables named $VariableName were returned." }
    if ($values.Count -eq 0) { return "" }
    return [string]$values[0]
}

function Set-GitHubVariable {
    param([string]$RepoName, [string]$Name, [string]$Value, [string]$EnvironmentName = "")
    $target = if ($EnvironmentName) { "$RepoName environment $EnvironmentName variable $Name" } else { "$RepoName variable $Name" }
    if ($PSCmdlet.ShouldProcess($target, "set")) {
        $arguments = @("variable", "set", $Name, "--repo", $RepoName, "--body", $Value)
        if ($EnvironmentName) { $arguments += @("--env", $EnvironmentName) }
        Invoke-Gh -Arguments $arguments | Out-Null
    }
    Write-Ok "Variable $Name set ($(if ($EnvironmentName) { "environment $EnvironmentName" } else { 'repository' }))"
}

function Set-GitHubSecretValue {
    # Only ever used for the deploy role ARN, which is not a credential but is
    # stored as a secret because every workflow reads it as one.
    param([string]$RepoName, [string]$Name, [string]$Value, [string]$EnvironmentName = "")
    $target = if ($EnvironmentName) { "$RepoName environment $EnvironmentName secret $Name" } else { "$RepoName secret $Name" }
    if ($PSCmdlet.ShouldProcess($target, "set")) {
        if ($EnvironmentName) {
            $Value | gh secret set $Name --repo $RepoName --env $EnvironmentName | Out-Null
        } else {
            $Value | gh secret set $Name --repo $RepoName | Out-Null
        }
        if ($LASTEXITCODE -ne 0) { throw "gh secret set $Name failed." }
    }
    Write-Ok "Secret $Name set ($(if ($EnvironmentName) { "environment $EnvironmentName" } else { 'repository' }))"
}

function Confirm-GitHubEnvironment {
    param([string]$RepoName, [string]$Name)
    $existing = & gh api "repos/$RepoName/environments/$Name" --jq .name 2>$null
    if ($LASTEXITCODE -eq 0 -and -not [string]::IsNullOrWhiteSpace($existing)) {
        Write-Ok "Environment exists: $Name"
        return
    }
    if ($PSCmdlet.ShouldProcess("$RepoName environment $Name", "create")) {
        Invoke-Gh -Arguments @("api", "-X", "PUT", "repos/$RepoName/environments/$Name") | Out-Null
    }
    Write-Ok "Created environment: $Name"
}

# ─── Preflight ────────────────────────────────────────────────────────────────
Write-Step "Checking prerequisites"
Assert-Command aws
if (-not $SkipGitHub) { Assert-Command gh }

# Region is explicit. Normalize and validate before any AWS call or resource
# mutation, so a malformed target fails before the script can create anything.
#   region       : lowercase letters, digits, hyphens (e.g. us-east-1)
#   region_short : ^[a-z0-9]{2,8}$ (e.g. use1)  -- mirrors variables.tf
Write-Step "Choosing your AWS region"
$Region = $Region.Trim().ToLowerInvariant()
if ($Region -notmatch '^[a-z0-9]+(-[a-z0-9]+)+-[0-9]+$') {
    throw "-Region must be a valid AWS region identifier (for example, us-east-1)."
}
$RegionShort = $RegionShort.Trim().ToLowerInvariant()
if ($RegionShort -notmatch '^[a-z0-9]{2,8}$') {
    throw "-RegionShort must be 2-8 lowercase letters or digits, for example use1."
}
Write-Ok "Region: $Region (short code: $RegionShort)"

# Same shapes as the workflow preflights and the Terraform validations. Route 53
# compares record names in lower case, so the condition value is lowered here.
$Route53ZoneId = $Route53ZoneId.Trim()
$CustomDomainName = $CustomDomainName.Trim().ToLowerInvariant()
if ($Route53ZoneId) {
    if ($Route53ZoneId -cnotmatch '^[A-Z0-9]{1,32}$') {
        throw "-Route53ZoneId must be a bare hosted zone ID such as Z0123456789ABCDEFGHIJ, without the /hostedzone/ prefix."
    }
    if ($CustomDomainName -notmatch '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') {
        throw "-Route53ZoneId requires -CustomDomainName, a DNS hostname without a scheme, wildcard, port, path or trailing dot."
    }
    Write-Ok "Route 53 validation grant: zone $Route53ZoneId, records _*.$CustomDomainName"
}
# AWS #174: same shape as the Terraform vendor_image_repository validation.
$VendorEcrRepository = $VendorEcrRepository.Trim()
if ($VendorEcrRepository) {
    if ($VendorEcrRepository -cnotmatch '^([0-9]{12})\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com/([a-z0-9._/-]+)$') {
        throw "-VendorEcrRepository must be an ECR repository URL: <12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>."
    }
    $vendorEcrAccount = $Matches[1]
    $vendorEcrRegion = $Matches[2]
    $vendorEcrName = $Matches[3]
    Write-Ok "Vendor ECR read grant: $VendorEcrRepository"
}

$identity = Invoke-Aws -Arguments @("sts", "get-caller-identity")
$accountId = [string]$identity.Account
$partition = ([string]$identity.Arn).Split(":")[1]
Write-Ok "AWS account $accountId ($partition), region $Region, caller $($identity.Arn)"
if ($accountId -ne $ExpectedAccountId) {
    throw "Authenticated to AWS account $accountId, but -ExpectedAccountId is $ExpectedAccountId. No resources were changed."
}

if (-not $SkipGitHub) {
    if ([string]::IsNullOrWhiteSpace($Repo) -or $Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
        throw "-Repo must explicitly name the GitHub deployment repository in owner/name form."
    }
    Write-Ok "GitHub repository: $Repo"
} elseif ([string]::IsNullOrWhiteSpace($Repo)) {
    throw "-Repo owner/name is required with -SkipGitHub (it is the OIDC trust subject)."
}
if ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
    throw "-Repo must name the GitHub deployment repository in owner/name form."
}
$repoOwner, $repoName = $Repo.Split("/", 2)

$otherEnvironment = if ($Environment -eq "dev") { "prod" } else { "dev" }
if ($SkipGitHub) {
    if ($OtherEnvironmentAccountId -notmatch '^[0-9]{12}$' -or
        $OtherEnvironmentLockTable -notmatch '^[A-Za-z0-9_.-]{3,255}$') {
        throw "-SkipGitHub requires valid -OtherEnvironmentAccountId and -OtherEnvironmentLockTable values to enforce environment isolation."
    }
} else {
    if ([string]::IsNullOrWhiteSpace($OtherEnvironmentAccountId)) {
        $OtherEnvironmentAccountId = Get-RegisteredRepositoryVariable -RepoName $Repo -VariableName "CNA_AWS_TARGET_ACCOUNT_ID_$($otherEnvironment.ToUpperInvariant())"
    }
}
if ($OtherEnvironmentAccountId -notmatch '^[0-9]{12}$') {
    throw "Provide -OtherEnvironmentAccountId as the other environment's exact 12-digit AWS account ID before creating resources."
}
if ($accountId -eq $OtherEnvironmentAccountId) {
    throw "Dev and prod must use distinct AWS accounts. Refusing to configure $Environment in account $accountId."
}

$repoHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($Repo.ToLowerInvariant()))).Substring(0, 8).ToLowerInvariant()

$namePrefix = "$ProjectName-$Environment-$RegionShort"
$deployRoleName = "$namePrefix-github-deploy"
$bootstrapPolicyName = "$namePrefix-bootstrap-deploy-write"
$oidcProviderArn = "arn:${partition}:iam::${accountId}:oidc-provider/token.actions.githubusercontent.com"

# ─── Deploy-role IAM scoping (board AWS ARCH-10) ────────────────────────
# The InfraManagement statement below used to carry `iam:*` on Resource `*`
# with no condition, so this role could create a role, attach
# AdministratorAccess and assume it: account-wide self-elevation. It now
# carries an allow-list derived from the aws_iam_* resources this repository's
# Terraform actually declares, scoped to the one name family those resources
# use, plus a permissions boundary every role it creates must carry.
#
# Sources, read 2026-12-12:
#   AWS Service Authorization Reference, "Actions, resources, and condition keys
#   for AWS Identity and Access Management (IAM)" -
#   https://docs.aws.amazon.com/service-authorization/latest/reference/list_identityandaccessmanagement.html
#     iam:PermissionsBoundary (type ARN) is listed for CreateRole, DeleteRole,
#     UpdateRole, UpdateRoleDescription, UpdateAssumeRolePolicy,
#     AttachRolePolicy, DetachRolePolicy, PutRolePolicy, DeleteRolePolicy and
#     PutRolePermissionsBoundary. It is NOT listed for TagRole or UntagRole,
#     so the condition must not be placed on those two: an absent condition
#     key makes StringEquals false and the call is denied outright.
#     iam:AWSServiceName is listed for CreateServiceLinkedRole.
#   IAM User Guide, "IAM and AWS STS condition context keys" -
#   https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_iam-condition-keys.html
#     iam:PassedToService (type String, string operators): "This condition key
#     applies to only the PassRole action in a policy."
#   IAM User Guide, "Permissions boundaries for IAM entities" -
#   https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html
#     the delegation example uses StringEquals with iam:PermissionsBoundary and
#     pairs it with a Deny on editing the boundary policy itself and a Deny on
#     removing the boundary. Both are reproduced below.
#
# This set MUST stay identical to the IAM statements in
# infra/terraform/modules/identity/main.tf;
# scripts/ci/test_deploy_role_least_privilege.py fails the build on drift.
$boundaryPolicyName = "$namePrefix-deploy-boundary"
$boundaryPolicyArn = "arn:${partition}:iam::${accountId}:policy/${boundaryPolicyName}"
$apiTaskRoleArn = "arn:${partition}:iam::${accountId}:role/${namePrefix}-ecs-api-task"
$discoveryRoleArn = "arn:${partition}:iam::????????????:role/CNA-Assessment-Scanner"
$iamRoleFamilyArn = "arn:${partition}:iam::${accountId}:role/${namePrefix}-*"
$iamPolicyFamilyArn = "arn:${partition}:iam::${accountId}:policy/${namePrefix}-*"
$iamServiceLinkedRoles = "arn:${partition}:iam::${accountId}:role/aws-service-role/*"
# The deploy role's own ARN. It falls inside $iamRoleFamilyArn, so the role
# can reach itself; see DenyInlineSelfPolicy below for what that may mean.
$deployRoleArn = "arn:${partition}:iam::${accountId}:role/${deployRoleName}"

# The only services this stack hands a role to:
#   ecs-tasks.amazonaws.com       modules/identity  ecs_task_execution, ecs_task, ecs_api_task
#   monitoring.rds.amazonaws.com  modules/database  monitoring
#   vpc-flow-logs.amazonaws.com   environments/*/platform  flow
#   ecs.amazonaws.com             modules/compute   service_connect_tls
#
# ecs.amazonaws.com is the ECS SERVICE principal, not the task principal: it is
# what the Service Connect TLS infrastructure role trusts, and ECS assumes it to
# issue certificates from the private CA. AWS states the requirement and this
# exact condition shape in "Amazon ECS infrastructure IAM role", under
# "Permission to pass the infrastructure role to Amazon ECS" (read 2026-12-13):
# https://docs.aws.amazon.com/AmazonECS/latest/developerguide/infrastructure_IAM_role.html
# The Resource stays $iamRoleFamilyArn, so only this deployment's own
# ${namePrefix}-* roles can be passed to ECS. Unconditional in both
# environments: this script creates the same role in each.
$passRoleServices = @("ecs-tasks.amazonaws.com", "monitoring.rds.amazonaws.com", "vpc-flow-logs.amazonaws.com", "ecs.amazonaws.com")

$iamScopedStatements = @(
    [ordered]@{
        Sid      = "IamScopedRead"
        Effect   = "Allow"
        Action   = @(
            "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies",
            "iam:ListAttachedRolePolicies", "iam:ListRoleTags",
            "iam:ListInstanceProfilesForRole", "iam:GetPolicy", "iam:GetPolicyVersion",
            "iam:ListPolicyVersions", "iam:ListPolicyTags", "iam:ListEntitiesForPolicy",
            "iam:GetOpenIDConnectProvider", "iam:ListOpenIDConnectProviderTags"
        )
        Resource = @($iamRoleFamilyArn, $iamPolicyFamilyArn, $oidcProviderArn)
    },
    [ordered]@{
        # The only IAM actions AWS gives no resource-level ARN for. They
        # enumerate names and ARNs, return no policy document, and change nothing.
        Sid      = "IamAccountWideRead"
        Effect   = "Allow"
        Action   = @("iam:ListRoles", "iam:ListPolicies", "iam:ListOpenIDConnectProviders")
        Resource = @("*")
    },
    [ordered]@{
        # Every action here supports iam:PermissionsBoundary, so a role this
        # role creates or re-policies cannot exceed the boundary. This is what
        # closes the create-role / attach-AdministratorAccess / assume-it path.
        Sid       = "IamRoleLifecycleBounded"
        Effect    = "Allow"
        Action    = @(
            "iam:CreateRole", "iam:DeleteRole", "iam:UpdateRole",
            "iam:UpdateRoleDescription", "iam:UpdateAssumeRolePolicy",
            "iam:AttachRolePolicy", "iam:DetachRolePolicy", "iam:PutRolePolicy",
            "iam:DeleteRolePolicy", "iam:PutRolePermissionsBoundary"
        )
        Resource  = @($iamRoleFamilyArn)
        Condition = @{ StringEquals = @{ "iam:PermissionsBoundary" = $boundaryPolicyArn } }
    },
    [ordered]@{
        # TagRole and UntagRole do not support iam:PermissionsBoundary, so they
        # are separate and ARN-scoped only. Neither creates a role nor widens one.
        Sid      = "IamRoleTagging"
        Effect   = "Allow"
        Action   = @("iam:TagRole", "iam:UntagRole")
        Resource = @($iamRoleFamilyArn)
    },
    [ordered]@{
        # aws_iam_policy.deploy_write is a customer-managed policy Terraform
        # creates and versions.
        Sid      = "IamManagedPolicyLifecycle"
        Effect   = "Allow"
        Action   = @(
            "iam:CreatePolicy", "iam:DeletePolicy", "iam:CreatePolicyVersion",
            "iam:DeletePolicyVersion", "iam:SetDefaultPolicyVersion",
            "iam:TagPolicy", "iam:UntagPolicy"
        )
        Resource = @($iamPolicyFamilyArn)
    },
    [ordered]@{
        # aws_iam_openid_connect_provider.github. One fixed ARN: AWS permits
        # exactly one provider per issuer per account.
        Sid      = "IamGitHubOidcProvider"
        Effect   = "Allow"
        Action   = @(
            "iam:CreateOpenIDConnectProvider", "iam:DeleteOpenIDConnectProvider",
            "iam:UpdateOpenIDConnectProviderThumbprint",
            "iam:AddClientIDToOpenIDConnectProvider",
            "iam:RemoveClientIDFromOpenIDConnectProvider",
            "iam:TagOpenIDConnectProvider", "iam:UntagOpenIDConnectProvider"
        )
        Resource = @($oidcProviderArn)
    },
    [ordered]@{
        # Not declared in the Terraform: ECS, RDS, Elastic Load Balancing and
        # Application Auto Scaling each create their service-linked role on first
        # use, attributed to the calling principal. Without this the first apply
        # fails with AccessDenied on iam:CreateServiceLinkedRole. The
        # aws-service-role/ path is not an escalation route: AWS fixes those
        # roles' trust and policies.
        Sid       = "IamServiceLinkedRoles"
        Effect    = "Allow"
        Action    = @("iam:CreateServiceLinkedRole")
        Resource  = @($iamServiceLinkedRoles)
        Condition = @{
            StringEquals = @{
                "iam:AWSServiceName" = @(
                    "ecs.amazonaws.com", "rds.amazonaws.com",
                    "elasticloadbalancing.amazonaws.com",
                    "ecs.application-autoscaling.amazonaws.com"
                )
            }
        }
    },
    [ordered]@{
        Sid       = "IamPassRoleToStackServices"
        Effect    = "Allow"
        Action    = @("iam:PassRole")
        Resource  = @($iamRoleFamilyArn)
        Condition = @{ StringEquals = @{ "iam:PassedToService" = $passRoleServices } }
    },
    [ordered]@{
        # The boundary's ARN falls inside the policy family wildcard, so
        # without this the role could version its own ceiling away.
        Sid      = "DenyBoundaryPolicyEdit"
        Effect   = "Deny"
        Action   = @(
            "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:DeletePolicyVersion",
            "iam:SetDefaultPolicyVersion", "iam:TagPolicy", "iam:UntagPolicy"
        )
        Resource = @($boundaryPolicyArn)
    },
    [ordered]@{
        # Removing a boundary is the other way round the condition above.
        Sid      = "DenyBoundaryRemoval"
        Effect   = "Deny"
        Action   = @("iam:DeleteRolePermissionsBoundary")
        Resource = @("*")
    },
    [ordered]@{
        # The deploy role's own ARN is inside $iamRoleFamilyArn, so the role
        # can re-policy itself up to the boundary. Nothing in this stack puts
        # an inline policy on the deploy role - only the two managed policies
        # are attached - so denying the cheapest self-grant costs nothing.
        #
        # This narrows, it does not close: iam:AttachRolePolicy and
        # iam:CreatePolicyVersion over policy/<namePrefix>-* remain, because
        # Terraform needs them to manage deploy_write and deploy_iam. The
        # boundary is the role's real ceiling. See the residual-risk note in
        # README.
        Sid      = "DenyInlineSelfPolicy"
        Effect   = "Deny"
        Action   = @("iam:PutRolePolicy")
        Resource = @($deployRoleArn)
    },
    [ordered]@{
        # Nothing in this stack creates an IAM user, group, SAML provider or
        # account alias. Denying them removes the escalation paths that action
        # scoping alone would leave open.
        Sid      = "DenyIamUserGroupAndAccountWrite"
        Effect   = "Deny"
        Action   = @(
            "iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile",
            "iam:UpdateLoginProfile", "iam:AttachUserPolicy", "iam:PutUserPolicy",
            "iam:PutUserPermissionsBoundary", "iam:DeleteUserPermissionsBoundary",
            "iam:AddUserToGroup", "iam:CreateGroup", "iam:AttachGroupPolicy",
            "iam:PutGroupPolicy", "iam:CreateSAMLProvider", "iam:UpdateSAMLProvider",
            "iam:UpdateAccountPasswordPolicy", "iam:CreateAccountAlias"
        )
        Resource = @("*")
    }
)

# The only Route 53 write (AWS #51), spliced into the inline bootstrap policy
# and the boundary, and empty unless -Route53ZoneId is supplied: one hosted
# zone, CNAME records only, names of the form _<anything>.<CustomDomainName>
# (ACM's validation record). Must stay equivalent to the conditional
# Route53CertificateValidationRecords statement in
# infra/terraform/modules/identity/main.tf; the guard compares them.
$certificateValidationStatements = @(
    if ($Route53ZoneId) {
        [ordered]@{
            Sid       = "Route53CertificateValidationRecords"
            Effect    = "Allow"
            Action    = @("route53:ChangeResourceRecordSets")
            Resource  = @("arn:${partition}:route53:::hostedzone/${Route53ZoneId}")
            Condition = @{
                "ForAllValues:StringEquals" = @{ "route53:ChangeResourceRecordSetsRecordTypes" = @("CNAME") }
                "ForAllValues:StringLike"   = @{ "route53:ChangeResourceRecordSetsNormalizedRecordNames" = @("_*.$CustomDomainName") }
            }
        }
    }
)

# The deploy role's ECR read (AWS #174), spliced into the inline bootstrap
# policy only (the boundary already allows ecr:*), and empty unless
# -VendorEcrRepository is supplied. Must stay equivalent to the conditional
# VendorImageRegistryAuth / VendorImageRepositoryRead statements in
# infra/terraform/modules/identity/main.tf; the guard compares them.
$vendorImageReadStatements = @(
    if ($VendorEcrRepository) {
        $vendorImageRepositoryArn = "arn:${partition}:ecr:${vendorEcrRegion}:${vendorEcrAccount}:repository/${vendorEcrName}"
        [ordered]@{
            Sid      = "VendorImageRegistryAuth"
            Effect   = "Allow"
            Action   = @("ecr:GetAuthorizationToken")
            Resource = @("*")
        }
        [ordered]@{
            Sid      = "VendorImageRepositoryRead"
            Effect   = "Allow"
            Action   = @(
                "ecr:BatchCheckLayerAvailability", "ecr:BatchGetImage", "ecr:DescribeImages",
                "ecr:GetDownloadUrlForLayer", "ecr:ListImages"
            )
            Resource = @($vendorImageRepositoryArn)
        }
    }
)
# Resolved before the boundary, which names the state backend (AWS #200).
if ([string]::IsNullOrWhiteSpace($TfstateBucket)) {
    $TfstateBucket = "$ProjectName-$Environment-tfstate-$accountId-$RegionShort-$repoHash"
}
if ([string]::IsNullOrWhiteSpace($TfstateLockTable)) {
    $TfstateLockTable = "$ProjectName-$Environment-tfstate-$accountId-$RegionShort-$repoHash"
}
if ($TfstateBucket -notmatch '^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$') {
    throw "TfstateBucket must be a valid 3-63 character S3 bucket name; use an explicit customer-unique name if the generated default is unavailable."
}
# AWS #200: the application-bucket families carry s3:* in DeploymentBuckets
# (artifacts, logs) and a full version sweep in 330 (all three); a backend
# named inside one would inherit both. A backend whose name is a prefix of a
# family is refused too, so no name can sit on either side of the boundary.
foreach ($applicationBucketPrefix in @("$ProjectName-$Environment-$RegionShort-artifacts-", "$ProjectName-$Environment-$RegionShort-logs-", "$ProjectName-$Environment-$RegionShort-static-")) {
    if ($TfstateBucket.StartsWith($applicationBucketPrefix, [System.StringComparison]::Ordinal) -or $applicationBucketPrefix.StartsWith($TfstateBucket, [System.StringComparison]::Ordinal)) {
        throw "TfstateBucket must not start with, or be a prefix of, '$applicationBucketPrefix': that application-bucket family is swept by 330-teardown (and artifacts/logs grant the deploy role s3:*)."
    }
}
if ($TfstateLockTable -notmatch '^[A-Za-z0-9_.-]{3,255}$') {
    throw "TfstateLockTable must be a 3-255 character DynamoDB table name using letters, digits, '.', '_' or '-'."
}

# The ceiling every role in this stack is capped by. A role the deploy role
# creates gets permissions = its own policy INTERSECTED with this document, so
# attaching AdministratorAccess to a new role yields no more than this - and
# this document carries the same three Deny statements. Service prefixes are
# the union of what the deploy policy, the ECS task role, the ECS execution
# role (AmazonECSTaskExecutionRolePolicy reaches ECR), the RDS monitoring role
# and the VPC flow-logs role need; a prefix missing here becomes AccessDenied
# at deploy time, so it is deliberately generous. The control is the IAM half.
#
# The document sits close to IAM's 6144-character limit, so it carries no
# optional metadata: the ceiling statement has no Sid, and the spliced-in
# scoped statements lose theirs (Remove-StatementSid). A Sid changes nothing
# about what a statement allows or denies.
function Remove-StatementSid {
    param([object[]]$Statements)
    foreach ($statement in $Statements) {
        $copy = [ordered]@{}
        foreach ($key in $statement.Keys) {
            if ($key -ne "Sid") { $copy[$key] = $statement[$key] }
        }
        $copy
    }
}
$boundaryPolicyDocument = [ordered]@{
    Version   = "2012-10-17"
    Statement = @(
        [ordered]@{
            Effect   = "Allow"
            Action   = @(
                "ec2:*", "ecs:*", "ecr:*", "elasticloadbalancing:*", "rds:*",
                "secretsmanager:*", "cloudfront:*", "wafv2:*", "logs:*", "kms:*",
                "cloudwatch:*", "application-autoscaling:*", "servicediscovery:*",
                "bedrock:*", "sns:*", "xray:*", "tag:*", "s3:*", "dynamodb:*",
                # acm-pca is the one prefix here that is NOT a wildcard, and
                # that is deliberate. This ceiling caps two principals that
                # need acm-pca: the deploy role, which creates and manages the
                # CA, and the Service Connect TLS infrastructure role, whose
                # AWS managed policy
                # (AmazonECSInfrastructureRolePolicyForServiceConnectTransportLayerSecurity,
                # read 2026-12-13, v4,
                # https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonECSInfrastructureRolePolicyForServiceConnectTransportLayerSecurity.html)
                # needs GetCertificate, GetCertificateAuthorityCertificate,
                # DescribeCertificateAuthority and IssueCertificate. A role
                # capped by this boundary gets its policy INTERSECTED with
                # this document, so a prefix missing here is AccessDenied at
                # certificate-issue time, not at apply time. The list below is
                # the union of what those two need and nothing more.
                #
                # `acm-pca:*` would also hand every bounded role
                # CreatePermission and PutPolicy, which share a private CA
                # with another AWS account. A ceiling should not carry a
                # cross-account sharing power that no principal under it uses.
                "acm-pca:CreateCertificateAuthority",
                "acm-pca:DescribeCertificateAuthority",
                "acm-pca:UpdateCertificateAuthority",
                "acm-pca:DeleteCertificateAuthority",
                "acm-pca:GetCertificateAuthorityCsr",
                "acm-pca:GetCertificateAuthorityCertificate",
                "acm-pca:ImportCertificateAuthorityCertificate",
                "acm-pca:IssueCertificate",
                "acm-pca:GetCertificate",
                "acm-pca:RevokeCertificate",
                "acm-pca:ListTags",
                "acm-pca:TagCertificateAuthority",
                "acm-pca:UntagCertificateAuthority",
                # DNS Firewall (AWS #59) and the optional viewer certificate
                # (AWS #51): the deploy role's exact names, for the same reason
                # acm-pca is listed - `route53resolver:*` would carry the RAM
                # sharing actions into the ceiling.
                "route53resolver:*FirewallDomain*",
                "route53resolver:*FirewallRule",
                "route53resolver:*FirewallRules",
                "route53resolver:*FirewallRuleGroup",
                "route53resolver:*FirewallRuleGroupAssociation",
                "route53resolver:*FirewallConfig*",
                "route53resolver:*ResolverQueryLogConfig",
                "route53resolver:*ResolverQueryLogConfigAssociation",
                "route53resolver:*Tag*",
                "acm:RequestCertificate",
                "acm:DescribeCertificate",
                "acm:DeleteCertificate",
                "acm:ListTagsForCertificate",
                "acm:AddTagsToCertificate",
                "acm:RemoveTagsFromCertificate",
                "route53:GetHostedZone",
                "route53:GetChange",
                "route53:ListResourceRecordSets"
            )
            Resource = @("*")
        },
        [ordered]@{
            # The lasting BYO marker (AWS #245): exactly the three parameter
            # actions the deploy role's ByoApiMarker uses, on that one
            # parameter. A statement of its own, not the `*` list above: the
            # deploy role can re-version its own managed policies, so a
            # ceiling of `*` would let it reach every SSM parameter.
            Sid      = "ByoApiMarkerCeiling"
            Effect   = "Allow"
            Action   = @("ssm:GetParameter", "ssm:PutParameter", "ssm:DeleteParameter")
            Resource = @("arn:${partition}:ssm:${Region}:${accountId}:parameter/${namePrefix}/byo-api-active")
        },
        [ordered]@{
            # The boundary intersects the API role policy. Do not let the
            # deploy role or other bounded roles gain this permission.
            Sid       = "ApiTaskDiscoveryCeiling"
            Effect    = "Allow"
            Action    = @("sts:AssumeRole")
            Resource  = @($discoveryRoleArn)
            Condition = @{ ArnEquals = @{ "aws:PrincipalArn" = $apiTaskRoleArn } }
        },
        [ordered]@{
            Effect   = "Deny"
            Action   = @("sts:AssumeRole")
            Resource = @("arn:${partition}:iam::${accountId}:role/*")
        },
        [ordered]@{
            # AWS #200, mirroring Azure #162: no role under this ceiling can
            # purge the Terraform state - not by an action in its own policy,
            # and not by a policy the deploy role rewrites through
            # IamManagedPolicyLifecycle. Only the owner, who is not bounded,
            # can delete a state version or the bucket, add a lifecycle rule
            # that expires versions, or write a bucket policy (which could
            # hand version deletion to an unbounded principal). An explicit
            # Deny also beats any bucket-policy grant. The resources are the
            # exact bucket and its objects, so a bucket whose name merely
            # starts with the state bucket's is not caught. The lock table is
            # not listed: it holds no state, and 000 recreates it.
            Effect   = "Deny"
            Action   = @("s3:DeleteObjectVersion", "s3:DeleteBucket", "s3:PutLifecycleConfiguration", "s3:PutBucketPolicy", "s3:DeleteBucketPolicy")
            Resource = @("arn:${partition}:s3:::$TfstateBucket", "arn:${partition}:s3:::$TfstateBucket/*")
        }
        if ($VendorHostedDiscovery) {
            [ordered]@{
                Effect    = "Deny"
                Action    = @("sts:AssumeRole")
                Resource  = @("*")
                Condition = @{ StringEquals = @{ "aws:ResourceOrgID" = '${aws:PrincipalOrgID}' } }
            }
        }
    ) + @(Remove-StatementSid -Statements ($iamScopedStatements + $certificateValidationStatements))
}
$otherLockTableVariable = "CNA_TFSTATE_LOCK_TABLE_$($otherEnvironment.ToUpperInvariant())"
if (-not $SkipGitHub) {
    if ([string]::IsNullOrWhiteSpace($OtherEnvironmentLockTable)) {
        $OtherEnvironmentLockTable = Get-RegisteredRepositoryVariable -RepoName $Repo -VariableName $otherLockTableVariable
    }
}
if ($OtherEnvironmentLockTable -notmatch '^[A-Za-z0-9_.-]{3,255}$') {
    throw "Provide -OtherEnvironmentLockTable as the other environment's lock-table name before creating resources."
}
if ($TfstateLockTable -eq $OtherEnvironmentLockTable) {
    throw "Dev and prod must use distinct Terraform lock tables. Refusing to configure $Environment with shared table $TfstateLockTable."
}
# AWS #52: never silently point an environment at an empty backend. A re-run
# with another -TfstateBucket, or with inputs that change the generated
# default, would otherwise overwrite the recorded TFSTATE_* and orphan state.
if (-not $SkipGitHub) {
    $backendEnvironment = if ($Environment -eq "prod") { "hub" } else { "dev" }
    foreach ($backendPair in @(@("TFSTATE_BUCKET", $TfstateBucket), @("TFSTATE_LOCK_TABLE", $TfstateLockTable))) {
        $recorded = Get-RegisteredEnvironmentVariable -RepoName $Repo -EnvironmentName $backendEnvironment -VariableName $backendPair[0]
        if ($recorded -and $recorded -ne $backendPair[1]) {
            if (-not $ReplaceTfstateBackend) {
                throw "GitHub environment $backendEnvironment already records $($backendPair[0])=$recorded, but this run would set $($backendPair[1]). The new backend starts empty and the next 210 would plan every resource as new. Re-run with -$(if ($backendPair[0] -eq 'TFSTATE_BUCKET') { 'TfstateBucket' } else { 'TfstateLockTable' }) $recorded to keep it, or move the state first and pass -ReplaceTfstateBackend."
            }
            Write-Warn "Replacing $($backendPair[0]) $recorded with $($backendPair[1]) for $backendEnvironment (-ReplaceTfstateBackend); state under the old backend is not migrated."
        }
    }
}

# ─── -RemoveBootstrapPolicy: the post-first-apply cleanup, then exit ──────────
if ($RemoveBootstrapPolicy) {
    Write-Step "Removing the inline bootstrap policy from $deployRoleName"
    $attached = Invoke-Aws -Arguments @("iam", "list-attached-role-policies", "--role-name", $deployRoleName)
    $managedPresent = @($attached.AttachedPolicies | Where-Object { $_.PolicyName -eq "$namePrefix-deploy-write" }).Count -gt 0
    if (-not $managedPresent) {
        throw "The Terraform-managed policy $namePrefix-deploy-write is not attached to $deployRoleName yet. Run the first 210 apply before removing the bootstrap copy, or CI loses its write access."
    }
    if ($PSCmdlet.ShouldProcess($deployRoleName, "delete inline policy $bootstrapPolicyName")) {
        Invoke-Aws -Arguments @("iam", "delete-role-policy", "--role-name", $deployRoleName, "--policy-name", $bootstrapPolicyName) -NoOutput | Out-Null
    }
    Write-Ok "Inline bootstrap policy removed; $deployRoleName now carries only Terraform-managed permissions."
    return
}

if (($boundaryPolicyDocument | ConvertTo-Json -Depth 10 -Compress).Length -gt 6144) {
    throw "The generated permissions boundary exceeds the 6144-character IAM managed-policy limit. Check the environment name and any Route 53 arguments before retrying."
}

# ─── 1. GitHub OIDC identity provider ─────────────────────────────────────────
Write-Step "Ensuring GitHub OIDC identity provider"
$provider = Invoke-Aws -Arguments @("iam", "get-open-id-connect-provider", "--open-id-connect-provider-arn", $oidcProviderArn) -AllowFailure
if ($provider) {
    Write-Ok "Provider exists: $oidcProviderArn"
    if (-not ($provider.ClientIDList -contains "sts.amazonaws.com")) {
        if ($PSCmdlet.ShouldProcess($oidcProviderArn, "add client id sts.amazonaws.com")) {
            Invoke-Aws -Arguments @("iam", "add-client-id-to-open-id-connect-provider", "--open-id-connect-provider-arn", $oidcProviderArn, "--client-id", "sts.amazonaws.com") -NoOutput | Out-Null
        }
        Write-Ok "Added audience sts.amazonaws.com"
    }
} else {
    $thumbprint = Get-GitHubOidcRootThumbprint
    if ($PSCmdlet.ShouldProcess($oidcProviderArn, "create OIDC provider")) {
        Invoke-Aws -Arguments @(
            "iam", "create-open-id-connect-provider",
            "--url", "https://token.actions.githubusercontent.com",
            "--client-id-list", "sts.amazonaws.com",
            "--thumbprint-list", $thumbprint,
            "--tags", "Key=Name,Value=$namePrefix-github-oidc", "Key=Project,Value=$ProjectName"
        ) | Out-Null
    }
    Write-Ok "Created provider: $oidcProviderArn"
}

# ─── 1b. Permissions boundary (board AWS ARCH-10) ───────────────────────
# Created BEFORE the role, because the role's own IAM grant is conditioned on
# it and Terraform sets it on every role it creates. Replacement is idempotent
# in the way that matters: iam:create-policy FAILS when a policy of that name
# already exists, so an installed client re-running this script would silently
# keep an older, wider boundary. Instead the existing policy is re-versioned
# and the new version is made the default, which is what actually remediates.
Write-Step "Ensuring deploy-role permissions boundary $boundaryPolicyName"
$boundaryFile = Write-TempJson -Document $boundaryPolicyDocument
try {
    $existingBoundary = Invoke-Aws -Arguments @("iam", "get-policy", "--policy-arn", $boundaryPolicyArn) -AllowFailure
    if ($existingBoundary) {
        # IAM allows at most five versions per managed policy. Delete the oldest
        # non-default ones first so a re-run never fails on LimitExceeded.
        $versions = Invoke-Aws -Arguments @("iam", "list-policy-versions", "--policy-arn", $boundaryPolicyArn)
        $nonDefault = @($versions.Versions | Where-Object { -not $_.IsDefaultVersion } | Sort-Object CreateDate)
        while ($nonDefault.Count -ge 4) {
            $oldest = $nonDefault[0]
            if ($PSCmdlet.ShouldProcess($boundaryPolicyArn, "delete policy version $($oldest.VersionId)")) {
                Invoke-Aws -Arguments @("iam", "delete-policy-version", "--policy-arn", $boundaryPolicyArn, "--version-id", $oldest.VersionId) -NoOutput | Out-Null
            }
            $nonDefault = @($nonDefault | Select-Object -Skip 1)
        }
        if ($PSCmdlet.ShouldProcess($boundaryPolicyArn, "replace boundary with a new default version")) {
            Invoke-Aws -Arguments @("iam", "create-policy-version", "--policy-arn", $boundaryPolicyArn, "--policy-document", "file://$boundaryFile", "--set-as-default") -NoOutput | Out-Null
        }
        Write-Ok "Boundary replaced (new default version): $boundaryPolicyArn"
    } else {
        if ($PSCmdlet.ShouldProcess($boundaryPolicyArn, "create permissions boundary policy")) {
            Invoke-Aws -Arguments @(
                "iam", "create-policy",
                "--policy-name", $boundaryPolicyName,
                "--policy-document", "file://$boundaryFile",
                "--description", "Permissions boundary every IAM role in the CNA $Environment stack must carry (board AWS ARCH-10).",
                "--tags", "Key=Name,Value=$boundaryPolicyName", "Key=Project,Value=$ProjectName", "Key=Environment,Value=$Environment"
            ) -NoOutput | Out-Null
        }
        Write-Ok "Created boundary: $boundaryPolicyArn"
    }
} finally {
    Remove-Item -Path $boundaryFile -Force -ErrorAction SilentlyContinue
}

# ─── 2. Deploy role — trust policy identical to modules/identity ──────────────
Write-Step "Ensuring deploy role $deployRoleName"
$trustPolicy = [ordered]@{
    Version   = "2012-10-17"
    Statement = @(
        [ordered]@{
            Sid       = "GitHubOidc"
            Effect    = "Allow"
            Principal = @{ Federated = $oidcProviderArn }
            Action    = "sts:AssumeRoleWithWebIdentity"
            Condition = [ordered]@{
                StringEquals = @{
                    "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
                    "token.actions.githubusercontent.com:sub" = $(if ($Environment -eq "prod") {
                        "repo:${repoOwner}/${repoName}:environment:hub"
                    } else {
                        "repo:${repoOwner}/${repoName}:environment:dev"
                    })
                }
            }
        }
    )
}
$trustFile = Write-TempJson -Document $trustPolicy
try {
    $role = Invoke-Aws -Arguments @("iam", "get-role", "--role-name", $deployRoleName) -AllowFailure
    if ($role) {
        if ($PSCmdlet.ShouldProcess($deployRoleName, "update trust policy")) {
            Invoke-Aws -Arguments @("iam", "update-assume-role-policy", "--role-name", $deployRoleName, "--policy-document", "file://$trustFile") -NoOutput | Out-Null
        }
        # Re-attach on every run: a client installed before AWS ARCH-10 has no
        # boundary, and put-role-permissions-boundary is idempotent.
        if ($PSCmdlet.ShouldProcess($deployRoleName, "attach permissions boundary $boundaryPolicyName")) {
            Invoke-Aws -Arguments @("iam", "put-role-permissions-boundary", "--role-name", $deployRoleName, "--permissions-boundary", $boundaryPolicyArn) -NoOutput | Out-Null
        }
        Write-Ok "Role exists; trust policy refreshed and permissions boundary re-attached"
    } else {
        if ($PSCmdlet.ShouldProcess($deployRoleName, "create role")) {
            $role = Invoke-Aws -Arguments @(
                "iam", "create-role",
                "--role-name", $deployRoleName,
                "--assume-role-policy-document", "file://$trustFile",
                "--permissions-boundary", $boundaryPolicyArn,
                "--description", "GitHub Actions OIDC deploy role for $Repo ($Environment)",
                "--tags", "Key=Name,Value=$deployRoleName", "Key=Project,Value=$ProjectName", "Key=Environment,Value=$Environment"
            )
        }
        Write-Ok "Created role"
    }
} finally {
    Remove-Item -Path $trustFile -Force -ErrorAction SilentlyContinue
}
$stateLockKeys = @(
    "${TfstateBucket}/${Environment}/platform.tfstate",
    "${TfstateBucket}/${Environment}/platform.tfstate-md5",
    "${TfstateBucket}/${Environment}/workload.tfstate",
    "${TfstateBucket}/${Environment}/workload.tfstate-md5"
)

# Inline bootstrap copy of the module's deploy-write policy. Same three
# statements, plus the services the stack also creates that the module's
# policy does not yet name (Bedrock, SNS, X-Ray) so the FIRST apply can
# succeed; TODO.md T-111 tracks tightening both to concrete ARNs once the
# account is live.
$bootstrapPolicy = [ordered]@{
    Version   = "2012-10-17"
    Statement = @(
        [ordered]@{
            Sid       = "ECSCreateTagged"
            Effect    = "Allow"
            Action    = @("ecs:CreateCluster", "ecs:CreateService", "ecs:RegisterTaskDefinition", "ecs:RunTask", "ecs:TagResource")
            Resource  = @("*")
            Condition = @{ StringEquals = @{ "aws:RequestTag/Project" = $ProjectName } }
        },
        [ordered]@{
            Sid      = "ECSRead"
            Effect   = "Allow"
            Action   = @("ecs:Describe*", "ecs:List*", "ecs:DeregisterTaskDefinition")
            Resource = @("*")
        },
        [ordered]@{
            Sid       = "ECSTagScoped"
            Effect    = "Allow"
            Action    = @("ecs:*")
            Resource  = @("*")
            Condition = @{ StringEquals = @{ "aws:ResourceTag/Project" = $ProjectName } }
        },
        [ordered]@{
            Sid      = "InfraManagement"
            Effect   = "Allow"
            # `iam:*` was here. It is now the twelve scoped IAM statements in
            # $iamScopedStatements, spliced in below (board AWS ARCH-10).
            #
            # The thirteen servicediscovery actions were MISSING here while the
            # Terraform copy had twelve of them (board AWS ARCH-11, issue #129).
            # On a fresh account this inline policy is the role's only grant
            # until the first 210 apply attaches the managed one, so the apply
            # died with AccessDenied on the Cloud Map namespace that
            # modules/compute/main.tf's aws_service_discovery_http_namespace
            # creates. Action names read verbatim from the AWS Service
            # Authorization Reference for AWS Cloud Map, 2026-12-12:
            # https://docs.aws.amazon.com/service-authorization/latest/reference/list_awscloudmap.html
            #
            # This list MUST stay byte-for-byte equivalent to the
            # InfraManagement statement in
            # infra/terraform/modules/identity/main.tf;
            # scripts/ci/test_deploy_role_least_privilege.py now compares the
            # WHOLE document, not only the IAM statements, and fails on drift.
            Action   = @(
                "ec2:*", "elasticloadbalancing:*", "rds:*", "secretsmanager:*",
                "cloudfront:*", "wafv2:*", "logs:*", "kms:*", "cloudwatch:*",
                "application-autoscaling:*",
                "servicediscovery:CreateHttpNamespace", "servicediscovery:GetNamespace",
                "servicediscovery:DeleteNamespace", "servicediscovery:ListNamespaces",
                "servicediscovery:GetOperation", "servicediscovery:CreateService",
                "servicediscovery:GetService", "servicediscovery:UpdateService",
                "servicediscovery:DeleteService", "servicediscovery:ListServices",
                "servicediscovery:TagResource", "servicediscovery:UntagResource",
                "servicediscovery:ListTagsForResource",
                # AWS Private CA, for Service Connect TLS (AWS ARCH-06, #75).
                # An ACTION allow-list, deliberately not `acm-pca:*`: the
                # omitted CreatePermission / PutPolicy / DeletePolicy /
                # DeletePermission are "Permissions management" actions that
                # can share a CA cross-account, and nothing here needs them.
                # Each action below is required by a resource in
                # infra/terraform/modules/compute/service_connect_tls.tf; the
                # per-resource derivation and the AWS Service Authorization
                # Reference URL are in the InfraManagement statement of
                # infra/terraform/modules/identity/main.tf, which this list
                # must stay byte-for-byte equivalent to.
                "acm-pca:CreateCertificateAuthority",
                "acm-pca:DescribeCertificateAuthority",
                "acm-pca:UpdateCertificateAuthority",
                "acm-pca:DeleteCertificateAuthority",
                "acm-pca:GetCertificateAuthorityCsr",
                "acm-pca:GetCertificateAuthorityCertificate",
                "acm-pca:ImportCertificateAuthorityCertificate",
                "acm-pca:IssueCertificate",
                "acm-pca:GetCertificate",
                "acm-pca:RevokeCertificate",
                "acm-pca:ListTags",
                "acm-pca:TagCertificateAuthority",
                "acm-pca:UntagCertificateAuthority",
                # Route 53 Resolver DNS Firewall + query log (AWS #59) and the
                # ACM / Route 53 reads for the optional CloudFront certificate
                # (AWS #51). Action allow-lists, not service wildcards; the
                # per-resource derivation is in the InfraManagement statement of
                # infra/terraform/modules/identity/main.tf, which this list must
                # stay equivalent to.
                "route53resolver:*FirewallDomain*",
                "route53resolver:*FirewallRule",
                "route53resolver:*FirewallRules",
                "route53resolver:*FirewallRuleGroup",
                "route53resolver:*FirewallRuleGroupAssociation",
                "route53resolver:*FirewallConfig*",
                "route53resolver:*ResolverQueryLogConfig",
                "route53resolver:*ResolverQueryLogConfigAssociation",
                "route53resolver:*Tag*",
                "acm:RequestCertificate",
                "acm:DescribeCertificate",
                "acm:DeleteCertificate",
                "acm:ListTagsForCertificate",
                "acm:AddTagsToCertificate",
                "acm:RemoveTagsFromCertificate",
                "route53:GetHostedZone",
                "route53:GetChange",
                "route53:ListResourceRecordSets",
                "bedrock:*", "sns:*", "xray:*", "tag:GetResources"
            )
            Resource = @("*")
        },
        [ordered]@{
            Sid      = "DeploymentBuckets"
            Effect   = "Allow"
            Action   = @("s3:*")
            Resource = @(
                "arn:${partition}:s3:::${ProjectName}-${Environment}-${RegionShort}-artifacts-*",
                "arn:${partition}:s3:::${ProjectName}-${Environment}-${RegionShort}-artifacts-*/*",
                # No -static-*: the static-site bucket was removed with the unused
                # CloudFront origin access control (board AWS ARCH-04). This list must
                # stay identical to local.* in infra/terraform/modules/identity/locals.tf.
                "arn:${partition}:s3:::${ProjectName}-${Environment}-${RegionShort}-logs-*",
                "arn:${partition}:s3:::${ProjectName}-${Environment}-${RegionShort}-logs-*/*"
            )
        },
        [ordered]@{
            Sid      = "StateBucketAdministration"
            Effect   = "Allow"
            Action   = @("s3:CreateBucket", "s3:GetBucketLocation", "s3:GetBucketVersioning", "s3:GetLifecycleConfiguration", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration", "s3:PutPublicAccessBlock")
            Resource = @("arn:${partition}:s3:::${TfstateBucket}")
        },
        [ordered]@{
            Sid      = "ListEnvironmentState"
            Effect   = "Allow"
            Action   = @("s3:ListBucket", "s3:ListBucketVersions")
            # The bucket is isolated per client/environment; no prefix
            # condition so backend HeadBucket probes are not denied.
            Resource = @("arn:${partition}:s3:::${TfstateBucket}")
        },
        [ordered]@{
            # No s3:DeleteObjectVersion (AWS #200): the same narrowing as the
            # module's deploy_write. Earlier state versions stay recoverable.
            Sid      = "ReadWriteEnvironmentState"
            Effect   = "Allow"
            Action   = @("s3:GetObject", "s3:GetObjectVersion", "s3:PutObject", "s3:DeleteObject")
            Resource = @("arn:${partition}:s3:::${TfstateBucket}/${Environment}/*")
        },
        [ordered]@{
            Sid      = "LockTableAdministration"
            Effect   = "Allow"
            Action   = @("dynamodb:DescribeTable", "dynamodb:CreateTable", "dynamodb:TagResource")
            Resource = @("arn:${partition}:dynamodb:${Region}:${accountId}:table/${TfstateLockTable}")
        },
        [ordered]@{
            Sid      = "EnvironmentStateLockItems"
            Effect   = "Allow"
            Action   = @("dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem")
            Resource = @("arn:${partition}:dynamodb:${Region}:${accountId}:table/${TfstateLockTable}")
            Condition = @{
                "ForAllValues:StringEquals" = @{ "dynamodb:LeadingKeys" = $stateLockKeys }
                # ForAllValues alone also matches when the context key is absent.
                Null = @{ "dynamodb:LeadingKeys" = "false" }
            }
        },
        [ordered]@{
            # AWS #245: the lasting BYO marker the byo-api exit guard writes
            # before any byo-api apply, reads on a saas request and removes
            # after a confirmed exit. Outside Terraform, so only this one parameter.
            Sid      = "ByoApiMarker"
            Effect   = "Allow"
            Action   = @("ssm:GetParameter", "ssm:PutParameter", "ssm:DeleteParameter")
            Resource = @("arn:${partition}:ssm:${Region}:${accountId}:parameter/${namePrefix}/byo-api-active")
        },
        [ordered]@{
            # The same two Deny statements as the module's deploy_iam (review
            # F-04, F-11). Kept out of $iamScopedStatements so the boundary
            # stays under its size limit: a Deny in any of the role's policies
            # applies to the role, the boundary need not repeat it. The first
            # refuses calls on existing resources not tagged with this project
            # (an absent tag is refused too).
            Sid       = "DenyUnownedDnsFirewallAndCertificateChanges"
            Effect    = "Deny"
            Action    = @(
                "route53resolver:DeleteFirewallDomainList",
                "route53resolver:DeleteFirewallRule",
                "route53resolver:DeleteFirewallRuleGroup",
                "route53resolver:DisassociateFirewallRuleGroup",
                "route53resolver:DeleteResolverQueryLogConfig",
                "route53resolver:DisassociateResolverQueryLogConfig",
                "route53resolver:UpdateFirewallDomains",
                "route53resolver:ImportFirewallDomains",
                "route53resolver:UpdateFirewallRule",
                "route53resolver:CreateFirewallRule",
                "route53resolver:UpdateFirewallRuleGroupAssociation",
                "route53resolver:AssociateResolverQueryLogConfig",
                "route53resolver:UntagResource",
                "acm:DeleteCertificate",
                "acm:RemoveTagsFromCertificate"
            )
            Resource  = @("*")
            Condition = @{ StringNotEquals = @{ "aws:ResourceTag/Project" = $ProjectName } }
        },
        [ordered]@{
            # The creates authorize TagResource/AddTagsToCertificate against an
            # untagged resource, so this one refuses only a resource that
            # already carries a different Project tag.
            Sid       = "DenyRetaggingOtherProjectsResources"
            Effect    = "Deny"
            Action    = @(
                "route53resolver:TagResource",
                "acm:AddTagsToCertificate"
            )
            Resource  = @("*")
            Condition = @{
                Null            = @{ "aws:ResourceTag/Project" = "false" }
                StringNotEquals = @{ "aws:ResourceTag/Project" = $ProjectName }
            }
        }
        # A separate statement inside @(): an empty array adds nothing.
        $vendorImageReadStatements
    ) + $iamScopedStatements + $certificateValidationStatements
}
$policyFile = Write-TempJson -Document $bootstrapPolicy
try {
    if ($PSCmdlet.ShouldProcess($deployRoleName, "put inline policy $bootstrapPolicyName")) {
        Invoke-Aws -Arguments @("iam", "put-role-policy", "--role-name", $deployRoleName, "--policy-name", $bootstrapPolicyName, "--policy-document", "file://$policyFile") -NoOutput | Out-Null
    }
    Write-Ok "Inline bootstrap deploy-write policy in place ($bootstrapPolicyName)"
} finally {
    Remove-Item -Path $policyFile -Force -ErrorAction SilentlyContinue
}

# ─── 3. Terraform state backend ───────────────────────────────────────────────
Write-Step "Ensuring Terraform state backend"
if (Test-AwsCall -Arguments @("s3api", "head-bucket", "--bucket", $TfstateBucket)) {
    Write-Ok "S3 bucket exists: $TfstateBucket"
} else {
    if ($PSCmdlet.ShouldProcess($TfstateBucket, "create state bucket")) {
        $createArgs = @("s3api", "create-bucket", "--bucket", $TfstateBucket, "--object-ownership", "BucketOwnerEnforced")
        # us-east-1 rejects an explicit LocationConstraint; every other region requires one.
        if ($Region -ne "us-east-1") {
            $createArgs += @("--create-bucket-configuration", "LocationConstraint=$Region")
        }
        Invoke-Aws -Arguments $createArgs | Out-Null
    }
    Write-Ok "Created S3 bucket: $TfstateBucket"
}
if ($PSCmdlet.ShouldProcess($TfstateBucket, "enforce versioning, SSE-KMS, public access block")) {
    Invoke-Aws -Arguments @("s3api", "put-bucket-versioning", "--bucket", $TfstateBucket, "--versioning-configuration", "Status=Enabled") -NoOutput | Out-Null
    $encryption = @{ Rules = @(@{ ApplyServerSideEncryptionByDefault = @{ SSEAlgorithm = "aws:kms" }; BucketKeyEnabled = $true }) }
    $encFile = Write-TempJson -Document $encryption
    try {
        Invoke-Aws -Arguments @("s3api", "put-bucket-encryption", "--bucket", $TfstateBucket, "--server-side-encryption-configuration", "file://$encFile") -NoOutput | Out-Null
    } finally {
        Remove-Item -Path $encFile -Force -ErrorAction SilentlyContinue
    }
    Invoke-Aws -Arguments @("s3api", "put-public-access-block", "--bucket", $TfstateBucket, "--public-access-block-configuration", "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true") -NoOutput | Out-Null
}
Write-Ok "Bucket hardening applied (versioning, SSE-KMS with bucket key, public access blocked)"

$table = Invoke-Aws -Arguments @("dynamodb", "describe-table", "--table-name", $TfstateLockTable) -AllowFailure
if ($table) {
    Write-Ok "DynamoDB lock table exists: $TfstateLockTable"
} else {
    if ($PSCmdlet.ShouldProcess($TfstateLockTable, "create lock table")) {
        Invoke-Aws -Arguments @(
            "dynamodb", "create-table",
            "--table-name", $TfstateLockTable,
            "--attribute-definitions", "AttributeName=LockID,AttributeType=S",
            "--key-schema", "AttributeName=LockID,KeyType=HASH",
            "--billing-mode", "PAY_PER_REQUEST",
            "--sse-specification", "Enabled=true,SSEType=KMS",
            "--tags", "Key=Project,Value=$ProjectName"
        ) | Out-Null
        Invoke-Aws -Arguments @("dynamodb", "wait", "table-exists", "--table-name", $TfstateLockTable) -NoOutput | Out-Null
    }
    Write-Ok "Created DynamoDB lock table: $TfstateLockTable"
}

# ─── 4. GitHub secrets, variables, environments ───────────────────────────────
if (-not $SkipGitHub) {
    Write-Step "Recording the backend and deploy role in GitHub ($Repo)"
    foreach ($envName in @("dev", "prod", "hub")) { Confirm-GitHubEnvironment -RepoName $Repo -Name $envName }

    # All production AWS jobs use hub so its required-reviewer rule protects
    # plan, apply, teardown and drift access. Never create a repository fallback.
    $roleEnvironment = if ($Environment -eq "prod") { "hub" } else { "dev" }
    Set-GitHubSecretValue -RepoName $Repo -Name "AWS_DEPLOY_ROLE_ARN" -Value $deployRoleArn -EnvironmentName $roleEnvironment
    Set-GitHubVariable -RepoName $Repo -Name "AWS_TARGET_ACCOUNT_ID" -Value $accountId -EnvironmentName $roleEnvironment
    Set-GitHubVariable -RepoName $Repo -Name "CNA_AWS_TARGET_ACCOUNT_ID_$($Environment.ToUpperInvariant())" -Value $accountId
    Set-GitHubVariable -RepoName $Repo -Name "CNA_AWS_TARGET_ACCOUNT_ID_$($otherEnvironment.ToUpperInvariant())" -Value $OtherEnvironmentAccountId
    Set-GitHubVariable -RepoName $Repo -Name "TFSTATE_BUCKET" -Value $TfstateBucket -EnvironmentName $roleEnvironment
    Set-GitHubVariable -RepoName $Repo -Name "TFSTATE_LOCK_TABLE" -Value $TfstateLockTable -EnvironmentName $roleEnvironment
    Set-GitHubVariable -RepoName $Repo -Name "CNA_TFSTATE_LOCK_TABLE_$($Environment.ToUpperInvariant())" -Value $TfstateLockTable
    Set-GitHubVariable -RepoName $Repo -Name $otherLockTableVariable -Value $OtherEnvironmentLockTable
    Set-GitHubVariable -RepoName $Repo -Name "AWS_REGION" -Value $Region -EnvironmentName $roleEnvironment
    Set-GitHubVariable -RepoName $Repo -Name "AWS_REGION_SHORT" -Value $RegionShort -EnvironmentName $roleEnvironment
    Write-Warn "Configure required reviewers and deployment-branch restrictions on the GitHub hub environment manually before any production workflow."
}

# ─── Hand-off ─────────────────────────────────────────────────────────────────
Write-Step "Next steps"
Write-Host ""
Write-Host "  The identity module declares the OIDC provider and the deploy role. The" -ForegroundColor White
Write-Host "  $Environment workload root's imports.tf adopts both inside the first 210 apply," -ForegroundColor White
Write-Host "  so no local terraform import is needed:" -ForegroundColor White
Write-Host "    $oidcProviderArn"
Write-Host "    $deployRoleName"
Write-Host "  Configure required reviewers on the GitHub hub environment, then run 000, 100" -ForegroundColor White
Write-Host "  and 210 as README 'First deploy of an environment' lists." -ForegroundColor White
Write-Host ""
Write-Host "  After that apply has attached $namePrefix-deploy-write, re-run this script with" -ForegroundColor White
Write-Host "  -RemoveBootstrapPolicy to drop the inline bootstrap copy." -ForegroundColor White

New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
$reportPath = Join-Path $ReportDirectory "$((Get-Date).ToString('yyyyMMdd-HHmmss'))-aws-$Environment.json"
[ordered]@{
    generated_at        = (Get-Date).ToUniversalTime().ToString("o")
    repository          = $Repo
    environment         = $Environment
    account_id          = $accountId
    partition           = $partition
    region              = $Region
    region_short        = $RegionShort
    oidc_provider_arn   = $oidcProviderArn
    deploy_role_arn     = $deployRoleArn
    bootstrap_policy    = $bootstrapPolicyName
    tfstate_bucket      = $TfstateBucket
    tfstate_lock_table  = $TfstateLockTable
    github_updated      = (-not $SkipGitHub)
} | ConvertTo-Json | Set-Content -Path $reportPath -Encoding UTF8
Write-Ok "Report written: $reportPath (no credential values)"
