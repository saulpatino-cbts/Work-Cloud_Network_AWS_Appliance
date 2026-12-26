<#
.SYNOPSIS
Read-only, fail-closed preflight a customer runs before
Initialize-CnaAwsGitHubSecrets.ps1 (board AWS R-001, R-002, R-003, R-008).

.DESCRIPTION
Checks, without changing anything in AWS, GitHub or this checkout, that a
fresh clone is ready for the bootstrap and the first 210 deploy:

  1. Every required input was supplied and is well formed.
  2. Tools: PowerShell 7+, AWS CLI v2, GitHub CLI, and the exact Terraform
     version pinned in .github/actions/setup-terraform/action.yml (needed for
     the local terraform fmt/validate gates; CI installs the same pin).
  3. AWS: the active identity is the expected account for -Environment, dev and
     prod are distinct accounts, the Region is enabled for the account, and the
     ALB certificate variable names an issued ACM certificate there.
  4. GitHub: gh is signed in with admin rights on -Repo, the dev and hub
     environments exist, hub has a required-reviewers rule, and every secret and
     variable the customer enters by hand exists (names only; no secret value is
     read, and none can be: GitHub never returns one).

Every failed check is collected and printed; the script exits 1 when any
check failed and 0 only when all passed. It prints the exact bootstrap
commands, including the other environment's default lock-table name that the
first bootstrap run needs.

Read-only by construction: AWS calls go through Invoke-ReadOnlyAws, which
refuses any operation outside a fixed allow-list of describe/get calls, and
GitHub calls are GET requests or list commands. It writes no file.
PreflightIsReadOnlyTests in scripts/ci/test_clone_path_readiness.py fails the
build if a write verb appears.

.PARAMETER Repo
GitHub deployment repository in owner/name form (the customer's clone).

.PARAMETER Environment
Which account the active AWS credentials belong to: dev or prod. Run the
preflight once per environment, with that environment's AWS profile.

.PARAMETER DevAccountId
12-digit AWS account ID for dev.

.PARAMETER ProdAccountId
12-digit AWS account ID for prod. Must differ from DevAccountId.

.PARAMETER Region
AWS Region for the environment, for example the one your organization uses.

.PARAMETER RegionShort
2-8 lowercase letters or digits used in resource names (Terraform var.region_short).

.PARAMETER ProjectName
Terraform var.project_name; the first segment of every resource name. Only the
default "cna" is supported: 210-deploy.yml does not pass project_name to
Terraform, so the workload root's imports.tf would look for cna-... names and
the first apply would fail. Any other value fails this preflight.

.PARAMETER AiMode
saas (default) or byo-api. saas requires CNA_BEDROCK_MODEL_ID.

.PARAMETER AwsProfile
Named AWS CLI profile for -Environment's account.

.PARAMETER SkipGitHub
Skip the GitHub checks (for example when only the AWS side is being prepared).
This also skips the ACM check of CNA_ALB_CERTIFICATE_ARN, because the
certificate ARN is read from the GitHub variable; run without -SkipGitHub
before the first 210 to have the certificate checked.

.EXAMPLE
./scripts/Test-CnaAwsClonePreflight.ps1 -Repo <owner>/<deployment-repo> -Environment dev -DevAccountId <dev-12-digit-account-id> -ProdAccountId <prod-12-digit-account-id> -Region <aws-region> -RegionShort <region-short> -AwsProfile <dev-profile>
#>
[CmdletBinding()]
param(
    [string]$Repo = "",

    [string]$Environment = "",

    [string]$DevAccountId = "",

    [string]$ProdAccountId = "",

    [string]$Region = "",

    [string]$RegionShort = "",

    [string]$ProjectName = "cna",

    [string]$AiMode = "saas",

    [string]$AwsProfile = "",

    [switch]$SkipGitHub
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$script:Failures = [System.Collections.Generic.List[string]]::new()
$script:Passes = 0

function Write-Step { param([string]$Message) Write-Host ""; Write-Host "==> $Message" -ForegroundColor Cyan }
function Add-Pass {
    param([string]$Message)
    $script:Passes++
    Write-Host "    [OK]   $Message" -ForegroundColor Green
}
function Add-Failure {
    param([string]$Message)
    $script:Failures.Add($Message)
    Write-Host "    [FAIL] $Message" -ForegroundColor Red
}

$repoRoot = Split-Path -Parent $PSScriptRoot

# ─── Read-only command wrappers ───────────────────────────────────────────────
# The only AWS operations this script may call. Anything else is refused before
# the CLI runs, so a later edit cannot add a write without failing here and in
# PreflightIsReadOnlyTests (scripts/ci/test_clone_path_readiness.py).
$script:AllowedAwsOperations = @(
    "sts get-caller-identity",
    "ec2 describe-regions",
    "acm describe-certificate"
)

function Invoke-ReadOnlyAws {
    param([string[]]$Arguments, [string]$CallRegion = $Region)
    $operation = "$($Arguments[0]) $($Arguments[1])"
    if ($script:AllowedAwsOperations -notcontains $operation) {
        throw "Refusing AWS operation '$operation': the preflight is read-only."
    }
    $cliArgs = @($Arguments) + @("--output", "json")
    if (-not [string]::IsNullOrWhiteSpace($CallRegion)) { $cliArgs += @("--region", $CallRegion) }
    if (-not [string]::IsNullOrWhiteSpace($AwsProfile)) { $cliArgs += @("--profile", $AwsProfile) }
    $raw = & aws @cliArgs 2>&1
    if ($LASTEXITCODE -ne 0) {
        return [pscustomobject]@{ Ok = $false; Body = $null; Error = (($raw | Out-String).Trim()) }
    }
    return [pscustomobject]@{ Ok = $true; Body = (($raw | Out-String) | ConvertFrom-Json); Error = "" }
}

# GitHub reads only: `gh api` without a method flag is a GET, and the list
# subcommands never write. A method flag is refused outright.
function Invoke-ReadOnlyGh {
    param([string[]]$Arguments)
    foreach ($arg in $Arguments) {
        if ($arg -in @("-X", "--method", "-f", "-F", "--field", "--raw-field", "--input")) {
            throw "Refusing gh argument '$arg': the preflight is read-only."
        }
    }
    if ($Arguments[0] -notin @("api", "auth", "secret", "variable")) {
        throw "Refusing gh command '$($Arguments[0])': the preflight is read-only."
    }
    if ($Arguments[0] -in @("secret", "variable") -and $Arguments[1] -ne "list") {
        throw "Refusing gh $($Arguments[0]) $($Arguments[1]): the preflight is read-only."
    }
    if ($Arguments[0] -eq "auth" -and $Arguments[1] -ne "status") {
        throw "Refusing gh auth $($Arguments[1]): the preflight is read-only."
    }
    $raw = & gh @Arguments 2>&1
    return [pscustomobject]@{ Ok = ($LASTEXITCODE -eq 0); Output = (($raw | Out-String).Trim()) }
}

# ─── 1. Inputs ────────────────────────────────────────────────────────────────
Write-Step "Required inputs"
$inputsValid = $true
function Test-Input {
    param([string]$Name, [string]$Value, [string]$Pattern, [string]$Hint)
    if ([string]::IsNullOrWhiteSpace($Value)) {
        Add-Failure "Missing -$Name ($Hint)."
        $script:inputsValid = $false
        return
    }
    if ($Value -notmatch $Pattern) {
        Add-Failure "-$Name is malformed ($Hint)."
        $script:inputsValid = $false
        return
    }
    Add-Pass "-$Name supplied"
}

$Region = $Region.Trim().ToLowerInvariant()
$RegionShort = $RegionShort.Trim().ToLowerInvariant()
Test-Input "Repo" $Repo '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' "GitHub deployment repository as owner/name"
Test-Input "Environment" $Environment '^(dev|prod)$' "dev or prod: the account your active AWS credentials belong to"
Test-Input "DevAccountId" $DevAccountId '^[0-9]{12}$' "12-digit dev AWS account ID"
Test-Input "ProdAccountId" $ProdAccountId '^[0-9]{12}$' "12-digit prod AWS account ID"
Test-Input "Region" $Region '^[a-z0-9]+(-[a-z0-9]+)+-[0-9]+$' "AWS Region code"
Test-Input "RegionShort" $RegionShort '^[a-z0-9]{2,8}$' "2-8 lowercase letters or digits, the Terraform region_short contract"
Test-Input "ProjectName" $ProjectName '^[a-z0-9][a-z0-9-]{0,14}[a-z0-9]$' "2-16 lowercase letters, digits or inner hyphens; the first segment of every resource name"
Test-Input "AiMode" $AiMode '^(saas|byo-api)$' "saas or byo-api"
# 210-deploy.yml never sets TF_VAR_project_name, so Terraform always uses its
# default "cna"; a bootstrap under another name would create an OIDC role the
# workload root's imports.tf cannot find (review L1). Fail closed.
if ($ProjectName -ne "cna") {
    Add-Failure "ProjectName '$ProjectName' is not supported: 210-deploy.yml does not pass project_name to Terraform, which always uses 'cna'. Omit -ProjectName (README 'First deploy of an environment')."
    $inputsValid = $false
}
if ($DevAccountId -match '^[0-9]{12}$' -and $DevAccountId -eq $ProdAccountId) {
    Add-Failure "Dev and prod must be distinct AWS accounts; both are $DevAccountId."
    $inputsValid = $false
}

# ─── 2. Tools ─────────────────────────────────────────────────────────────────
Write-Step "Tools"
if ($PSVersionTable.PSVersion.Major -ge 7) {
    Add-Pass "PowerShell $($PSVersionTable.PSVersion)"
} else {
    Add-Failure "PowerShell 7 or later is required (found $($PSVersionTable.PSVersion)); the bootstrap uses .NET 5+ APIs."
}

$awsAvailable = [bool](Get-Command aws -ErrorAction SilentlyContinue)
if ($awsAvailable) {
    $awsVersion = (& aws --version 2>&1 | Out-String).Trim()
    if ($awsVersion -match '^aws-cli/2\.') { Add-Pass "AWS CLI: $awsVersion" }
    else { Add-Failure "AWS CLI v2 is required (found: $awsVersion)." ; $awsAvailable = $false }
} else {
    Add-Failure "AWS CLI v2 not found on PATH."
}

$ghAvailable = [bool](Get-Command gh -ErrorAction SilentlyContinue)
if ($ghAvailable) {
    Add-Pass "GitHub CLI: $(((& gh --version 2>&1) | Select-Object -First 1))"
} elseif (-not $SkipGitHub) {
    Add-Failure "GitHub CLI (gh) not found on PATH."
}

$pinFile = Join-Path $repoRoot ".github/actions/setup-terraform/action.yml"
$pinnedTerraform = ""
if (Test-Path $pinFile) {
    $pinLine = Select-String -Path $pinFile -Pattern '^\s*terraform_version:\s*"?([0-9]+\.[0-9]+\.[0-9]+)"?\s*$' | Select-Object -First 1
    if ($pinLine) { $pinnedTerraform = $pinLine.Matches[0].Groups[1].Value }
}
if (-not $pinnedTerraform) {
    Add-Failure "Could not read the Terraform pin from .github/actions/setup-terraform/action.yml."
} elseif (-not (Get-Command terraform -ErrorAction SilentlyContinue)) {
    Add-Failure "Terraform $pinnedTerraform not found on PATH (the version CI pins)."
} else {
    $tfVersionLine = ((& terraform version 2>&1) | Select-Object -First 1 | Out-String).Trim()
    if ($tfVersionLine -eq "Terraform v$pinnedTerraform") { Add-Pass "Terraform $pinnedTerraform (matches the CI pin)" }
    else { Add-Failure "Terraform must be exactly $pinnedTerraform, the CI pin (found: $tfVersionLine)." }
}

# ─── 3. AWS (read-only) ───────────────────────────────────────────────────────
Write-Step "AWS account and Region"
$expectedAccountId = if ($Environment -eq "prod") { $ProdAccountId } else { $DevAccountId }
$accountId = ""
if (-not $awsAvailable) {
    Add-Failure "AWS checks not run: AWS CLI v2 unavailable."
} elseif (-not $inputsValid) {
    Add-Failure "AWS checks not run: fix the inputs above first."
} else {
    $identity = Invoke-ReadOnlyAws -Arguments @("sts", "get-caller-identity")
    if (-not $identity.Ok) {
        Add-Failure "No usable AWS credentials$(if ($AwsProfile) { " for profile $AwsProfile" }): sign in to the $Environment account first."
    } else {
        $accountId = [string]$identity.Body.Account
        if ($accountId -eq $expectedAccountId) {
            Add-Pass "Signed in to the $Environment account $accountId as $($identity.Body.Arn)"
        } else {
            Add-Failure "Signed in to account $accountId, but the $Environment account is $expectedAccountId."
        }
    }

    if ($accountId -eq $expectedAccountId) {
        $regions = Invoke-ReadOnlyAws -Arguments @("ec2", "describe-regions", "--all-regions", "--region-names", $Region)
        if (-not $regions.Ok) {
            Add-Failure "Could not confirm Region $Region is enabled for account $accountId (not enabled, invalid, or ec2:DescribeRegions denied)."
        } else {
            $optIn = [string](@($regions.Body.Regions)[0].OptInStatus)
            if ($optIn -in @("opt-in-not-required", "opted-in")) { Add-Pass "Region $Region is enabled ($optIn)" }
            else { Add-Failure "Region $Region is not enabled for account $accountId (OptInStatus: $optIn)." }
        }
    }
}

# ─── 4. GitHub (read-only) ────────────────────────────────────────────────────
$requiredSecrets = @("CNA_ENTRA_CLIENT_SECRET", "DOCKERHUB_TOKEN", "GH_APP_ID", "GH_APP_PRIVATE_KEY")
$requiredVariables = @(
    "CORE_OWNER", "CORE_REPO", "IMAGE_SIGNING_IDENTITY", "DOCKERHUB_NAMESPACE",
    "CNA_ENTRA_TENANT_ID", "CNA_ENTRA_CLIENT_ID", "CNA_ALB_CERTIFICATE_ARN",
    "CNA_ALB_ORIGIN_DOMAIN_NAME"
)
if ($AiMode -eq "saas") { $requiredVariables += "CNA_BEDROCK_MODEL_ID" }
$deployEnvironment = if ($Environment -eq "prod") { "hub" } else { "dev" }

if ($SkipGitHub) {
    Write-Step "GitHub (skipped with -SkipGitHub; the CNA_ALB_CERTIFICATE_ARN ACM check is skipped too)"
} else {
    Write-Step "GitHub repository $Repo"
    if (-not $ghAvailable) {
        Add-Failure "GitHub checks not run: gh unavailable."
    } elseif ($Repo -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$') {
        Add-Failure "GitHub checks not run: -Repo missing or malformed."
    } else {
        $auth = Invoke-ReadOnlyGh -Arguments @("auth", "status")
        if (-not $auth.Ok) {
            Add-Failure "gh is not signed in. Run gh auth login."
        } else {
            Add-Pass "gh is signed in"
            $admin = Invoke-ReadOnlyGh -Arguments @("api", "repos/$Repo", "--jq", ".permissions.admin")
            if ($admin.Ok -and $admin.Output -eq "true") { Add-Pass "Admin rights on $Repo" }
            else { Add-Failure "gh identity lacks admin rights on $Repo (or the repository does not exist); the bootstrap writes environment secrets and variables." }

            foreach ($envName in @("dev", "hub")) {
                $envResult = Invoke-ReadOnlyGh -Arguments @("api", "repos/$Repo/environments/$envName", "--jq", "[.protection_rules[]?.type] | join(`",`")")
                if (-not $envResult.Ok) {
                    Add-Failure "GitHub environment '$envName' does not exist. Create it under Settings > Environments$(if ($envName -eq 'hub') { ' with required reviewers' })."
                    continue
                }
                Add-Pass "GitHub environment '$envName' exists"
                if ($envName -eq "hub") {
                    if (($envResult.Output -split ",") -contains "required_reviewers") { Add-Pass "hub has a required-reviewers rule" }
                    else { Add-Failure "GitHub environment 'hub' has no required reviewers. Every production plan, apply, drift and teardown runs there; add reviewers before any prod run." }
                }
            }

            # Names only. GitHub never returns a secret value, and variable values
            # are not printed.
            $repoSecrets = Invoke-ReadOnlyGh -Arguments @("secret", "list", "--repo", $Repo, "--json", "name", "--jq", ".[].name")
            $envSecrets = Invoke-ReadOnlyGh -Arguments @("secret", "list", "--repo", $Repo, "--env", $deployEnvironment, "--json", "name", "--jq", ".[].name")
            $repoVariables = Invoke-ReadOnlyGh -Arguments @("variable", "list", "--repo", $Repo, "--json", "name", "--jq", ".[].name")
            $envVariables = Invoke-ReadOnlyGh -Arguments @("variable", "list", "--repo", $Repo, "--env", $deployEnvironment, "--json", "name", "--jq", ".[].name")
            if (-not ($repoSecrets.Ok -and $repoVariables.Ok)) {
                Add-Failure "Could not list repository secrets and variables for $Repo."
            } else {
                $secretNames = @($repoSecrets.Output -split "`r?`n") + @(if ($envSecrets.Ok) { $envSecrets.Output -split "`r?`n" })
                $variableNames = @($repoVariables.Output -split "`r?`n") + @(if ($envVariables.Ok) { $envVariables.Output -split "`r?`n" })
                foreach ($name in $requiredSecrets) {
                    if ($secretNames -contains $name) { Add-Pass "Secret $name present (repository or $deployEnvironment environment)" }
                    else { Add-Failure "Secret $name missing; set it in the $deployEnvironment environment (it is issued outside AWS)." }
                }
                foreach ($name in $requiredVariables) {
                    if ($variableNames -contains $name) { Add-Pass "Variable $name present" }
                    else { Add-Failure "Variable $name missing; set it in the $deployEnvironment environment or the repository." }
                }
            }

            # The ALB certificate must be an issued ACM certificate in this
            # Region and account. Variable values are not secret, but only the
            # check result is printed.
            if ($accountId -and $accountId -eq $expectedAccountId) {
                $cert = Invoke-ReadOnlyGh -Arguments @("api", "repos/$Repo/environments/$deployEnvironment/variables/CNA_ALB_CERTIFICATE_ARN", "--jq", ".value")
                if (-not $cert.Ok) { $cert = Invoke-ReadOnlyGh -Arguments @("api", "repos/$Repo/actions/variables/CNA_ALB_CERTIFICATE_ARN", "--jq", ".value") }
                if ($cert.Ok -and $cert.Output -match "^arn:[a-z0-9-]+:acm:$([regex]::Escape($Region)):$accountId`:certificate/[0-9a-f-]{36}$") {
                    $acm = Invoke-ReadOnlyAws -Arguments @("acm", "describe-certificate", "--certificate-arn", $cert.Output)
                    if ($acm.Ok -and [string]$acm.Body.Certificate.Status -eq "ISSUED") { Add-Pass "CNA_ALB_CERTIFICATE_ARN is an issued ACM certificate in $Region" }
                    else { Add-Failure "CNA_ALB_CERTIFICATE_ARN is not an ISSUED ACM certificate readable in $Region and account $accountId." }
                    # AWS #57: CloudFront validates the ALB certificate against the
                    # origin hostname, so the certificate must cover it exactly or by
                    # a one-label wildcard; otherwise every edge request is a 502.
                    $origin = Invoke-ReadOnlyGh -Arguments @("api", "repos/$Repo/environments/$deployEnvironment/variables/CNA_ALB_ORIGIN_DOMAIN_NAME", "--jq", ".value")
                    if (-not $origin.Ok) { $origin = Invoke-ReadOnlyGh -Arguments @("api", "repos/$Repo/actions/variables/CNA_ALB_ORIGIN_DOMAIN_NAME", "--jq", ".value") }
                    if ($acm.Ok -and $origin.Ok) {
                        $originName = ([string]$origin.Output).Trim().ToLowerInvariant()
                        $certNames = @([string]$acm.Body.Certificate.DomainName) + @($acm.Body.Certificate.SubjectAlternativeNames | ForEach-Object { [string]$_ })
                        $covered = $false
                        foreach ($certName in $certNames) {
                            $n = $certName.Trim().ToLowerInvariant().TrimEnd(".")
                            if ($n -eq $originName) { $covered = $true }
                            elseif ($n.StartsWith("*.") -and $originName -match '^[^.]+\.(.+)$' -and $Matches[1] -eq $n.Substring(2)) { $covered = $true }
                        }
                        if ($originName -notmatch '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') { Add-Failure "CNA_ALB_ORIGIN_DOMAIN_NAME must be a DNS hostname in your zone (for example origin.<your-domain>)." }
                        elseif ($covered) { Add-Pass "CNA_ALB_CERTIFICATE_ARN covers the origin hostname CNA_ALB_ORIGIN_DOMAIN_NAME" }
                        else { Add-Failure "CNA_ALB_CERTIFICATE_ARN does not cover CNA_ALB_ORIGIN_DOMAIN_NAME ($originName); CloudFront would fail every origin TLS handshake (502)." }
                    } elseif ($acm.Ok) {
                        Add-Failure "Could not read CNA_ALB_ORIGIN_DOMAIN_NAME from the $deployEnvironment environment or the repository; certificate coverage of the origin hostname is unverified."
                    }
                } elseif ($cert.Ok) {
                    Add-Failure "CNA_ALB_CERTIFICATE_ARN must be an ACM certificate ARN in $Region and account $accountId."
                }
            }
        }
    }
}

# ─── Bootstrap commands ───────────────────────────────────────────────────────
# The bootstrap's default state names embed the account, so the first run (dev)
# must be told prod's lock-table name before prod has been bootstrapped. Print
# both, derived exactly as Initialize-CnaAwsGitHubSecrets.ps1 derives them.
if ($inputsValid) {
    $repoHash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([System.Text.Encoding]::UTF8.GetBytes($Repo.ToLowerInvariant()))).Substring(0, 8).ToLowerInvariant()
    $devTable = "$ProjectName-dev-tfstate-$DevAccountId-$RegionShort-$repoHash"
    $prodTable = "$ProjectName-prod-tfstate-$ProdAccountId-$RegionShort-$repoHash"
    Write-Step "Bootstrap commands for these inputs (run each with that account's AWS profile)"
    Write-Host "    ./scripts/Initialize-CnaAwsGitHubSecrets.ps1 -Repo $Repo -Environment dev -ExpectedAccountId $DevAccountId -OtherEnvironmentAccountId $ProdAccountId -OtherEnvironmentLockTable $prodTable -Region $Region -RegionShort $RegionShort -AwsProfile <dev-profile>"
    Write-Host "    ./scripts/Initialize-CnaAwsGitHubSecrets.ps1 -Repo $Repo -Environment prod -ExpectedAccountId $ProdAccountId -OtherEnvironmentAccountId $DevAccountId -OtherEnvironmentLockTable $devTable -Region $Region -RegionShort $RegionShort -AwsProfile <prod-profile>"
}

# ─── Result ───────────────────────────────────────────────────────────────────
Write-Step "Result"
if ($script:Failures.Count -gt 0) {
    Write-Host "    $($script:Failures.Count) check(s) failed, $($script:Passes) passed. Nothing was changed. Fix every item:" -ForegroundColor Red
    foreach ($failure in $script:Failures) { Write-Host "      - $failure" -ForegroundColor Red }
    exit 1
}
Write-Host "    All $($script:Passes) checks passed. Nothing was changed. Next: run the dev bootstrap command above." -ForegroundColor Green
exit 0
