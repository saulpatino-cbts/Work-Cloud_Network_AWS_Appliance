<#
.SYNOPSIS
Creates the read-only AWS role the CNA app's "Add Cloud Connection" form asks
for — in the management account and, optionally, in every account of the
organization — and configures trust for the selected credential mode.

.DESCRIPTION
The AWS counterpart of the Azure appliance's New-CnaAssessmentServicePrincipal.ps1.
On an AWS appliance, use -ApplianceIdentity with the API's ECS task role ARN
and the ExternalId shown by CNA. Discovery assumes the management account role
to list accounts and then uses the same scanner role name and ExternalId in the
other accounts. No scanner user or access key is needed. This script builds:

  1. The scanner role in the current (management) account, trusting one
     principal — the scanner principal — with an sts:ExternalId condition, and
     carrying ONE policy this script writes: the exact read actions CNA network
     discovery calls. In appliance-identity mode this role can also list the
     organization's accounts. Member roles do not receive that permission.
  2. With -OrganizationWide: a CloudFormation StackSet (service-managed
     permissions, auto-deployment on) that creates the identical role in every
     member account under the given organizational units, so new accounts are
     covered as they join.
  3. For the explicit access-key fallback, -CreateScannerUser creates an IAM user whose
     only permissions are to assume the scanner role IN NAMED ACCOUNTS, list the
     organization's accounts and enumerate regions — plus one access key, shown
     once unless -SkipAccessKey is supplied. Rotate the key when needed and
     delete the user when the engagement ends.

What the role may do
--------------------
By default, configuration reads only: EC2 network describes (VPCs, subnets,
route tables, gateways, peering, security groups, NACLs, transit gateways, VPN
gateways, flow log *configuration*), Direct Connect connections, Network
Firewall, WAFv2 and CloudWatch network metrics. The default grant reads no log
or object content at all: no S3 object, no DynamoDB item, no secret, no
parameter value, no log event. It cannot change anything.

Three groups of permission are off unless asked for, and each one widens what
the role can see:

  * -IncludeFlowLogSummary adds a CloudWatch Logs Insights query
    (logs:StartQuery, logs:GetQueryResults) over VPC flow-log groups. Both
    actions take a log-group resource
    (https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html,
    checked 2026-12-10), so the grant is written against
    arn:<partition>:logs:*:<account>:log-group:<prefix>* and needs
    -FlowLogGroupNamePrefix. It is still a read of log *content*: flow records
    (source, destination, ports, counts). Grant it only over log groups that
    hold flow logs — a prefix that also matches application, Lambda, API
    Gateway, RDS or CloudTrail log groups would let this role read those
    groups' records too.
  * -IncludeCostCollection adds Cost Explorer reads.

There is no switch that grants Security Hub, GuardDuty or AWS Config finding
reads. -IncludeSecurityCollection used to, but no core collector ever called
those APIs, so it was a standing read of the customer's security findings with
nothing to justify it; it was withdrawn (AWS #151) and now stops the script
with an explanation before any AWS call.

It deliberately does NOT carry the AWS managed policies this script used to
attach. `ReadOnlyAccess` in particular is not configuration-only: AWS documents
that it "will also have access to read data in storage services like Amazon S3
buckets and Amazon DynamoDB tables"
(https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_job-functions.html,
checked 2026-12-10). A network assessment never needs that. Re-running this
script detaches those three policies from an existing role. It does NOT remove
any other policy someone attached to the role by hand; it lists what it finds
and warns, because deleting a grant this script never wrote is not its call.

Re-running reuses the role, StackSet and any scanner user. It refreshes trust
and permissions; only -CreateScannerUser without -SkipAccessKey mints a key.

Secrets policy: the secret access key is printed ONCE to the console and is
never written to disk or to the report. The external ID is not a credential
but is treated like one: shown once, never stored by this script.

.PARAMETER RoleName
Name of the scanner role in every account. Must be identical everywhere —
discovery derives it from the ARN on the form.

.PARAMETER ScannerPrincipalArn
ARN of the IAM principal that will assume the scanner role. For
-ApplianceIdentity, use the appliance's api_task_role_arn output. Required
unless -CreateScannerUser.

.PARAMETER ExternalId
External ID for the assume-role condition. Copy the value from CNA with
-ApplianceIdentity. For access-key setup, generated when omitted.

.PARAMETER ApplianceIdentity
Use the API's ECS task role as the trusted principal. Requires the default
scanner role and the ExternalId shown by CNA. Creates no IAM user or key.

.PARAMETER ReplaceExistingTrust
With -ApplianceIdentity, acknowledge that an existing scanner role or StackSet
will stop trusting its previous principal and ExternalId. Save the original
trust and StackSet settings securely before starting the cutover.

.PARAMETER CreateScannerUser
Create (or reuse) the IAM user named by -ScannerUserName as the scanner
principal and mint an access key for the form.

.PARAMETER ScannerUserName
IAM user name used with -CreateScannerUser.

.PARAMETER SkipAccessKey
With -CreateScannerUser: do not mint a new access key (re-runs that only
extend the role to more accounts).

.PARAMETER AssumeRoleAccountIds
The accounts the scanner principal may assume the role in. The current account
is always included. Omit it and the script resolves the list at runtime: every
ACTIVE account in the organization with -OrganizationWide, otherwise this
account alone. The permission is never written against a wildcard account.

.PARAMETER IncludeFlowLogSummary
Also allow one bounded CloudWatch Logs Insights query (logs:StartQuery,
logs:GetQueryResults) over the VPC flow-log groups matched by
-FlowLogGroupNamePrefix, used by the optional flow-log summary collector. Off by
default: it is the only grant that reads log content.

.PARAMETER FlowLogGroupNamePrefix
Log-group name prefix the flow-log summary query is scoped to, e.g.
"/aws/vpc/flow-logs". Required with -IncludeFlowLogSummary; there is no default,
because a guessed prefix would silently widen the grant. Find the real names
with:
  aws ec2 describe-flow-logs --query "FlowLogs[?LogDestinationType=='cloud-watch-logs'].LogGroupName"

.PARAMETER IncludeCostCollection
Also allow Cost Explorer reads (ce:GetCostAndUsage), used by the optional
network-spend collector. Off by default.

.PARAMETER OrganizationWide
Also deploy the role to every member account through a service-managed
CloudFormation StackSet. Requires running from the organization's management
account with trusted access for StackSets. The access-key fallback also
supports a delegated administrator as the StackSet operator.

.PARAMETER OrganizationalUnitIds
OU ids the StackSet's instances are created in, when this run creates the
StackSet. Defaults to the organization root, i.e. every account. An update of an
existing StackSet reaches every instance it already has and adds none; the run
then reports the OUs those instances were deployed to, not this parameter.

.PARAMETER AwsProfile
Named AWS CLI profile to use instead of the default credential chain.

.PARAMETER Region
Region for the StackSet's administration and API calls (IAM is global).

.PARAMETER ReportDirectory
Where the JSON run report is written (gitignored). Contains ARNs and account
ids only — never the external ID or a key.

.EXAMPLE
# Keyless setup: use the API task role ARN and the ExternalId copied from CNA.
./scripts/New-CnaAwsAssessmentRole.ps1 -ApplianceIdentity -ScannerPrincipalArn $apiTaskRoleArn -ExternalId $externalId

.EXAMPLE
# Whole organization, and create the scanner user + access key for the form:
./scripts/New-CnaAwsAssessmentRole.ps1 -CreateScannerUser -OrganizationWide

.EXAMPLE
# Initial organization-wide deployment limited to one OU (OUs apply only when
# this run creates the StackSet; to add OUs to an existing one, use
# aws cloudformation create-stack-instances):
./scripts/New-CnaAwsAssessmentRole.ps1 -CreateScannerUser -OrganizationWide -OrganizationalUnitIds ou-abcd-11111111

.EXAMPLE
# Two named accounts only, with the optional cost collector enabled:
./scripts/New-CnaAwsAssessmentRole.ps1 -CreateScannerUser -AssumeRoleAccountIds '111111111111','222222222222' -IncludeCostCollection

.EXAMPLE
# Add the flow-log summary, scoped to the log groups that hold flow logs:
./scripts/New-CnaAwsAssessmentRole.ps1 -CreateScannerUser -IncludeFlowLogSummary -FlowLogGroupNamePrefix /aws/vpc/flow-logs
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    # The IAM role-name charset (AWS: IAM entity names allow [\w+=,.@-], 1-64
    # characters). It excludes '*' and '?', so -RoleName can never widen the
    # scanner user's sts:AssumeRole resource ARN into a wildcard.
    [ValidatePattern('^[A-Za-z0-9+=,.@_-]{1,64}$')]
    [string]$RoleName = "CNA-Assessment-Scanner",

    # A user or role in a named 12-digit account. ':root' is rejected on
    # purpose: it is an account, not "one principal", and trusting it would
    # trust every principal in that account.
    [ValidatePattern('^$|^arn:aws[a-z-]*:iam::\d{12}:(user|role)/[A-Za-z0-9+=,.@_/-]{1,512}$')]
    [string]$ScannerPrincipalArn = "",

    [string]$ExternalId = "",

    [switch]$ApplianceIdentity,

    [switch]$ReplaceExistingTrust,

    [switch]$CreateScannerUser,

    [ValidatePattern('^[A-Za-z0-9+=,.@_-]{1,64}$')]
    [string]$ScannerUserName = "cna-assessment-scanner",

    [switch]$SkipAccessKey,

    [string[]]$AssumeRoleAccountIds = @(),

    [switch]$IncludeFlowLogSummary,

    # CloudWatch log-group names allow [\.\-_/#A-Za-z0-9]; a prefix of those
    # characters cannot escape into another resource type.
    [ValidatePattern('^$|^[A-Za-z0-9._/#-]{1,512}$')]
    [string]$FlowLogGroupNamePrefix = "",

    [switch]$IncludeCostCollection,

    # WITHDRAWN (AWS #151); grants nothing. Hidden from tab completion and
    # Get-Help, and kept only so a caller still passing it is told why it went
    # instead of getting PowerShell's bare "a parameter cannot be found". The
    # guard:withdrawn-switches block below stops the script before any AWS call.
    [Parameter(DontShow = $true)]
    [switch]$IncludeSecurityCollection,

    [switch]$OrganizationWide,

    [string[]]$OrganizationalUnitIds = @(),

    [string]$AwsProfile = "",

    [string]$Region = "us-east-1",

    [string]$ReportDirectory = ".reports/assessment"
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

# --- guard:withdrawn-switches-begin ---
if ($IncludeSecurityCollection) {
    throw ("-IncludeSecurityCollection was withdrawn (AWS #151). It granted Security Hub, " +
        "GuardDuty and AWS Config finding reads that no CNA collector calls, i.e. a standing " +
        "read of your security findings with nothing to justify it. Nothing has been changed " +
        "in your account. To drop a grant an earlier run left, re-run with every original " +
        "argument except this switch (-RoleName, -ScannerPrincipalArn or -CreateScannerUser " +
        "and -ScannerUserName, -AssumeRoleAccountIds, -IncludeFlowLogSummary and " +
        "-FlowLogGroupNamePrefix, -IncludeCostCollection, -Region, -AwsProfile), plus: the " +
        "original -ExternalId (omitting it generates a new one and breaks saved connections), " +
        "-SkipAccessKey when reusing the scanner user, and -OrganizationWide with its " +
        "-OrganizationalUnitIds only if the role was deployed that way. With " +
        "-CreateScannerUser, pass -AssumeRoleAccountIds with the account ids already in the " +
        "user's inline policy cna-assessment-scanner, each quoted ('012345678901') so a " +
        "leading zero survives (aws iam get-user-policy; the README " +
        "has the command): without it an organisation-wide re-run lets the user assume the " +
        "role in every account now ACTIVE. Then verify as the README section on AWS #151 lists: the " +
        "role's inline policy cna-assessment-discovery names no securityhub, guardduty or " +
        "config action; organisation-wide, also the StackSet update SUCCEEDED, its template " +
        "names none of them, and every instance is CURRENT.")
}
# --- guard:withdrawn-switches-end ---

function Write-Step { param([string]$Message) Write-Host ""; Write-Host "==> $Message" -ForegroundColor Cyan }
function Write-Ok { param([string]$Message) Write-Host "    [OK] $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "    [!] $Message" -ForegroundColor Yellow }

function Assert-Command {
    param([string]$Name)
    if (-not (Get-Command $Name -ErrorAction SilentlyContinue)) {
        throw "$Name CLI not found. Install it and rerun this script."
    }
}

function Invoke-Aws {
    param(
        [string[]]$Arguments,
        [switch]$AllowFailure,
        [string[]]$AllowErrorCode = @(),
        [switch]$NoOutput
    )
    $args = @($Arguments) + @("--region", $Region, "--output", "json")
    if (-not [string]::IsNullOrWhiteSpace($AwsProfile)) { $args += @("--profile", $AwsProfile) }
    $raw = & aws @args 2>&1
    if ($LASTEXITCODE -ne 0) {
        if ($AllowFailure -or (
            $AllowErrorCode.Count -gt 0 -and
            ($raw | Out-String) -cmatch 'An error occurred \(([A-Za-z0-9]+)\) when calling the [A-Za-z]+ operation' -and
            $Matches[1] -cin $AllowErrorCode
        )) { return $null }
        throw "aws $($Arguments -join ' ') failed: $raw"
    }
    if ($NoOutput -or [string]::IsNullOrWhiteSpace(($raw | Out-String))) { return $null }
    return (($raw | Out-String) | ConvertFrom-Json)
}

function Write-TempJson {
    param([object]$Document)
    $path = [System.IO.Path]::GetTempFileName()
    $Document | ConvertTo-Json -Depth 10 | Set-Content -Path $path -Encoding UTF8
    return $path
}

function New-ExternalId {
    # 32 URL-safe characters from a CSPRNG; sts:ExternalId allows [\w+=,.@:/-].
    $bytes = [byte[]]::new(24)
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    return ([Convert]::ToBase64String($bytes)).Replace("+", "-").Replace("/", "_").TrimEnd("=")
}

$script:ScannerPolicyName = "cna-assessment-discovery"

function New-ScannerPolicyDocument {
    <#
    The complete IAM action inventory CNA network discovery calls, and nothing
    beyond it. Every action below is justified by a call site in the core
    repository's `cna/modules/network/discovery/` (and, for the optional cost
    group, `cna/modules/network/discovery/aws_cost.py`). Resources are "*" where
    the action has no resource form (the EC2 Describe family) or the resource is
    unknown until it is discovered; the narrow action list is what bounds those
    statements. The one statement that reads log *content* is the exception: it
    is scoped to named log groups through -FlowLogGroupResources.
    #>
    param(
        [switch]$WithFlowLogSummary,
        [string[]]$FlowLogGroupResources = @(),
        [switch]$WithCostCollection,
        [switch]$WithOrganizationEnumeration
    )

    # --- guard:base-actions-begin ---
    $statements = @(
        [ordered]@{
            # Discovery asks EC2 which regions are enabled before it knows the
            # region list (aws_discovery.AWSDiscovery._get_enabled_regions).
            Sid      = "EnumerateEnabledRegions"
            Effect   = "Allow"
            Action   = @("ec2:DescribeRegions")
            Resource = @("*")
        },
        [ordered]@{
            # The topology itself: one describe per resource kind collected by
            # aws_discovery.AWSDiscovery._discover_region and its _collect_*
            # helpers. Configuration and tags only — no instance, volume, image
            # or object content.
            Sid      = "ReadNetworkTopology"
            Effect   = "Allow"
            Action   = @(
                "ec2:DescribeVpcs",
                "ec2:DescribeSubnets",
                "ec2:DescribeRouteTables",
                "ec2:DescribeInternetGateways",
                "ec2:DescribeNatGateways",
                "ec2:DescribeVpcPeeringConnections",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeNetworkAcls",
                "ec2:DescribeTransitGateways",
                "ec2:DescribeTransitGatewayAttachments",
                "ec2:DescribeVpnGateways"
            )
            Resource = @("*")
        },
        [ordered]@{
            # Hybrid connectivity: aws_discovery.AWSDiscovery._collect_dx.
            Sid      = "ReadHybridConnectivity"
            Effect   = "Allow"
            Action   = @("directconnect:DescribeConnections")
            Resource = @("*")
        },
        [ordered]@{
            # Inline inspection appliances: _collect_network_firewalls and
            # _collect_waf_web_acls. The WAF calls read rule *counts* and
            # associations, never sampled requests or logged request bodies.
            Sid      = "ReadNetworkSecurityAppliances"
            Effect   = "Allow"
            Action   = @(
                "network-firewall:ListFirewalls",
                "network-firewall:DescribeFirewall",
                "network-firewall:DescribeLoggingConfiguration",
                "wafv2:ListWebACLs",
                "wafv2:GetWebACL",
                "wafv2:ListResourcesForWebACL"
            )
            Resource = @("*")
        },
        [ordered]@{
            # Depth collectors, reachable whenever a caller sets
            # DiscoveryOptions.collect_surpass_depth: TGW route analysis
            # (aws_network_depth.TransitGatewayRouteAnalyzer), flow-log
            # configuration lookup (aws_network_depth.FlowLogAnalyzer) and NAT /
            # TGW CloudWatch metrics (aws_metrics.AWSMetricsCollector). Granted
            # in the base policy because the flag is a runtime option on the
            # caller's side, not a property of the role.
            Sid      = "ReadNetworkTelemetryConfiguration"
            Effect   = "Allow"
            Action   = @(
                "ec2:SearchTransitGatewayRoutes",
                "ec2:DescribeFlowLogs",
                "cloudwatch:GetMetricStatistics"
            )
            Resource = @("*")
        }
    )
    # --- guard:base-actions-end ---

    # --- guard:optional-actions-begin ---
    if ($WithFlowLogSummary) {
        $statements += [ordered]@{
            # One bounded Logs Insights query summarising VPC flow logs
            # (aws_network_depth.FlowLogAnalyzer._summarize_cw). This is the only
            # statement in the whole policy that reads log *content*, so it is
            # off unless asked for and is never written against "*": both
            # actions take a log-group resource, so the caller supplies the
            # flow-log group ARNs and nothing else is readable.
            Sid      = "QueryVpcFlowLogs"
            Effect   = "Allow"
            Action   = @(
                "logs:StartQuery",
                "logs:GetQueryResults"
            )
            Resource = $FlowLogGroupResources
        }
    }
    if ($WithCostCollection) {
        $statements += [ordered]@{
            # aws_cost.AWSCostCollector — three bounded, monthly-granularity
            # Cost Explorer calls per account. Off unless asked for: billing
            # data is commercially sensitive and discovery does not need it.
            Sid      = "ReadNetworkSpend"
            Effect   = "Allow"
            Action   = @("ce:GetCostAndUsage")
            Resource = @("*")
        }
    }
    if ($WithOrganizationEnumeration) {
        $statements += [ordered]@{
            Sid      = "EnumerateCustomerOrganization"
            Effect   = "Allow"
            Action   = @("organizations:ListAccounts")
            Resource = @("*")
        }
    }
    # --- guard:optional-actions-end ---

    return [ordered]@{ Version = "2012-10-17"; Statement = $statements }
}

function Remove-LegacyManagedPolicyAttachments {
    <#
    Earlier versions of this script attached three AWS managed policies; detach
    them, so a role this script created before is not left broader than a fresh
    one. These names appear nowhere else in this script, and nothing here
    attaches a managed policy — scripts/ci/test_assessment_role_least_privilege.py
    enforces both.

    What this does NOT do: remove a policy this script never wrote. An operator
    who attached something else by hand keeps it; the script lists what it found
    and warns, because revoking an unknown grant is the role owner's decision,
    not this script's. So re-running guarantees "none of the three legacy
    managed policies, plus exactly the inline policy below" — not "no broader
    than a fresh role".
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Role, [string]$Partition)
    # --- guard:legacy-detach-begin ---
    $legacyPolicyNames = @("ReadOnlyAccess", "SecurityAudit", "AWSBillingReadOnlyAccess")
    # --- guard:legacy-detach-end ---
    $attached = Invoke-Aws -Arguments @("iam", "list-attached-role-policies", "--role-name", $Role) -AllowFailure
    if (-not $attached) { return }
    $legacyArns = @($legacyPolicyNames | ForEach-Object { "arn:${Partition}:iam::aws:policy/$_" })
    foreach ($policyName in $legacyPolicyNames) {
        $policyArn = "arn:${Partition}:iam::aws:policy/$policyName"
        if (@($attached.AttachedPolicies | Where-Object { $_.PolicyArn -eq $policyArn }).Count -eq 0) {
            continue
        }
        if ($PSCmdlet.ShouldProcess($Role, "detach $policyName")) {
            Invoke-Aws -Arguments @("iam", "detach-role-policy", "--role-name", $Role, "--policy-arn", $policyArn) -NoOutput | Out-Null
            Write-Warn "Detached the over-broad $policyName from $Role (it granted data reads this assessment never needs)."
        } else {
            Write-Warn "Would detach the over-broad $policyName from $Role."
        }
    }

    # Read-only reconciliation report: anything else on the role stays, and the
    # operator is told about it by name.
    $otherAttached = @($attached.AttachedPolicies |
        Where-Object { $legacyArns -notcontains $_.PolicyArn } |
        ForEach-Object { [string]$_.PolicyArn })
    $inline = Invoke-Aws -Arguments @("iam", "list-role-policies", "--role-name", $Role) -AllowFailure
    $otherInline = @()
    if ($inline) {
        $otherInline = @($inline.PolicyNames | Where-Object { $_ -ne $script:ScannerPolicyName } | ForEach-Object { [string]$_ })
    }
    if ($otherAttached.Count -gt 0 -or $otherInline.Count -gt 0) {
        Write-Warn "$Role carries permissions this script did not write and does not remove:"
        foreach ($p in $otherAttached) { Write-Warn "  attached policy $p" }
        foreach ($p in $otherInline) { Write-Warn "  inline policy $p" }
        Write-Warn "  Review them; the least-privilege claim below covers only what this script wrote."
    }
}

function Set-ScannerRolePolicy {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([string]$Role, [object]$PolicyDocument)
    $policyFile = Write-TempJson -Document $PolicyDocument
    $actionCount = ($PolicyDocument.Statement | ForEach-Object { $_.Action.Count } | Measure-Object -Sum).Sum
    try {
        if ($PSCmdlet.ShouldProcess($Role, "put inline policy $script:ScannerPolicyName")) {
            Invoke-Aws -Arguments @(
                "iam", "put-role-policy",
                "--role-name", $Role,
                "--policy-name", $script:ScannerPolicyName,
                "--policy-document", "file://$policyFile"
            ) -NoOutput | Out-Null
            Write-Ok "Least-privilege policy $script:ScannerPolicyName in place ($actionCount read actions)"
        } else {
            Write-Ok "Would put least-privilege policy $script:ScannerPolicyName ($actionCount read actions); nothing was written."
        }
    } finally {
        Remove-Item -Path $policyFile -Force -ErrorAction SilentlyContinue
    }
}

function Resolve-AssumeRoleAccountIds {
    <#
    The accounts the scanner principal may assume the role in. Always a concrete
    list — never a wildcard account — and always including the account the role
    was created in, because the app's "Test connection" assumes that one.
    #>
    param([string]$CurrentAccountId, [string[]]$Requested, [switch]$FromOrganization)

    $resolved = [System.Collections.Generic.List[string]]::new()
    $resolved.Add($CurrentAccountId)

    if ($Requested.Count -gt 0) {
        foreach ($id in $Requested) {
            $trimmed = ([string]$id).Trim()
            if ($trimmed -notmatch '^\d{12}$') {
                throw "-AssumeRoleAccountIds expects 12-digit AWS account ids; got '$trimmed'."
            }
            if (-not $resolved.Contains($trimmed)) { $resolved.Add($trimmed) }
        }
        return $resolved.ToArray()
    }

    if ($FromOrganization) {
        $accounts = Invoke-Aws -Arguments @("organizations", "list-accounts") -AllowFailure
        if (-not $accounts) {
            throw "Could not list the organization's accounts, so the assume-role permission cannot be scoped. Re-run with -AssumeRoleAccountIds listing the accounts to assess."
        }
        foreach ($a in @($accounts.Accounts | Where-Object { $_.Status -eq "ACTIVE" })) {
            $id = [string]$a.Id
            if (-not $resolved.Contains($id)) { $resolved.Add($id) }
        }
    }

    return $resolved.ToArray()
}

function Get-KeylessScannerRole {
    $currentRole = Invoke-Aws -Arguments @("iam", "get-role", "--role-name", $RoleName) -AllowErrorCode "NoSuchEntity"
    if ($currentRole) {
        if ($currentRole.Role.Path -cne "/" -or $currentRole.Role.Arn -cne $roleArn) {
            throw "An existing $RoleName is not at the required root-path ARN. No trust will be changed on that role."
        }
        if (-not $ReplaceExistingTrust) {
            throw "An existing scanner role would have its trust replaced. Save the prior trust for rollback, then opt in with -ReplaceExistingTrust."
        }
    }
    return $currentRole
}

# ─── Preflight ────────────────────────────────────────────────────────────────
if ($ApplianceIdentity) {
    if ($CreateScannerUser -or $SkipAccessKey -or $AssumeRoleAccountIds.Count -ne 0) {
        throw "-ApplianceIdentity cannot be combined with scanner-user or access-key options."
    }
    if ($RoleName -cne "CNA-Assessment-Scanner" -or $ScannerPrincipalArn -cnotmatch ':role/') {
        throw "-ApplianceIdentity requires the API task role ARN and the default root-path CNA-Assessment-Scanner role."
    }
    if ($ExternalId -cnotmatch '\Acna-[A-Za-z0-9]{1,64}-[0-9a-f]{32}\z') {
        throw "Copy the generated ExternalId from the CNA connection form and pass it with -ExternalId."
    }
} elseif ($ReplaceExistingTrust) {
    throw "-ReplaceExistingTrust is only used with -ApplianceIdentity."
}
if (-not $CreateScannerUser -and [string]::IsNullOrWhiteSpace($ScannerPrincipalArn)) {
    throw "Pass -ScannerPrincipalArn (the principal that will assume $RoleName) or -CreateScannerUser."
}

Write-Step "Checking prerequisites"
Assert-Command aws
$identity = Invoke-Aws -Arguments @("sts", "get-caller-identity")
$accountId = [string]$identity.Account
$partition = ([string]$identity.Arn).Split(":")[1]
$roleArn = "arn:${partition}:iam::${accountId}:role/${RoleName}"
$stackSetName = "cna-assessment-scanner-role"
$existingStackSet = $null
Write-Ok "AWS account $accountId ($partition), caller $($identity.Arn)"

if ($ApplianceIdentity) {
    $principalArnParts = $ScannerPrincipalArn.Split(":")
    if ($principalArnParts[1] -cne $partition -or $principalArnParts[4] -eq $accountId) {
        throw "The appliance API task role must be in the same AWS partition and a different account from this scanner role."
    }
    $org = Invoke-Aws -Arguments @("organizations", "describe-organization") -AllowErrorCode "AWSOrganizationsNotInUseException"
    if ($org -and [string]$org.Organization.MasterAccountId -ne $accountId) {
        throw "Keyless setup must run in a standalone account or the customer management account. Use the management entry role and scope discovery to the member accounts."
    }
    if ($OrganizationWide -and -not $org) {
        throw "-OrganizationWide needs an AWS Organization. Remove it for a standalone account."
    }
    if ($OrganizationWide) {
        Get-KeylessScannerRole | Out-Null
        $existingStackSet = Invoke-Aws -Arguments @("cloudformation", "describe-stack-set", "--stack-set-name", $stackSetName, "--call-as", "SELF") -AllowErrorCode @("StackSetNotFoundException", "StackSetNotFound")
        if ($existingStackSet -and -not $ReplaceExistingTrust) {
            throw "An existing scanner StackSet would have its member-role trust replaced. Save the prior settings for rollback, then opt in with -ReplaceExistingTrust."
        }
    }
} elseif ($OrganizationWide) {
    $org = Invoke-Aws -Arguments @("organizations", "describe-organization") -AllowFailure
    if (-not $org) {
        throw "Could not read the AWS Organization. Run per account without -OrganizationWide if this is a standalone account."
    }
    if ([string]$org.Organization.MasterAccountId -ne $accountId) {
        Write-Warn "Account $accountId is not the management account ($($org.Organization.MasterAccountId)). StackSet deployment needs delegated-administrator rights for CloudFormation."
    }
}

$assumeRoleAccountIds = @()
if (-not $ApplianceIdentity) {
    $assumeRoleAccountIds = Resolve-AssumeRoleAccountIds `
        -CurrentAccountId $accountId `
        -Requested $AssumeRoleAccountIds `
        -FromOrganization:$OrganizationWide
    Write-Ok "Assume-role scope: $($assumeRoleAccountIds.Count) account(s) — $($assumeRoleAccountIds -join ', ')"
}

# The flow-log summary is the only grant that reads log content, so its scope is
# settled before anything is written and is never a wildcard. Two forms of the
# same resource: one resolved here for this account, one left for CloudFormation
# to resolve per member account.
if ($IncludeFlowLogSummary -and [string]::IsNullOrWhiteSpace($FlowLogGroupNamePrefix)) {
    throw "-IncludeFlowLogSummary needs -FlowLogGroupNamePrefix: the query reads log content, so it is granted over named flow-log groups only. List yours with: aws ec2 describe-flow-logs --query ""FlowLogs[?LogDestinationType=='cloud-watch-logs'].LogGroupName"""
}
if (-not $IncludeFlowLogSummary -and -not [string]::IsNullOrWhiteSpace($FlowLogGroupNamePrefix)) {
    Write-Warn "-FlowLogGroupNamePrefix was given without -IncludeFlowLogSummary; no log-read permission is granted."
}
$flowLogResourcesLocal = @()
$flowLogResourcesTemplate = @()
if ($IncludeFlowLogSummary) {
    $flowLogResourcesLocal = @("arn:${partition}:logs:*:${accountId}:log-group:${FlowLogGroupNamePrefix}*")
    # CloudFormation pseudo-parameters, substituted per member account by !Sub.
    $flowLogResourcesTemplate = @('arn:${AWS::Partition}:logs:*:${AWS::AccountId}:log-group:' + $FlowLogGroupNamePrefix + '*')
}

# Core enumerates accounts through the local role even for standalone
# accounts. The member StackSet policy does not need Organizations.
$scannerPolicyDocument = New-ScannerPolicyDocument `
    -WithFlowLogSummary:$IncludeFlowLogSummary `
    -FlowLogGroupResources $flowLogResourcesLocal `
    -WithCostCollection:$IncludeCostCollection `
    -WithOrganizationEnumeration:$ApplianceIdentity

$scannerPolicyDocumentForTemplate = New-ScannerPolicyDocument `
    -WithFlowLogSummary:$IncludeFlowLogSummary `
    -FlowLogGroupResources $flowLogResourcesTemplate `
    -WithCostCollection:$IncludeCostCollection

$externalIdGenerated = $false
if ([string]::IsNullOrWhiteSpace($ExternalId)) {
    $ExternalId = New-ExternalId
    $externalIdGenerated = $true
}

# ─── 1. Scanner principal (optional) ──────────────────────────────────────────
$accessKeyId = $null
$secretAccessKey = $null
if ($CreateScannerUser) {
    Write-Step "Ensuring scanner IAM user $ScannerUserName"
    $user = Invoke-Aws -Arguments @("iam", "get-user", "--user-name", $ScannerUserName) -AllowFailure
    if ($user) {
        Write-Ok "User exists"
    } else {
        if ($PSCmdlet.ShouldProcess($ScannerUserName, "create IAM user")) {
            $user = Invoke-Aws -Arguments @("iam", "create-user", "--user-name", $ScannerUserName, "--tags", "Key=Project,Value=cna", "Key=Purpose,Value=assessment-scanner")
            Write-Ok "Created user"
        } else {
            Write-Ok "Would create user $ScannerUserName; nothing was written."
        }
    }
    $ScannerPrincipalArn = "arn:${partition}:iam::${accountId}:user/${ScannerUserName}"

    # The user can do three things: assume the scanner role in the accounts
    # resolved above — named one by one, never a wildcard account — list the
    # accounts to assume it in, and enumerate regions (discovery calls
    # DescribeRegions before it knows the region list).
    $assumeRoleResources = @($assumeRoleAccountIds | ForEach-Object {
        "arn:${partition}:iam::${_}:role/${RoleName}"
    })
    $userPolicy = [ordered]@{
        Version   = "2012-10-17"
        Statement = @(
            [ordered]@{
                Sid      = "AssumeScannerRoleInScopedAccounts"
                Effect   = "Allow"
                Action   = @("sts:AssumeRole")
                Resource = $assumeRoleResources
            },
            [ordered]@{
                Sid      = "EnumerateOrganizationAndRegions"
                Effect   = "Allow"
                # organizations:DescribeOrganization is deliberately absent: no
                # code path in the core calls it with this user's credentials.
                # This script calls it itself, as the operator's own identity.
                Action   = @("organizations:ListAccounts", "sts:GetCallerIdentity", "ec2:DescribeRegions")
                Resource = @("*")
            }
        )
    }
    $userPolicyFile = Write-TempJson -Document $userPolicy
    try {
        if ($PSCmdlet.ShouldProcess($ScannerUserName, "put inline policy cna-assessment-scanner")) {
            Invoke-Aws -Arguments @("iam", "put-user-policy", "--user-name", $ScannerUserName, "--policy-name", "cna-assessment-scanner", "--policy-document", "file://$userPolicyFile") -NoOutput | Out-Null
            Write-Ok "Inline policy in place (assume $RoleName in $($assumeRoleAccountIds.Count) named account(s), list accounts, describe regions)"
        } else {
            Write-Ok "Would put inline policy (assume $RoleName in $($assumeRoleAccountIds.Count) named account(s), list accounts, describe regions); nothing was written."
        }
    } finally {
        Remove-Item -Path $userPolicyFile -Force -ErrorAction SilentlyContinue
    }

    if ($SkipAccessKey) {
        Write-Ok "Skipping access key (-SkipAccessKey): the key already saved in the app's connection keeps working."
    } else {
        $keys = Invoke-Aws -Arguments @("iam", "list-access-keys", "--user-name", $ScannerUserName)
        if (@($keys.AccessKeyMetadata).Count -ge 2) {
            throw "$ScannerUserName already has two access keys (the IAM maximum). Delete the one no longer in use with 'aws iam delete-access-key' and re-run, or pass -SkipAccessKey."
        }
        if ($PSCmdlet.ShouldProcess($ScannerUserName, "create access key")) {
            $created = Invoke-Aws -Arguments @("iam", "create-access-key", "--user-name", $ScannerUserName)
            $accessKeyId = [string]$created.AccessKey.AccessKeyId
            $secretAccessKey = [string]$created.AccessKey.SecretAccessKey
            Write-Ok "Minted a new access key (shown once below)"
        } else {
            Write-Ok "Would mint a new access key for $ScannerUserName; nothing was written."
        }
        if (@($keys.AccessKeyMetadata).Count -eq 1) {
            Write-Warn "The user's previous key $($keys.AccessKeyMetadata[0].AccessKeyId) is still active. Delete it once the app's connection has been updated."
        }
    }
}

# ─── 2. Scanner role in this (management) account ─────────────────────────────
$trustPolicy = [ordered]@{
    Version   = "2012-10-17"
    Statement = @(
        [ordered]@{
            Sid       = "CnaScannerAssume"
            Effect    = "Allow"
            Principal = @{ AWS = $ScannerPrincipalArn }
            Action    = "sts:AssumeRole"
            Condition = @{ StringEquals = @{ "sts:ExternalId" = $ExternalId } }
        }
    )
}
function Set-LocalScannerRole {
    Write-Step "Ensuring scanner role $RoleName in account $accountId"
    $role = if ($ApplianceIdentity) {
        Get-KeylessScannerRole
    } else {
        Invoke-Aws -Arguments @("iam", "get-role", "--role-name", $RoleName) -AllowFailure
    }
    $trustFile = Write-TempJson -Document $trustPolicy
    try {
        if ($role) {
            if ($PSCmdlet.ShouldProcess($RoleName, "update trust policy")) {
                Invoke-Aws -Arguments @("iam", "update-assume-role-policy", "--role-name", $RoleName, "--policy-document", "file://$trustFile") -NoOutput | Out-Null
                Write-Ok "Role exists; trust policy refreshed for $ScannerPrincipalArn"
            } else {
                Write-Ok "Role exists; would refresh its trust policy for $ScannerPrincipalArn; nothing was written."
            }
        } else {
            if ($PSCmdlet.ShouldProcess($RoleName, "create role")) {
                Invoke-Aws -Arguments @(
                    "iam", "create-role",
                    "--role-name", $RoleName,
                    "--assume-role-policy-document", "file://$trustFile",
                    "--description", "Read-only role assumed by the CNA assessment scanner",
                    "--max-session-duration", "3600",
                    "--tags", "Key=Project,Value=cna", "Key=Purpose,Value=assessment-scanner"
                ) | Out-Null
                Write-Ok "Created role"
            } else {
                Write-Ok "Would create role $RoleName; nothing was written."
            }
        }
    } finally {
        Remove-Item -Path $trustFile -Force -ErrorAction SilentlyContinue
    }
    Remove-LegacyManagedPolicyAttachments -Role $RoleName -Partition $partition
    Set-ScannerRolePolicy -Role $RoleName -PolicyDocument $scannerPolicyDocument
}
if (-not ($ApplianceIdentity -and $OrganizationWide)) {
    Set-LocalScannerRole
}

# ─── 3. Every member account via a StackSet (optional) ────────────────────────
$coveredAccounts = @([pscustomobject]@{ Id = $accountId; Name = "management (this account)" })
if ($OrganizationWide) {
    Write-Step "Deploying $RoleName to the organization with StackSet $stackSetName"

    # Trusted access lets CloudFormation create the execution roles in member
    # accounts itself (service-managed permissions). Idempotent.
    if ($PSCmdlet.ShouldProcess("organization", "enable StackSets trusted access")) {
        Invoke-Aws -Arguments @("organizations", "enable-aws-service-access", "--service-principal", "member.org.stacksets.cloudformation.amazonaws.com") -NoOutput -AllowFailure | Out-Null
    }

    # OU targets are resolved in the StackSet section: the organization-root
    # default applies only when this run creates the StackSet; an update
    # reports the OUs its existing instances were deployed to.
    $stackSetTargets = $null

    # Same role, trust and discovery permissions, but no Organizations read.
    # New-ScannerPolicyDocument keeps the discovery grants in sync. The policy
    # is embedded as a YAML block scalar rather than as a flow mapping: it needs
    # no quote escaping, and !Sub resolves ${AWS::Partition}/${AWS::AccountId} in
    # the flow-log resource ARN to each member account's own values. The
    # external ID stays a parameter and never lives in the template body.
    $policyJson = $scannerPolicyDocumentForTemplate | ConvertTo-Json -Depth 10 -Compress
    $template = @"
AWSTemplateFormatVersion: "2010-09-09"
Description: Read-only role assumed by the CNA assessment scanner (deployed by the CNA AWS appliance's New-CnaAwsAssessmentRole.ps1).
Parameters:
  RoleName:
    Type: String
  ScannerPrincipalArn:
    Type: String
  ExternalId:
    Type: String
    NoEcho: true
Resources:
  ScannerRole:
    Type: AWS::IAM::Role
    Properties:
      RoleName: !Ref RoleName
      Description: Read-only role assumed by the CNA assessment scanner
      MaxSessionDuration: 3600
      AssumeRolePolicyDocument:
        Version: "2012-10-17"
        Statement:
          - Sid: CnaScannerAssume
            Effect: Allow
            Principal:
              AWS: !Ref ScannerPrincipalArn
            Action: sts:AssumeRole
            Condition:
              StringEquals:
                sts:ExternalId: !Ref ExternalId
      Policies:
        - PolicyName: $script:ScannerPolicyName
          PolicyDocument: !Sub |
            $policyJson
      Tags:
        - Key: Project
          Value: cna
        - Key: Purpose
          Value: assessment-scanner
"@
    $templateFile = [System.IO.Path]::GetTempFileName()
    Set-Content -Path $templateFile -Value $template -Encoding UTF8
    # The external ID is treated as a credential, so it never travels on a
    # command line (where it would land in shell history, ps output and process
    # listings). It goes through a temp file, like the policy and trust
    # documents, and the file is removed in the finally below.
    $parameterFile = Write-TempJson -Document @(
        [ordered]@{ ParameterKey = "RoleName"; ParameterValue = $RoleName },
        [ordered]@{ ParameterKey = "ScannerPrincipalArn"; ParameterValue = $ScannerPrincipalArn },
        [ordered]@{ ParameterKey = "ExternalId"; ParameterValue = $ExternalId }
    )
    $parameters = @("--parameters", "file://$parameterFile")
    $cliScope = "--region $Region" + $(if ([string]::IsNullOrWhiteSpace($AwsProfile)) { "" } else { " --profile $AwsProfile" })
    try {
        $existing = if ($ApplianceIdentity) {
            $existingStackSet
        } else {
            Invoke-Aws -Arguments @("cloudformation", "describe-stack-set", "--stack-set-name", $stackSetName, "--call-as", "SELF") -AllowFailure
        }
        $operationId = $null
        $createInstancesHint = $null
        if ($existing) {
            # An update only reaches instances that already exist. If an earlier
            # run created the StackSet but failed before create-stack-instances,
            # there are none, the update succeeds vacuously and "no instance is
            # non-CURRENT" proves nothing. A failed lookup (AccessDenied, ...)
            # is "unknown", never a confirmed zero, and gets no create advice.
            # The create command is printed only after the update SUCCEEDS:
            # before that the StackSet may still hold the old template.
            $instanceList = Invoke-Aws -Arguments @("cloudformation", "list-stack-instances", "--stack-set-name", $stackSetName) -AllowFailure
            $instanceLookupOk = [bool]($instanceList -and $instanceList.PSObject.Properties["Summaries"])
            $instanceSummaries = @(if ($instanceLookupOk) { $instanceList.Summaries })
            $confirmedNoInstances = $instanceLookupOk -and $instanceSummaries.Count -eq 0
            # Report the OUs the existing instances were actually deployed to,
            # never a default this run would not apply; "unknown" if unlisted.
            $stackSetTargets = "unknown"
            if ($instanceLookupOk) {
                # OrganizationalUnitId is optional on a summary; one missing
                # makes the target list incomplete, so the whole answer is
                # "unknown". An empty list means a confirmed zero instances.
                $instanceOus = @($instanceSummaries | ForEach-Object {
                    $ouProperty = $_.PSObject.Properties["OrganizationalUnitId"]
                    if ($ouProperty -and $ouProperty.Value) { [string]$ouProperty.Value } else { $null }
                })
                if (@($instanceOus | Where-Object { -not $_ }).Count -eq 0) {
                    $stackSetTargets = @($instanceOus | Sort-Object -Unique)
                }
            } else {
                Write-Warn "Could not list the StackSet's instances, so its targets are unknown (check cloudformation:ListStackInstances access). Verify them afterwards as the README section on AWS #151 lists."
            }
            Write-Ok "Existing StackSet targets: $(if ($stackSetTargets -is [string]) { $stackSetTargets } elseif (@($stackSetTargets).Count) { $stackSetTargets -join ', ' } else { 'none (no instances)' })"
            if ($OrganizationalUnitIds.Count -gt 0) {
                Write-Warn "-OrganizationalUnitIds ($($OrganizationalUnitIds -join ', ')) is ignored: the StackSet exists, and an update adds no instances."
            }
            $createInstancesHint = $null
            if ($confirmedNoInstances) {
                $intendedOus = if ($OrganizationalUnitIds.Count -gt 0) { $OrganizationalUnitIds -join ',' } else { "<ou-ids>" }
                $createInstancesHint = "aws cloudformation create-stack-instances --stack-set-name $stackSetName --deployment-targets OrganizationalUnitIds=$intendedOus --regions $Region --operation-preferences FailureTolerancePercentage=100,MaxConcurrentPercentage=100 $cliScope"
                Write-Warn "StackSet $stackSetName has no stack instances tracked. Do not create any until the update below SUCCEEDS and its template is verified clean (README AWS #151, step 3.2)."
            }
            if ($PSCmdlet.ShouldProcess($stackSetName, "update StackSet")) {
                # No --deployment-targets / --regions: UpdateStackSet rejects them
                # alongside AutoDeployment ("If you specify AutoDeployment, don't
                # specify DeploymentTargets or Regions"), and omitting them is how
                # AWS updates *all* of the StackSet's instances, in every OU and
                # Region. A targeted update would mark every other instance
                # OUTDATED and leave it on the old template (API_UpdateStackSet,
                # checked 2026-12-21). No --auto-deployment either: it is optional
                # on update, and passing it would overwrite whatever automatic-
                # deployment setting the operator chose since creation.
                $op = Invoke-Aws -Arguments (@(
                    "cloudformation", "update-stack-set",
                    "--stack-set-name", $stackSetName,
                    "--template-body", "file://$templateFile") + $parameters + @(
                    "--capabilities", "CAPABILITY_NAMED_IAM",
                    "--permission-model", "SERVICE_MANAGED",
                    "--operation-preferences", "FailureTolerancePercentage=100,MaxConcurrentPercentage=100"
                ))
                $operationId = [string]$op.OperationId
                Write-Ok "StackSet exists; update of every existing instance submitted (-OrganizationalUnitIds adds no instances to an existing StackSet)"
            } else {
                Write-Ok "StackSet exists; would submit an update; nothing was written."
            }
        } else {
            # The organization-root default applies only here, on creation.
            if ($OrganizationalUnitIds.Count -eq 0) {
                $roots = Invoke-Aws -Arguments @("organizations", "list-roots")
                $OrganizationalUnitIds = @($roots.Roots | ForEach-Object { [string]$_.Id })
                Write-Ok "Targeting the organization root: $($OrganizationalUnitIds -join ', ')"
            }
            $stackSetTargets = @($OrganizationalUnitIds)
            if ($PSCmdlet.ShouldProcess($stackSetName, "create StackSet")) {
                Invoke-Aws -Arguments (@(
                    "cloudformation", "create-stack-set",
                    "--stack-set-name", $stackSetName,
                    "--description", "CNA assessment scanner read-only role in every member account",
                    "--template-body", "file://$templateFile") + $parameters + @(
                    "--capabilities", "CAPABILITY_NAMED_IAM",
                    "--permission-model", "SERVICE_MANAGED",
                    "--auto-deployment", "Enabled=true,RetainStacksOnAccountRemoval=false",
                    "--tags", "Key=Project,Value=cna"
                )) | Out-Null
                $op = Invoke-Aws -Arguments @(
                    "cloudformation", "create-stack-instances",
                    "--stack-set-name", $stackSetName,
                    "--deployment-targets", "OrganizationalUnitIds=$($OrganizationalUnitIds -join ',')",
                    "--regions", $Region,
                    "--operation-preferences", "FailureTolerancePercentage=100,MaxConcurrentPercentage=100"
                )
                $operationId = [string]$op.OperationId
                Write-Ok "StackSet created; instance creation submitted"
            } else {
                Write-Ok "Would create StackSet $stackSetName and its instances; nothing was written."
            }
        }

        if ($operationId) {
            Write-Host "    waiting for StackSet operation $operationId ..." -NoNewline
            do {
                Start-Sleep -Seconds 15
                $status = Invoke-Aws -Arguments @("cloudformation", "describe-stack-set-operation", "--stack-set-name", $stackSetName, "--operation-id", $operationId)
                $state = [string]$status.StackSetOperation.Status
                Write-Host "." -NoNewline
            } while ($state -in @("RUNNING", "QUEUED", "STOPPING"))
            Write-Host ""
            $pending = "aws cloudformation list-stack-instances --stack-set-name $stackSetName $cliScope --query ""Summaries[?Status!='CURRENT'].[Account,Region,Status,StatusReason]"" --output text"
            if ($state -ne "SUCCEEDED") {
                Write-Warn "StackSet operation finished with status $state. Inspect: aws cloudformation list-stack-set-operation-results --stack-set-name $stackSetName --operation-id $operationId $cliScope"
                Write-Warn "Fix the cause and re-run until the operation SUCCEEDS and every instance is CURRENT (this must print nothing): $pending"
                if ($createInstancesHint) {
                    Write-Warn "Do not create stack instances yet: until an update SUCCEEDS the StackSet may still hold the template with the findings grant."
                }
            } else {
                Write-Ok "StackSet operation succeeded. Every instance must now be CURRENT (this must print nothing; an INOPERABLE one needs the manual recovery in the README, and an empty StackSet proves nothing): $pending"
                if ($createInstancesHint) {
                    Write-Warn "The StackSet still has no stack instances tracked. Its template is now this run's; confirm it names no findings action (README AWS #151, step 3.2). Zero tracked instances does not mean no member account has the role: stacks retained by --retain-stacks or account removal keep it and any findings grant, and no update reaches them. Before creating replacements, check suspect accounts with: aws iam get-role-policy --role-name $RoleName --policy-name cna-assessment-discovery. Then create them with the intended OUs: $createInstancesHint"
                }
            }
        }
        if ($ApplianceIdentity) {
            if (-not $operationId -and $WhatIfPreference) { return }
            if (-not $operationId -or $state -ne "SUCCEEDED") {
                throw "Keyless cutover incomplete: the member rollout did not succeed. The management role was not changed; verify or restore member-role trust before reusing the old connection."
            }
            $instances = Invoke-Aws -Arguments @("cloudformation", "list-stack-instances", "--stack-set-name", $stackSetName)
            if (-not $instances.Summaries -or @($instances.Summaries | Where-Object { $_.Status -ne "CURRENT" }).Count -ne 0) {
                throw "Keyless cutover incomplete: the StackSet must have instances and all must be CURRENT. The management role was not changed; verify or restore member-role trust before reusing the old connection."
            }
            # CURRENT instances can retain overrides even after a successful update.
            foreach ($instance in $instances.Summaries) {
                $overrideKeys = Invoke-Aws -Arguments @(
                    "cloudformation", "describe-stack-instance", "--stack-set-name", $stackSetName,
                    "--stack-instance-account", $instance.Account, "--stack-instance-region", $instance.Region,
                    "--query", "StackInstance.ParameterOverrides[].ParameterKey"
                )
                if (@($overrideKeys | Where-Object { $_ -in @("RoleName", "ScannerPrincipalArn", "ExternalId") }).Count -gt 0) {
                    throw "Keyless cutover incomplete: scanner parameter overrides remain on the StackSet instance for $($instance.Account) in $($instance.Region). The management role was not changed. Reset the instance's scanner parameters to the StackSet defaults before retrying."
                }
            }
        }
    } finally {
        Remove-Item -Path $templateFile -Force -ErrorAction SilentlyContinue
        Remove-Item -Path $parameterFile -Force -ErrorAction SilentlyContinue
    }

    $accounts = Invoke-Aws -Arguments @("organizations", "list-accounts")
    $coveredAccounts = @($accounts.Accounts | Where-Object { $_.Status -eq "ACTIVE" } | ForEach-Object {
        [pscustomobject]@{ Id = [string]$_.Id; Name = [string]$_.Name }
    })
    if ($ApplianceIdentity) {
        Set-LocalScannerRole
        $memberAccountIds = @($instances.Summaries.Account)
        $coveredAccounts = @($coveredAccounts | Where-Object { $_.Id -eq $accountId -or $_.Id -in $memberAccountIds })
        Write-Ok "$($coveredAccounts.Count) active account(s) with the keyless role configured"
    } else {
        Write-Ok "$($coveredAccounts.Count) active account(s) in the organization"
    }
}

# ─── Output ───────────────────────────────────────────────────────────────────
Write-Step "Values for the Add Cloud Connection form"
Write-Host ""
Write-Host "  Role ARN         : $roleArn" -ForegroundColor White
Write-Host "  External ID      : $ExternalId" -ForegroundColor Yellow
if ($externalIdGenerated) {
    Write-Host "                     (generated now — shown ONCE, not saved anywhere by this script)" -ForegroundColor Yellow
}
if ($ApplianceIdentity) {
    Write-Host "  Credential mode  : Appliance identity (no access key)." -ForegroundColor White
} elseif ($CreateScannerUser) {
    Write-Host "  Access Key ID    : $(if ($accessKeyId) { $accessKeyId } else { '(unchanged — -SkipAccessKey)' })" -ForegroundColor White
    if ($secretAccessKey) {
        Write-Host "  Secret Access Key: $secretAccessKey" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "  The secret access key is shown ONCE and is not saved anywhere by this script." -ForegroundColor Yellow
        Write-Host "  Paste it into the form now; the app stores it encrypted at rest." -ForegroundColor Yellow
        Write-Host "  It is a long-lived credential: re-run this script to rotate it, and delete the" -ForegroundColor Yellow
        Write-Host "  user ($ScannerUserName) when the engagement ends." -ForegroundColor Yellow
    }
} else {
    Write-Host "  Access key       : mint one for $ScannerPrincipalArn yourself, or re-run with -CreateScannerUser." -ForegroundColor White
}
Write-Host ""
Write-Host "  Accounts covered : $($coveredAccounts.Count)$(if (-not $OrganizationWide) { ' — re-run with -OrganizationWide to cover every member account' })"
if (-not $ApplianceIdentity) {
    Write-Host "  Assume-role scope: $($assumeRoleAccountIds.Count) named account(s); no wildcard account is granted."
}
Write-Host "  Role grant       : read-only, $script:ScannerPolicyName$(if ($IncludeFlowLogSummary) { ' +flow-log summary' })$(if ($IncludeCostCollection) { ' +cost' })"
if ($IncludeFlowLogSummary) {
    Write-Warn "The flow-log summary reads log CONTENT, limited to log groups matching '$FlowLogGroupNamePrefix*'. Confirm that prefix matches only flow-log groups."
} else {
    Write-Host "  Log content      : none. No logs:* action is granted (pass -IncludeFlowLogSummary to add the flow-log query)."
}
Write-Host "  Not removed      : any policy attached to an existing role that this script did not write — it warns about those above but leaves them in place."
Write-Host "  New IAM principals can take a minute to propagate before 'Test connection' passes."
if ($CreateScannerUser -and $OrganizationWide) {
    Write-Host "  An account that joins the organization later is covered by the StackSet, but the"
    Write-Host "  scanner user's account list is not — re-run this script with -SkipAccessKey to refresh it."
}

New-Item -ItemType Directory -Path $ReportDirectory -Force | Out-Null
$reportPath = Join-Path $ReportDirectory "$((Get-Date).ToString('yyyyMMdd-HHmmss'))-aws-scanner.json"
$reportStackSet = if ($OrganizationWide) { $stackSetName } else { $null }
# Assigned, not returned from an if/subexpression, so a one-OU or empty list
# stays a JSON array: the OUs this run created instances in, the OUs the
# existing instances report, or "unknown" when they could not be listed.
$reportOrganizationalUnits = $null
if ($OrganizationWide) { $reportOrganizationalUnits = $stackSetTargets }
[ordered]@{
    generated_at          = (Get-Date).ToUniversalTime().ToString("o")
    management_account_id = $accountId
    partition             = $partition
    role_name             = $RoleName
    role_arn              = $roleArn
    role_policy_name      = $script:ScannerPolicyName
    role_policy_actions   = @($scannerPolicyDocument.Statement | ForEach-Object { $_.Action } | Sort-Object)
    assume_role_accounts  = $assumeRoleAccountIds
    flow_log_summary      = [bool]$IncludeFlowLogSummary
    flow_log_group_prefix = $(if ($IncludeFlowLogSummary) { $FlowLogGroupNamePrefix } else { $null })
    cost_collection       = [bool]$IncludeCostCollection
    scanner_principal_arn = $ScannerPrincipalArn
    access_key_id         = $accessKeyId
    organization_wide     = [bool]$OrganizationWide
    stack_set             = $reportStackSet
    organizational_units  = $reportOrganizationalUnits
    accounts              = $coveredAccounts
} | ConvertTo-Json -Depth 5 | Set-Content -Path $reportPath -Encoding UTF8
Write-Ok "Report written: $reportPath (no external ID, no secret key)"
