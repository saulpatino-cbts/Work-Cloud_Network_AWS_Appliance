"""Offline guard on the customer assessment-role script; no AWS, no execution.

`scripts/New-CnaAwsAssessmentRole.ps1` is run by a customer against their own
production AWS account, so a regression here widens a grant inside someone
else's estate (board issue AWS ARCH-12). The guard is written to fail on a
*property* rather than a spelling, because the first version of it passed a
mutant that reached a wildcard account through a variable and another that
simply appended a statement outside the sentinels.

What it holds:

  1. No broad AWS managed policy is attached; the three legacy ones are still
     detached on re-run. `ReadOnlyAccess` in particular grants data reads, not
     just configuration reads — AWS documents that such a principal "will also
     have access to read data in storage services like Amazon S3 buckets and
     Amazon DynamoDB tables".
  2. The action inventory is an EXACT set, base and optional separately, parsed
     from the whole of `New-ScannerPolicyDocument` rather than from between the
     sentinels, so an action added anywhere in that function fails — including
     outside the sentinels. Every service prefix is on an allowlist, and any
     mutating verb that is not in the expected inventory fails.
  3. No IAM policy statement is written anywhere in the script except in the
     four known places (the policy-document function, the role trust policy,
     the scanner user's inline policy, and the StackSet template).
  4. Every `sts:AssumeRole` resource ARN names a 12-digit account or a variable
     whose value is validated to 12 digits — not a literal or constructed `*`.
  5. Both trust policies — the PowerShell document and the StackSet template —
     trust exactly the principal parameter, never `*` and never an account
     root, and both carry the `sts:ExternalId` condition.
  6. `-RoleName` and `-ScannerPrincipalArn` carry `ValidatePattern`, so neither
     can smuggle a wildcard into a resource ARN or a trust principal.
  7. The grant that reads log *content* (`logs:StartQuery`,
     `logs:GetQueryResults`) is behind a switch and is never granted on `*`.
  8. The StackSet template parses as YAML and its embedded policy parses as
     JSON, so a template defect surfaces here and not in a customer's
     management account during a StackSet operation.
  9. The security-findings grant withdrawn in AWS #151 stays withdrawn: none of
     securityhub:GetFindings, guardduty:ListDetectors, guardduty:ListFindings,
     guardduty:GetFindings or config:DescribeComplianceByConfigRule (nor any
     other action on those three services, nor the ReadSecurityFindings
     statement or the WithSecurityCollection function switch) appears anywhere
     in the script. `-IncludeSecurityCollection` may survive only as a hidden
     switch whose sole use is a `throw` that runs before any AWS call.

Requires PyYAML (installed by the workflow step that runs this file).

Set CNA_ASSESSMENT_ROLE_SCRIPT to check a different copy of the script.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SCRIPT = REPO_ROOT / "scripts" / "New-CnaAwsAssessmentRole.ps1"
SCRIPT = Path(os.environ.get("CNA_ASSESSMENT_ROLE_SCRIPT") or DEFAULT_SCRIPT)
README = REPO_ROOT / "README.md"

POLICY_FUNCTION = "New-ScannerPolicyDocument"

# AWS managed policies that are too broad for a read-only network assessment.
BROAD_MANAGED_POLICIES = (
    "ReadOnlyAccess",
    "SecurityAudit",
    "AWSBillingReadOnlyAccess",
    "PowerUserAccess",
    "AdministratorAccess",
)

# Every IAM action CNA network discovery calls unconditionally, mapped to the
# call site in the core repository that justifies it. The base policy must grant
# all of these and NOTHING else.
EXPECTED_BASE_ACTIONS = {
    "ec2:DescribeRegions": "aws_discovery.AWSDiscovery._get_enabled_regions",
    "ec2:DescribeVpcs": "aws_discovery.AWSDiscovery._collect_vpcs",
    "ec2:DescribeSubnets": "aws_discovery.AWSDiscovery._collect_subnets",
    "ec2:DescribeRouteTables": "aws_discovery.AWSDiscovery._collect_route_tables",
    "ec2:DescribeInternetGateways": "aws_discovery.AWSDiscovery._collect_igws",
    "ec2:DescribeNatGateways": "aws_discovery.AWSDiscovery._collect_nats",
    "ec2:DescribeVpcPeeringConnections": "aws_discovery.AWSDiscovery._collect_peering",
    "ec2:DescribeSecurityGroups": "aws_discovery.AWSDiscovery._collect_security_groups",
    "ec2:DescribeNetworkAcls": "aws_discovery.AWSDiscovery._collect_nacls",
    "ec2:DescribeTransitGateways": "aws_discovery.AWSDiscovery._collect_tgws",
    "ec2:DescribeTransitGatewayAttachments": "aws_discovery.AWSDiscovery._collect_tgw_attachments",
    "ec2:DescribeVpnGateways": "aws_discovery.AWSDiscovery._collect_vpn_gateways",
    "ec2:SearchTransitGatewayRoutes": "aws_network_depth.TransitGatewayRouteAnalyzer._one",
    "ec2:DescribeFlowLogs": "aws_network_depth.FlowLogAnalyzer._one",
    "directconnect:DescribeConnections": "aws_discovery.AWSDiscovery._collect_dx",
    "network-firewall:ListFirewalls": "aws_discovery.AWSDiscovery._collect_network_firewalls",
    "network-firewall:DescribeFirewall": "aws_discovery.AWSDiscovery._collect_network_firewalls",
    "network-firewall:DescribeLoggingConfiguration": "aws_discovery.AWSDiscovery._collect_network_firewalls",
    "wafv2:ListWebACLs": "aws_discovery.AWSDiscovery._collect_waf_web_acls",
    "wafv2:GetWebACL": "aws_discovery.AWSDiscovery._collect_waf_web_acls",
    "wafv2:ListResourcesForWebACL": "aws_discovery.AWSDiscovery._collect_waf_web_acls",
    "cloudwatch:GetMetricStatistics": "aws_metrics.AWSMetricsCollector._one",
}

# Actions that belong to a collector that is off by default. They may appear
# only in the optional block, never in the base grant, and the optional block
# must hold these and nothing else.
EXPECTED_OPTIONAL_ACTIONS = {
    # -IncludeFlowLogSummary: the only grant in the policy that reads log
    # content, so it is optional and scoped to named log groups.
    "logs:StartQuery": "aws_network_depth.FlowLogAnalyzer._summarize_cw",
    "logs:GetQueryResults": "aws_network_depth.FlowLogAnalyzer._summarize_cw",
    # -IncludeCostCollection
    "ce:GetCostAndUsage": "aws_cost.AWSCostCollector",
    # -ApplianceIdentity: management account only, never the member template.
    "organizations:ListAccounts": "aws_discovery.AWSDiscovery._list_org_accounts",
}

# Withdrawn (AWS #151). -IncludeSecurityCollection granted these on Resource "*"
# for `aws_security.AWSSecurityDiscovery`, which no core code path ever called,
# so the grant was a standing read of the customer's security findings with
# nothing to justify it. They must not reappear anywhere in the script, in any
# spelling, and neither may their statement, function switch or service prefix.
WITHDRAWN_SECURITY_ACTIONS = (
    "securityhub:GetFindings",
    "guardduty:ListDetectors",
    "guardduty:ListFindings",
    "guardduty:GetFindings",
    "config:DescribeComplianceByConfigRule",
)
WITHDRAWN_SECURITY_TOKENS = ("ReadSecurityFindings", "WithSecurityCollection", "AWSSecurityDiscovery")
WITHDRAWN_SECURITY_PREFIXES = ("securityhub", "guardduty", "config")

ALL_EXPECTED_ACTIONS = set(EXPECTED_BASE_ACTIONS) | set(EXPECTED_OPTIONAL_ACTIONS)

# The only AWS services this role may touch at all. A prefix off this list is a
# new data domain — S3 objects, DynamoDB items, Secrets Manager values, SSM
# parameters, KMS plaintext, Lambda configuration — and fails here even before
# the exact-set check reports it.
ALLOWED_SERVICE_PREFIXES = frozenset(
    {
        "ec2",
        "directconnect",
        "network-firewall",
        "wafv2",
        "cloudwatch",
        "logs",
        "ce",
        "organizations",
    }
)

# Verbs that mutate, escalate or move data. Any action in the policy function
# whose verb is one of these and which is not in the expected inventory fails.
MUTATING_VERBS = (
    "Accept",
    "Add",
    "Apply",
    "Assign",
    "Associate",
    "Assume",
    "Attach",
    "Authorize",
    "Cancel",
    "Copy",
    "Create",
    "Decrypt",
    "Delete",
    "Deregister",
    "Disable",
    "Disassociate",
    "Enable",
    "Encrypt",
    "Execute",
    "Export",
    "Import",
    "Invoke",
    "Modify",
    "Move",
    "Pass",
    "Put",
    "Register",
    "Reject",
    "Release",
    "Replace",
    "Reset",
    "Restore",
    "Revoke",
    "Run",
    "Send",
    "Set",
    "Share",
    "Start",
    "Stop",
    "Tag",
    "Terminate",
    "Untag",
    "Update",
    "Upload",
    "Write",
)

# A quoted "<service>:<Action>" token.
ACTION_TOKEN = re.compile(r'"([a-z0-9][a-z0-9-]*:[A-Za-z0-9*]+)"')

# An `Action = @( ... )` list, however it is spelled. Every element inside one
# is checked, so a bare "*" — which carries no service prefix and so matches no
# action token — cannot slip past the inventory check.
ACTION_LIST = re.compile(r"Action\s*=\s*@\(([^)]*)\)", re.S)
QUOTED = re.compile(r"""["']([^"']*)["']""")

# The optional block's statements are each gated on their own switch. Nothing
# else may act as the gate — `if ($true)` would make a switch-gated grant
# unconditional while leaving it inside the optional sentinels.
EXPECTED_OPTIONAL_GATES = frozenset({"WithFlowLogSummary", "WithCostCollection", "WithOrganizationEnumeration"})

# The account field of an sts:AssumeRole resource ARN, as written in the script.
ASSUME_ROLE_ACCOUNT_FIELD = re.compile(r"iam::([^:\"']*):role/")

# Account fields that are acceptable because their value is validated to be a
# 12-digit account id before it reaches the ARN:
#   ${_}         - an element of Resolve-AssumeRoleAccountIds' output, which
#                  rejects anything not matching ^\d{12}$
#   ${accountId} - sts:get-caller-identity's Account field
VALIDATED_ACCOUNT_VARIABLES = frozenset({"${_}", "${accountId}"})


def read_script():
    if not SCRIPT.is_file():
        raise AssertionError(f"assessment-role script not found: {SCRIPT}")
    return SCRIPT.read_text(encoding="utf-8")


def span(text, name):
    """(start, stop) character offsets of the body between guard sentinels."""
    begin = f"# --- guard:{name}-begin ---"
    end = f"# --- guard:{name}-end ---"
    start = text.find(begin)
    stop = text.find(end)
    if start < 0 or stop < 0 or stop < start:
        raise AssertionError(
            f"{SCRIPT.name} is missing the guard:{name} sentinels "
            f"({begin!r} ... {end!r}); the guard cannot verify this change."
        )
    return start + len(begin), stop


def block(text, name):
    start, stop = span(text, name)
    return text[start:stop]


def balanced_span(text, open_at, opener="{", closer="}"):
    """(start, stop) of the balanced bracket run starting at/after `open_at`."""
    start = text.find(opener, open_at)
    if start < 0:
        raise AssertionError(f"{SCRIPT.name}: no {opener!r} after offset {open_at}")
    depth = 0
    for i in range(start, len(text)):
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return start, i + 1
    raise AssertionError(f"{SCRIPT.name}: unbalanced {opener!r} from offset {start}")


def function_span(text, name):
    marker = f"function {name}"
    at = text.find(marker)
    if at < 0:
        raise AssertionError(f"{SCRIPT.name} no longer defines `function {name}`.")
    return balanced_span(text, at + len(marker))


def assignment_span(text, name):
    """(start, stop) of a `$name = [ordered]@{ ... }` hashtable literal."""
    marker = f"${name} = "
    at = text.find(marker)
    if at < 0:
        raise AssertionError(f"{SCRIPT.name} no longer assigns ${name}.")
    return balanced_span(text, at + len(marker))


def herestring_span(text, name):
    """(start, stop) of a `$name = @"` ... `"@` here-string body."""
    marker = f"${name} = @\""
    at = text.find(marker)
    if at < 0:
        raise AssertionError(f"{SCRIPT.name} no longer assigns ${name} from a here-string.")
    start = at + len(marker)
    stop = text.find('"@', start)
    if stop < 0:
        raise AssertionError(f"{SCRIPT.name}: unterminated here-string for ${name}.")
    return start, stop


def actions(fragment):
    return set(ACTION_TOKEN.findall(fragment))


def action_list_elements(fragment):
    """Every element of every `Action = @(...)` list or `Action = "..."` scalar, verbatim."""
    found = set()
    for body in ACTION_LIST.findall(fragment):
        found.update(e for e in QUOTED.findall(body) if e)
    found.update(m.group(2) for m in ACTION_SCALAR.finditer(fragment) if m.group(2))
    return found


ACTION_SCALAR = re.compile(r"\bAction\s*=\s*([\"'])([^\"'\r\n]*)\1", re.I)
#: Every way the script writes a policy action value: a PowerShell list or
#: scalar (`Action = @("a", "b")`, `Action = "a"`) and the StackSet template's
#: YAML (`Action: a`, `Action: [a, b]`, `Action: "a"`). `NotAction` is matched
#: too: it grants everything it does not name.
ACTION_VALUE = re.compile(
    r"\b(Not)?Action\b(?:\s*=\s*(?:@\(([^)]*)\)|([\"'][^\"'\r\n]*[\"']))|:[ \t]*([^\r\n]+))",
    re.I,
)


def broad_action_problems(code):
    """Actions that match a withdrawn service without naming it.

    `"*"`, `"*:*"`, `"*:Get*"` or `"?uardduty:Get*"` grant Security Hub,
    GuardDuty and AWS Config reads without the prefix the guard looks for, and
    `NotAction` grants everything outside its list. `code` is lexed text with
    comments blanked and strings kept.
    """
    problems = []
    for match in ACTION_VALUE.finditer(code):
        if match.group(1):
            problems.append(f"NotAction grants every action it does not name: {match.group(0).strip()}")
            continue
        value = match.group(2) or match.group(3) or match.group(4) or ""
        for element in re.findall(r"[^\s\"',\[\]]+", value):
            service, colon, _ = element.partition(":")
            if not colon or re.search(r"[*?]", service):
                problems.append(
                    f"the action `{element}` matches every service, including the withdrawn ones"
                )
    return problems


WITHDRAWN_PREFIX_ACTION = re.compile(
    # IAM matches both `*` and `?` in an action name, so `guardduty:?etFindings`
    # is a findings read too.
    r"\b(?:" + "|".join(WITHDRAWN_SECURITY_PREFIXES) + r"):[A-Za-z*?]", re.I
)
SECURITY_SWITCH_VARIABLE = "$IncludeSecurityCollection"
#: Every spelling PowerShell resolves to the switch: names are case-insensitive,
#: and `${...}` and a scope prefix (`$script:`) name the same variable.
SECURITY_SWITCH_USE = re.compile(r"\$\{?(?:\w+:)?IncludeSecurityCollection\b", re.I)

#: An inert `throw` operand: single-quoted strings, or double-quoted strings
#: with no `$` at all (no variable, no `$(...)` subexpression), joined by `+`,
#: optionally in one pair of parentheses. `[^{}]*` used to accept
#: `throw ("AWS #151 $(aws sts get-caller-identity)")`, which calls AWS while
#: building the message. PowerShell also ends a string at a typographic quote
#: (U+201C/U+201D/U+201E for "..." and U+2018/U+2019/U+201A/U+201B for '...'),
#: so `"a “ + (aws sts get-caller-identity) + “ b"` is two strings around a
#: call; those characters are refused inside a literal.
_TYPOGRAPHIC_DOUBLE = "\u201c\u201d\u201e"
_TYPOGRAPHIC_SINGLE = "\u2018\u2019\u201a\u201b"
_INERT_LITERAL = (
    rf"(?:'(?:[^'{_TYPOGRAPHIC_SINGLE}]|'')*'"
    rf"|\"(?:[^\"`${_TYPOGRAPHIC_DOUBLE}]|`.|\"\")*\")"
)
_INERT_CONCAT = rf"{_INERT_LITERAL}(?:\s*\+\s*{_INERT_LITERAL})*"
WITHDRAWAL_GATE = re.compile(
    r"\s*if\s*\(\s*\$IncludeSecurityCollection\s*\)\s*\{\s*throw\s*"
    rf"(?:\(\s*{_INERT_CONCAT}\s*\)|{_INERT_CONCAT})\s*;?\s*\}}\s*",
    re.I | re.S,
)


def withdrawn_security_problems(text):
    """Why `text` still grants, or could quietly re-grant, the AWS #151 reads.

    The switch may be gone entirely (PowerShell then rejects it as an unknown
    parameter) or survive in exactly one shape: a hidden switch whose only use
    is an unconditional `throw` of an inert message with nothing but the param
    block, comments, `$ErrorActionPreference` and `Set-StrictMode` before it,
    so before anything can call AWS. Any other use of it is a path back to a
    grant. Block comments are blanked before anything is located, so a gate
    inside `<# ... #>` is not found and does not count.
    """
    problems = []
    lowered = text.lower()
    for action in WITHDRAWN_SECURITY_ACTIONS:
        if action.lower() in lowered:
            problems.append(f"the withdrawn action {action} is named in the script")
    for token in WITHDRAWN_SECURITY_TOKENS:
        if token.lower() in lowered:
            problems.append(f"the withdrawn {token} is back")
    for match in WITHDRAWN_PREFIX_ACTION.finditer(text):
        problems.append(f"an action on a withdrawn service is named: {match.group(0)}...")

    # Same length as `text`, so offsets found in one index the other.
    uncommented, _ = lex_powershell(text, keep_line_comments=True)
    code, _ = lex_powershell(text)
    problems.extend(broad_action_problems(code))
    uses = len(SECURITY_SWITCH_USE.findall(code))
    if uses == 0:
        return problems
    try:
        start, stop = span(uncommented, "withdrawn-switches")
    except AssertionError as exc:
        return problems + [str(exc)]
    body = uncommented[start:stop]
    declaration = re.search(
        r"\[Parameter\(\s*DontShow\s*=\s*\$true\s*\)\]\s*\[switch\]\$IncludeSecurityCollection\b",
        code,
        re.I,
    )
    if not declaration:
        problems.append(
            "-IncludeSecurityCollection survives but is not a hidden "
            "[Parameter(DontShow = $true)] [switch]"
        )
    if not WITHDRAWAL_GATE.fullmatch(body):
        problems.append(
            "the guard:withdrawn-switches block must be exactly "
            "`if ($IncludeSecurityCollection) { throw <string literals> }` and nothing else"
        )
    elif "AWS #151" not in body:
        problems.append("the withdrawal error does not cite AWS #151")
    if uses != 2 or len(SECURITY_SWITCH_USE.findall(code[start:stop])) != 1:
        problems.append(
            f"{SECURITY_SWITCH_VARIABLE} is used {uses} time(s); it may appear only "
            "in its hidden declaration and in the throwing gate"
        )
    first_function = re.search(r"^function\s", code, re.M | re.I)
    if first_function and first_function.start() < start:
        problems.append(
            "the withdrawal gate runs after a function is defined; it must stop the "
            "script before anything can call AWS"
        )
    gate_at = uncommented.find("# --- guard:withdrawn-switches-begin ---")
    problems.extend(pre_gate_problems(text[:gate_at]))
    return problems


#: The only statements allowed to run before the withdrawal gate, once comments
#: and the param block are removed. An allowlist, not a denylist of `aws` and
#: `Invoke-Aws`: `& aws`, `$id = aws ...`, `Get-STSCallerIdentity` or a dot-sourced
#: helper would each slip past a list of known AWS commands.
PRE_GATE_ALLOWED = (
    re.compile(r"\[CmdletBinding\([^()]*\)\]", re.I),
    re.compile(r"\$ErrorActionPreference\s*=\s*(['\"])Stop\1", re.I),
    re.compile(r"Set-StrictMode\s+-Version\s+[\w.]+", re.I),
)


HERE_STRING_OPEN = re.compile(r"@(['\"])[ \t]*\r?\n")


def stackset_calls(text):
    """{subcommand: argument-list text} for every StackSet `Invoke-Aws` call."""
    calls = {}
    for match in re.finditer(r'"((?:create|update)-stack-(?:set|instances))"', text):
        at = text.rfind("-Arguments", 0, match.start())
        if at < 0:
            raise AssertionError(f"{SCRIPT.name}: {match.group(1)} is not an Invoke-Aws call")
        start, stop = balanced_span(text, at, "(", ")")
        if stop < match.end():
            raise AssertionError(f"{SCRIPT.name}: {match.group(1)} is outside its Invoke-Aws call")
        calls[match.group(1)] = text[start:stop]
    return calls


def stackset_call_problems(text):
    """Why a StackSet call would be rejected by AWS or miss existing instances.

    API_UpdateStackSet (checked 2026-12-21): "If you specify AutoDeployment,
    don't specify DeploymentTargets or Regions", and "To update all the stack
    instances associated with this StackSet, do not specify DeploymentTargets
    or Regions". A targeted update with a new template marks every other
    instance OUTDATED and leaves it on the old one.
    """
    calls = stackset_calls(text)
    problems = [
        f"no {name} call found" for name in ("create-stack-set", "update-stack-set") if name not in calls
    ]
    for name, args in calls.items():
        targeted = [flag for flag in ("--deployment-targets", "--regions") if f'"{flag}"' in args]
        if '"--auto-deployment"' in args and targeted:
            problems.append(
                f"{name} passes --auto-deployment with {', '.join(targeted)}, which AWS rejects"
            )
        elif name == "update-stack-set" and targeted:
            problems.append(
                f"update-stack-set names {', '.join(targeted)}, so it updates only those "
                "instances and leaves the rest OUTDATED on the old grant"
            )
    return problems


def lex_powershell(code, keep_line_comments=False):
    """(`code` with comments blanked, what is still open at its end).

    Blanking keeps every newline and the overall length, so an offset in the
    result indexes the same character of `code`. Quoted strings and
    here-strings are kept. `<# ... #>` is always blanked; `#` line comments
    only when `keep_line_comments` is false (the guard sentinels are line
    comments). The second value is "block comment", "string" or None: a slice
    that ends inside an open `<#` or quote has more of its code hidden than
    the slice shows.

    A small lexer rather than a regex: the param block holds `#` inside quoted
    ValidatePattern strings and apostrophes inside comments, and either one
    mis-read would hide code from the checks above. Its known limit: a quote
    nested in a `"...$(...)..."` subexpression ends the string early.
    """
    out = []
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if code.startswith("<#", i):
            stop = code.find("#>", i + 2)
            out.append(re.sub(r"[^\n]", " ", code[i : n if stop < 0 else stop + 2]))
            if stop < 0:
                return "".join(out), "block comment"
            i = stop + 2
        elif c == "#":
            stop = code.find("\n", i)
            stop = n if stop < 0 else stop
            out.append(code[i:stop] if keep_line_comments else " " * (stop - i))
            i = stop
        elif c == "@" and (here := HERE_STRING_OPEN.match(code, i)):
            close = re.compile(r"\n" + here.group(1) + "@")
            end = close.search(code, here.end() - 1)
            if not end:
                out.append(code[i:])
                return "".join(out), "string"
            out.append(code[i : end.end()])
            i = end.end()
        elif c in "'\"":
            j = i + 1
            while j < n and code[j] != c:
                j += 2 if (c == '"' and code[j] == "`") else 1
            out.append(code[i : j + 1])
            if j >= n:
                return "".join(out), "string"
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out), None


#: The only parameter defaults the script needs: an inert string literal, an
#: empty array, `$null`/`$true`/`$false` or a plain number. Anything else
#: (`$(aws ...)`, `(Invoke-Aws ...)`, a variable) is evaluated before the gate.
_PARAM_DEFAULT = re.compile(
    rf"{_INERT_LITERAL}|@\(\s*\)|\$(?:null|true|false)|-?\d+(?:\.\d+)?", re.I
)
#: `[Type]`, `[Type[]]` or `[Attribute(...)]` with string placeholders, names,
#: `=`, `,` and `$true`/`$false`/`$null` only: no script block (`ValidateScript`,
#: `ArgumentCompleter`) and no subexpression, which would also run at binding.
_PARAM_ATTRIBUTE = re.compile(
    r"\[\s*[\w.]+\s*(?:\[\s*\]\s*)?(?:\((?:[\w\s.=,\x00\d]|\$(?:true|false|null)\b)*\))?\s*\]",
    re.I,
)
_PARAM_LITERAL = re.compile(r"'(?:[^']|'')*'|\"(?:[^\"`]|`.|\"\")*\"")


def param_block_problems(body):
    """Why a parameter default or attribute in the param block could run code.

    `body` is the lexed text inside `param(...)` (comments blanked). Each
    top-level, comma-separated declaration must be attributes, then `$Name`,
    then optionally `= <inert default>`.
    """
    literals = []

    def mask(match):
        literals.append(match.group(0))
        return f"\x00{len(literals) - 1}\x00"

    masked = _PARAM_LITERAL.sub(mask, body)
    declarations, depth, start = [], 0, 0
    for i, ch in enumerate(masked):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            declarations.append(masked[start:i])
            start = i + 1
    declarations.append(masked[start:])
    problems = []
    for declaration in (d.strip() for d in declarations):
        if not declaration:
            continue
        rest = declaration
        while attribute := _PARAM_ATTRIBUTE.match(rest):
            rest = rest[attribute.end() :].lstrip()
        shown = re.sub(r"\x00(\d+)\x00", lambda m: literals[int(m.group(1))], declaration)
        decl = re.fullmatch(r"\$\w+(?:\s*=\s*(.+))?", rest, re.S)
        if not decl:
            problems.append(f"the parameter declaration `{shown}` is not plain attributes and a name")
            continue
        default = decl.group(1)
        if default is None:
            continue
        default = re.sub(r"\x00(\d+)\x00", lambda m: literals[int(m.group(1))], default.strip())
        if not _PARAM_DEFAULT.fullmatch(default):
            problems.append(
                f"the parameter default `{default}` is evaluated before the withdrawal "
                "gate; only inert literals may be"
            )
    return problems


def pre_gate_problems(pre_gate):
    """Why code before the withdrawal gate's `throw` could reach AWS first.

    Apart from the param block, comments, `[CmdletBinding()]`,
    `$ErrorActionPreference = "Stop"` and `Set-StrictMode`, nothing may run
    before the gate. Parameter defaults and attribute arguments are evaluated
    while parameters bind, also before the gate, so `param_block_problems`
    holds them to inert literals. A block comment or
    string still open where the gate begins is refused: the gate is then not
    code, and whatever follows it is hidden from this check.
    """
    code, still_open = lex_powershell(pre_gate)
    if still_open:
        return [
            f"a {still_open} is still open where the withdrawal gate begins, so the "
            "gate does not run"
        ]
    param = re.search(r"^\s*param\s*\(", code, re.I | re.M)
    if param:
        depth, at = 0, param.end() - 1
        while at < len(code):
            ch = code[at]
            if ch in "'\"":
                at = code.find(ch, at + 1)
                if at < 0:
                    return ["the param block before the withdrawal gate has an unterminated string"]
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            at += 1
        else:
            return ["the param block before the withdrawal gate is unbalanced"]
        param_problems = param_block_problems(code[param.end() : at])
        code = code[: param.start()] + "\n" + code[at + 1 :]
    problems = list(param_problems) if param else []
    for line in code.splitlines():
        statement = line.strip()
        if statement and not any(p.fullmatch(statement) for p in PRE_GATE_ALLOWED):
            problems.append(
                f"`{statement}` runs before the withdrawal gate; only the param block, "
                "$ErrorActionPreference and Set-StrictMode may, so that the gate stops "
                "the script before anything can call AWS"
            )
    return problems


class AssessmentRoleLeastPrivilegeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = read_script()
        cls.fn_start, cls.fn_stop = function_span(cls.text, POLICY_FUNCTION)
        cls.fn = cls.text[cls.fn_start : cls.fn_stop]
        cls.base = block(cls.text, "base-actions")
        cls.optional = block(cls.text, "optional-actions")
        cls.trust_start, cls.trust_stop = assignment_span(cls.text, "trustPolicy")
        cls.trust = cls.text[cls.trust_start : cls.trust_stop]
        cls.user_start, cls.user_stop = assignment_span(cls.text, "userPolicy")
        cls.user_policy = cls.text[cls.user_start : cls.user_stop]
        cls.tpl_start, cls.tpl_stop = herestring_span(cls.text, "template")
        cls.template = cls.text[cls.tpl_start : cls.tpl_stop]

    # ---------------------------------------------------- no broad managed policy

    def test_no_managed_policy_is_attached(self):
        self.assertFalse(
            "attach-role-policy" in self.text,
            f"{SCRIPT.name} attaches a managed policy to the scanner role. The role "
            "carries one inline least-privilege policy and nothing else.",
        )

    def test_cloudformation_template_attaches_no_managed_policy(self):
        self.assertFalse(
            "ManagedPolicyArns" in self.text,
            f"{SCRIPT.name}'s StackSet template attaches managed policies to the "
            "member-account role. Use the inline Policies: block so every account "
            "gets the same least-privilege grant.",
        )

    def test_broad_managed_policies_are_named_only_in_the_detach_helper(self):
        allowed = block(self.text, "legacy-detach")
        for policy in BROAD_MANAGED_POLICIES:
            with self.subTest(policy=policy):
                quoted = f'"{policy}"'
                self.assertEqual(
                    self.text.count(quoted),
                    allowed.count(quoted),
                    f"{SCRIPT.name} names {quoted} as a value outside the "
                    "legacy-detach helper; the only thing this script may do with a "
                    "broad AWS managed policy is detach it.",
                )
                self.assertFalse(
                    f"iam::aws:policy/{policy}" in self.text,
                    f"{SCRIPT.name} contains a literal ARN for the AWS managed "
                    f"policy {policy}.",
                )

    def test_detach_helper_detaches_every_broad_policy(self):
        allowed = block(self.text, "legacy-detach")
        for policy in ("ReadOnlyAccess", "SecurityAudit", "AWSBillingReadOnlyAccess"):
            with self.subTest(policy=policy):
                self.assertTrue(
                    policy in allowed,
                    f"re-running the script must detach {policy} from an existing role, "
                    "otherwise an upgraded role keeps the old over-broad grant.",
                )
        self.assertTrue("detach-role-policy" in self.text, "nothing detaches the legacy policies.")

    # -------------------------------------------------- assume-role account scope

    def test_every_assume_role_arn_names_a_validated_account(self):
        """A property, not a spelling: the account field is 12 digits or a
        variable whose value was validated to be 12 digits.

        The previous literal `iam::\\*:role` regex tested how a wildcard was
        spelled, so `$anyAccount = "*"` interpolated into the ARN passed it.
        """
        fields = ASSUME_ROLE_ACCOUNT_FIELD.findall(self.text)
        self.assertTrue(fields, "no sts:AssumeRole resource ARN found; has the shape changed?")
        bad = [
            f
            for f in fields
            if not re.fullmatch(r"\d{12}", f) and f not in VALIDATED_ACCOUNT_VARIABLES
        ]
        self.assertEqual(
            bad,
            [],
            f"{SCRIPT.name} builds an assume-role ARN whose account field is "
            f"{bad}. It must be a 12-digit account id or one of "
            f"{sorted(VALIDATED_ACCOUNT_VARIABLES)} — a wildcard, literal or "
            "interpolated, lets the scanner principal into any account carrying a "
            "role of that name.",
        )

    def test_the_account_list_is_validated_to_twelve_digits(self):
        resolver_start, resolver_stop = function_span(self.text, "Resolve-AssumeRoleAccountIds")
        resolver = self.text[resolver_start:resolver_stop]
        self.assertTrue(
            r"'^\d{12}$'" in resolver,
            "Resolve-AssumeRoleAccountIds must reject anything that is not a "
            "12-digit account id; the assume-role ARN check relies on it.",
        )

    def test_assume_role_accounts_are_a_runtime_resolved_parameter(self):
        self.assertTrue(
            "[string[]]$AssumeRoleAccountIds" in self.text,
            "the account list must be a script parameter, not a value fixed at a call site.",
        )
        self.assertTrue(
            "function Resolve-AssumeRoleAccountIds" in self.text,
            "the account list must be resolved at runtime.",
        )
        self.assertTrue(
            "Resource = $assumeRoleResources" in self.text,
            "the scanner user's sts:AssumeRole statement must use the resolved "
            "per-account resource list.",
        )

    # ------------------------------------------------- parameter input validation

    def test_role_name_is_validated(self):
        self.assertRegex(
            self.text,
            r"\[ValidatePattern\('\^\[A-Za-z0-9\+=,\.@_-\]\{1,64\}\$'\)\]\s*\r?\n\s*\[string\]\$RoleName",
            "-RoleName must carry a ValidatePattern of the IAM entity-name charset. "
            "Without it, -RoleName '*' produces arn:aws:iam::<acct>:role/* and lets "
            "the scanner user assume any role, including administrative ones.",
        )

    def test_scanner_principal_arn_is_validated(self):
        match = re.search(
            r"\[ValidatePattern\('([^']+)'\)\]\s*\r?\n\s*\[string\]\$ScannerPrincipalArn",
            self.text,
        )
        self.assertIsNotNone(
            match,
            "-ScannerPrincipalArn must carry a ValidatePattern. Without it "
            "arn:aws:iam::123456789012:root is accepted, which trusts every "
            "principal in that account while the synopsis promises one principal.",
        )
        pattern = match.group(1)
        self.assertTrue(
            r"\d{12}" in pattern and "user|role" in pattern,
            "-ScannerPrincipalArn's pattern must require a 12-digit account and a "
            f"user or role (so ':root' is rejected); got {pattern!r}.",
        )
        compiled = re.compile(pattern)
        for rejected in (
            "arn:aws:iam::123456789012:root",
            "arn:aws:iam::123456789012:role/*",
            "*",
            "arn:aws:iam::*:user/cna-scanner",
        ):
            with self.subTest(rejected=rejected):
                self.assertIsNone(
                    compiled.match(rejected),
                    f"-ScannerPrincipalArn's pattern accepts {rejected!r}.",
                )
        for accepted in ("", "arn:aws:iam::123456789012:user/cna-scanner"):
            with self.subTest(accepted=accepted):
                self.assertIsNotNone(
                    compiled.match(accepted),
                    f"-ScannerPrincipalArn's pattern rejects the legitimate {accepted!r}.",
                )

    # ------------------------------------------------------- the action inventory

    def test_the_policy_function_grants_exactly_the_expected_actions(self):
        """The whole function, not just between the sentinels.

        A statement appended after the optional block but still inside
        New-ScannerPolicyDocument is invisible to a sentinel-scoped check, so
        the inventory is asserted over the function body as a set.
        """
        found = actions(self.fn)
        unexpected = sorted(found - ALL_EXPECTED_ACTIONS)
        missing = sorted(ALL_EXPECTED_ACTIONS - found)
        self.assertEqual(
            (unexpected, missing),
            ([], []),
            f"{POLICY_FUNCTION} grants {unexpected or 'nothing'} that is not in the "
            f"inventory and is missing {missing or 'nothing'} that is. The inventory "
            "is exact: an action a customer grants must be traceable to a call site "
            "in the core's discovery surface.",
        )

    def test_every_action_list_element_is_in_the_inventory(self):
        """Checked element by element, not by pattern.

        `Action = @("*")` carries no service prefix, so an action-token regex
        never sees it. Reading the list elements catches it.
        """
        found = action_list_elements(self.fn)
        bad = sorted(found - ALL_EXPECTED_ACTIONS)
        self.assertEqual(
            bad,
            [],
            f"{POLICY_FUNCTION} lists {bad} in an Action element. Every element must "
            "be an action in the inventory; '*' and '<service>:*' are not.",
        )

    def test_base_block_grants_exactly_the_base_actions(self):
        found = actions(self.base)
        self.assertEqual(
            found,
            set(EXPECTED_BASE_ACTIONS),
            "the unconditional grant is not exactly the base inventory. Extra: "
            f"{sorted(found - set(EXPECTED_BASE_ACTIONS))}; missing: "
            f"{sorted(set(EXPECTED_BASE_ACTIONS) - found)}.",
        )

    def test_optional_block_grants_exactly_the_optional_actions(self):
        found = actions(self.optional)
        self.assertEqual(
            found,
            set(EXPECTED_OPTIONAL_ACTIONS),
            "the switch-gated grant is not exactly the optional inventory. Extra: "
            f"{sorted(found - set(EXPECTED_OPTIONAL_ACTIONS))}; missing: "
            f"{sorted(set(EXPECTED_OPTIONAL_ACTIONS) - found)}.",
        )

    def test_only_keyless_management_role_can_list_accounts(self):
        self.assertRegex(
            self.optional,
            r'if \(\$WithOrganizationEnumeration\) \{\s*\$statements \+= \[ordered\]@\{'
            r'\s*Sid\s*=\s*"EnumerateCustomerOrganization"\s*Effect\s*=\s*"Allow"'
            r'\s*Action\s*=\s*@\("organizations:ListAccounts"\)\s*Resource\s*=\s*@\("\*"\)\s*\}',
        )
        self.assertEqual(self.text.count("-WithOrganizationEnumeration"), 1)
        self.assertRegex(
            self.text,
            r"\$scannerPolicyDocument = New-ScannerPolicyDocument[^\n]*`\n"
            r"(?:[^\n]+`\n)*\s+-WithOrganizationEnumeration:\$ApplianceIdentity",
        )

    def test_every_action_belongs_to_an_allowed_service(self):
        bad = sorted(a for a in actions(self.fn) if a.split(":", 1)[0] not in ALLOWED_SERVICE_PREFIXES)
        self.assertEqual(
            bad,
            [],
            f"{POLICY_FUNCTION} names actions in services this role may not touch: "
            f"{bad}. Allowed service prefixes: {sorted(ALLOWED_SERVICE_PREFIXES)}.",
        )

    def test_no_mutating_or_unexpected_action_is_granted(self):
        verbs = "|".join(MUTATING_VERBS)
        found = {
            a
            for a in actions(self.fn)
            if re.match(rf"[a-z0-9-]+:(?:{verbs})", a) or a.endswith(":*") or a == "*"
        }
        bad = sorted(found - ALL_EXPECTED_ACTIONS)
        self.assertEqual(
            bad,
            [],
            f"the assessment role grants a mutating or wildcard action: {bad}. The "
            "role is read-only because the core's discovery path is read-only: no "
            "collector writes to the assessed account, and the core's "
            "tests/unit/test_discovery_is_read_only.py fails if one ever does.",
        )

    def test_no_statement_sits_outside_the_two_sentinel_blocks(self):
        base_span = span(self.text, "base-actions")
        opt_span = span(self.text, "optional-actions")
        in_function = [m.start() for m in re.finditer(r"^\s*Sid\s*=", self.fn, re.M)]
        inside = [
            off
            for off in in_function
            if base_span[0] <= off + self.fn_start < base_span[1]
            or opt_span[0] <= off + self.fn_start < opt_span[1]
        ]
        self.assertEqual(
            len(in_function),
            len(inside),
            f"{POLICY_FUNCTION} defines {len(in_function) - len(inside)} statement(s) "
            "outside the guard sentinels, where the base/optional split cannot see "
            "them. Every statement belongs in one of the two blocks.",
        )

    def test_no_policy_statement_is_written_anywhere_else(self):
        """Statements exist only in the four places this guard inspects."""
        regions = [
            (self.fn_start, self.fn_stop),
            (self.trust_start, self.trust_stop),
            (self.user_start, self.user_stop),
            (self.tpl_start, self.tpl_stop),
        ]
        stray = [
            m.start()
            for m in re.finditer(r"^\s*Sid\s*[:=]", self.text, re.M)
            if not any(lo <= m.start() < hi for lo, hi in regions)
        ]
        lines = sorted(self.text.count("\n", 0, off) + 1 for off in stray)
        self.assertEqual(
            lines,
            [],
            f"{SCRIPT.name} defines an IAM statement at line(s) {lines}, outside the "
            f"four places this guard inspects ({POLICY_FUNCTION}, $trustPolicy, "
            "$userPolicy, $template). The guard cannot see it, so it is not allowed.",
        )

    # ---------------------------------------------------- the log-content boundary

    def test_each_optional_statement_is_gated_on_its_own_switch(self):
        """Being inside the optional sentinels is not the same as being optional.

        `if ($true) { $statements += ... }` sits in the optional block and is
        granted to every customer, so the gate expression itself is checked.
        """
        gates = re.findall(r"if\s*\(\s*\$(\w+)\s*\)\s*\{", self.optional)
        self.assertEqual(
            set(gates),
            EXPECTED_OPTIONAL_GATES,
            f"the optional grants are gated on {sorted(set(gates))}; expected exactly "
            f"{sorted(EXPECTED_OPTIONAL_GATES)}. A gate that is not one of the "
            "function's switch parameters makes an optional grant unconditional.",
        )
        self.assertEqual(
            len(gates),
            self.optional.count("$statements +="),
            "the optional block adds a statement that is not inside one of its "
            "switch gates.",
        )

    def test_log_reads_are_optional_and_scoped(self):
        for action in ("logs:StartQuery", "logs:GetQueryResults"):
            with self.subTest(action=action):
                self.assertFalse(
                    f'"{action}"' in self.base,
                    f"{action} reads log CONTENT. It must stay behind "
                    "-IncludeFlowLogSummary, not in the unconditional grant.",
                )
        self.assertTrue(
            "[switch]$IncludeFlowLogSummary" in self.text,
            "-IncludeFlowLogSummary must be a switch parameter.",
        )
        # The statement's Resource is the caller-supplied log-group list, never "*".
        match = re.search(
            r'Sid\s*=\s*"QueryVpcFlowLogs".*?Resource\s*=\s*(.+)',
            self.fn,
            re.S,
        )
        self.assertIsNotNone(match, "the QueryVpcFlowLogs statement is gone or was renamed.")
        resource = match.group(1).splitlines()[0].strip()
        self.assertEqual(
            resource,
            "$FlowLogGroupResources",
            "the flow-log query must be granted over the resolved log-group ARNs, "
            f'not {resource}. On Resource "*" it authorises a Logs Insights query '
            "against every log group in the account — application, Lambda, API "
            "Gateway, RDS and CloudTrail logs included.",
        )

    def test_the_flow_log_resource_arn_is_a_scoped_log_group(self):
        arns = re.findall(r'"(arn:[^"]*:logs:[^"]*)"', self.text)
        arns += re.findall(r"'(arn:[^']*:logs:[^']*)'", self.text)
        self.assertTrue(arns, "no CloudWatch Logs resource ARN is built; has the shape changed?")
        for arn in arns:
            with self.subTest(arn=arn):
                self.assertIn(
                    ":log-group:",
                    arn,
                    f"{arn} is not scoped to a log-group resource type.",
                )
                tail = arn.split(":log-group:", 1)[1]
                self.assertNotEqual(
                    tail,
                    "*",
                    f"{arn} matches every log group in the account; scope it with "
                    "-FlowLogGroupNamePrefix.",
                )
                self.assertTrue(
                    "${FlowLogGroupNamePrefix}" in arn or "$FlowLogGroupNamePrefix" in tail or tail != "*",
                    f"{arn} does not use the caller's prefix.",
                )

    def test_optional_collectors_are_switches_and_default_off(self):
        for switch in (
            "[switch]$IncludeFlowLogSummary",
            "[switch]$IncludeCostCollection",
        ):
            with self.subTest(switch=switch):
                self.assertTrue(
                    switch in self.text,
                    f"{switch} must be a switch parameter; a switch is off unless passed.",
                )
        self.assertFalse(
            re.search(r"\[switch\]\$Include\w+\s*=\s*\$true", self.text),
            "an optional collector switch defaults to $true; it must be off unless passed.",
        )

    # ------------------------------------------------------------- trust policies

    def test_powershell_trust_policy_trusts_exactly_the_parameter(self):
        self.assertRegex(
            self.trust,
            r"Principal\s*=\s*@\{\s*AWS\s*=\s*\$ScannerPrincipalArn\s*\}",
            "the role's trust policy must name exactly $ScannerPrincipalArn as its "
            f"principal; got:\n{self.trust}",
        )
        self.assertNotIn(
            ":root",
            self.trust,
            "the trust policy names an account root, which trusts every principal "
            "in that account, not the one scanner principal.",
        )
        self.assertNotRegex(
            self.trust,
            r"AWS\s*=\s*[\"']\*[\"']",
            "the trust policy trusts '*' — any AWS principal anywhere.",
        )

    def test_powershell_trust_policy_requires_the_external_id(self):
        self.assertIn(
            '"sts:ExternalId"',
            self.trust,
            "the role's trust policy has no sts:ExternalId condition. Without it the "
            "role is exposed to the confused-deputy problem the external ID exists "
            "to prevent.",
        )

    def test_template_trust_policy_trusts_exactly_the_parameter(self):
        self.assertIn(
            "AWS: !Ref ScannerPrincipalArn",
            self.template,
            "the StackSet template's trust policy must name exactly the "
            "ScannerPrincipalArn parameter as its principal.",
        )
        self.assertNotIn(
            ":root",
            self.template,
            "the StackSet template trusts an account root in every member account.",
        )
        self.assertNotRegex(
            self.template,
            r"AWS:\s*[\"']?\*[\"']?\s*$",
            "the StackSet template trusts '*' in every member account.",
        )

    def test_template_trust_policy_requires_the_external_id(self):
        self.assertIn(
            "sts:ExternalId: !Ref ExternalId",
            self.template,
            "the StackSet template's trust policy has no sts:ExternalId condition, so "
            "the member-account roles are weaker than the management-account one.",
        )

    # ------------------------------------------------------- the StackSet template

    def test_the_stackset_template_parses_as_yaml_and_json(self):
        """A template defect would otherwise surface only during a customer's
        StackSet operation, in their management account."""
        rendered = self.template
        # Substitute the PowerShell interpolations the template carries, with
        # values of the same shape the script produces.
        rendered = rendered.replace("$script:ScannerPolicyName", "cna-assessment-discovery")
        rendered = rendered.replace(
            "$policyJson",
            json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Sid": "QueryVpcFlowLogs",
                            "Effect": "Allow",
                            "Action": sorted(EXPECTED_OPTIONAL_ACTIONS)[:1],
                            "Resource": [
                                "arn:${AWS::Partition}:logs:*:${AWS::AccountId}"
                                ":log-group:/aws/vpc/flow-logs*"
                            ],
                        }
                    ],
                },
                separators=(",", ":"),
            ),
        )
        leftover = re.findall(r"\$[A-Za-z_][\w:]*", rendered)
        self.assertEqual(
            leftover,
            [],
            f"the template carries PowerShell interpolations this guard does not "
            f"substitute ({leftover}); extend the substitution so the YAML check "
            "stays honest.",
        )

        class CfnLoader(yaml.SafeLoader):
            pass

        def multi(loader, tag_suffix, node):
            if isinstance(node, yaml.ScalarNode):
                return {"Fn::" + tag_suffix: loader.construct_scalar(node)}
            if isinstance(node, yaml.SequenceNode):
                return {"Fn::" + tag_suffix: loader.construct_sequence(node)}
            return {"Fn::" + tag_suffix: loader.construct_mapping(node)}

        CfnLoader.add_multi_constructor("!", multi)

        try:
            doc = yaml.load(rendered, Loader=CfnLoader)
        except yaml.YAMLError as exc:  # pragma: no cover - the failure path
            raise AssertionError(f"the StackSet template is not valid YAML: {exc}") from exc

        props = doc["Resources"]["ScannerRole"]["Properties"]
        policy = props["Policies"][0]["PolicyDocument"]
        self.assertIsInstance(
            policy,
            dict,
            "the inline PolicyDocument did not survive the YAML round trip.",
        )
        body = policy.get("Fn::Sub", policy)
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except json.JSONDecodeError as exc:  # pragma: no cover - the failure path
                raise AssertionError(
                    f"the embedded inline policy is not valid JSON: {exc}"
                ) from exc
        self.assertEqual(body["Version"], "2012-10-17")
        self.assertTrue(body["Statement"], "the embedded inline policy has no statements.")

    def test_the_external_id_never_travels_on_a_command_line(self):
        self.assertNotIn(
            "ParameterValue=$ExternalId",
            self.text,
            "the external ID is passed as a CLI argument, where it lands in shell "
            "history and process listings. Pass --parameters file://… instead.",
        )
        self.assertIn(
            '$parameters = @("--parameters", "file://$parameterFile")',
            self.text,
            "StackSet parameters must be passed through a temp file, like the "
            "policy and trust documents.",
        )

    def test_stackset_calls_are_ones_aws_accepts(self):
        self.assertEqual(stackset_call_problems(self.text), [])

    def test_a_targeted_update_is_refused(self):
        anchor = '"--permission-model", "SERVICE_MANAGED",\n'
        at = self.text.find('"update-stack-set"')
        stop = self.text.find(anchor, at) + len(anchor)
        self.assertGreater(stop, at)
        for targets in ('"--regions", $Region,', '"--deployment-targets", "OrganizationalUnitIds=r-ab12",'):
            with self.subTest(targets=targets):
                targeted = self.text[:stop] + "                    " + targets + "\n" + self.text[stop:]
                problems = stackset_call_problems(targeted)
                self.assertTrue(any("update-stack-set" in p for p in problems), problems)

    def test_instance_check_prints_nothing_when_clean(self):
        # The hint says "this must print nothing"; the default JSON output prints [].
        line = next((ln for ln in self.text.splitlines() if "$pending = " in ln), "")
        self.assertIn("list-stack-instances", line)
        self.assertIn("--output text", line)

    def test_withdrawal_rerun_keeps_every_original_argument(self):
        begin = self.text.find("guard:withdrawn-switches-begin")
        message = self.text[begin : self.text.find("guard:withdrawn-switches-end", begin)]
        for name in ("-RoleName", "-AssumeRoleAccountIds", "-ExternalId", "-SkipAccessKey",
                     "-Region", "-AwsProfile", "-OrganizationalUnitIds"):
            with self.subTest(argument=name):
                self.assertIn(name, message)

    def test_withdrawal_rerun_pins_the_scanner_user_account_list(self):
        begin = self.text.find("guard:withdrawn-switches-begin")
        message = self.text[begin : self.text.find("guard:withdrawn-switches-end", begin)]
        self.assertIn("get-user-policy", message)
        self.assertIn("cna-assessment-scanner", message)

    def test_update_of_an_empty_stackset_warns_with_the_create_command(self):
        at = self.text.find('"update-stack-set"')
        branch = self.text[self.text.rfind("if ($existing)", 0, at) : at]
        self.assertIn('"list-stack-instances"', branch)
        self.assertIn(".Count -eq 0", branch)
        self.assertIn("aws cloudformation create-stack-instances --stack-set-name $stackSetName", branch)

    def test_root_default_applies_only_on_creation_and_report_is_truthful(self):
        roots = self.text.find('"list-roots"')
        update = self.text.find('"update-stack-set"')
        create = self.text.find('"create-stack-set"')
        self.assertEqual(self.text.count('"list-roots"'), 1, "the root default is resolved in one place")
        self.assertTrue(update < roots < create, "the organization-root default must be resolved only on creation")
        self.assertIn("organizational_units  = $reportOrganizationalUnits", self.text)
        self.assertNotIn("organizational_units  = $OrganizationalUnitIds", self.text)
        self.assertIn('"OrganizationalUnitId"', self.text[: update])

    def test_an_instance_without_an_ou_makes_the_targets_unknown(self):
        update = self.text.find('"update-stack-set"')
        before = self.text[self.text.rfind("if ($existing)", 0, update) : update]
        # Instances lacking OrganizationalUnitId must not be dropped silently:
        # they are kept as $null, and any $null leaves the answer "unknown".
        self.assertIn('$stackSetTargets = "unknown"', before)
        self.assertIn("[string]$ouProperty.Value } else { $null }", before)
        guard = before.find("if (@($instanceOus | Where-Object { -not $_ }).Count -eq 0)")
        assigned = before.find("$stackSetTargets = @($instanceOus | Sort-Object -Unique)")
        self.assertGreater(guard, -1)
        self.assertGreater(assigned, guard)
        self.assertEqual(before.count("$stackSetTargets = @("), 1)

    def test_update_preserves_the_auto_deployment_setting(self):
        # Creation sets it once; an update must not overwrite an operator's change.
        calls = stackset_calls(self.text)
        self.assertNotIn('"--auto-deployment"', calls["update-stack-set"])
        self.assertIn('"--auto-deployment"', calls["create-stack-set"])

    def test_pre_update_warnings_never_advise_creating_instances(self):
        update = self.text.find('"update-stack-set"')
        before = self.text[self.text.rfind("if ($existing)", 0, update) : update]
        warnings = [ln for ln in before.splitlines() if "Write-" in ln]
        for line in warnings:
            self.assertNotIn("create-stack-instances", line)
        self.assertTrue(any("no stack instances tracked" in ln for ln in warnings))

    def test_create_hint_warns_about_retained_stacks(self):
        line = next(ln for ln in self.text.splitlines() if "Write-" in ln and "$createInstancesHint" in ln)
        self.assertIn("retain", line)
        self.assertIn("aws iam get-role-policy --role-name $RoleName --policy-name cna-assessment-discovery", line)

    def test_account_id_examples_are_quoted(self):
        # Unquoted, PowerShell binds 012345678901 as a number and drops the zero.
        for text in (self.text, README.read_text(encoding="utf-8")):
            self.assertIsNone(re.search(r"-AssumeRoleAccountIds \d", text))

    def test_create_instances_hint_waits_for_a_successful_update(self):
        update = self.text.find('"update-stack-set"')
        before = self.text[self.text.rfind("if ($existing)", 0, update) : update]
        # A failed lookup is not a confirmed zero.
        self.assertIn("$confirmedNoInstances = $instanceLookupOk -and", before)
        self.assertIn("if ($confirmedNoInstances)", before)
        # Built before the update, never printed there.
        for line in before.splitlines():
            if "Write-" in line:
                self.assertNotIn("create-stack-instances --stack-set-name", line)
                self.assertNotIn("$createInstancesHint", line)
        succeeded = self.text.find("StackSet operation succeeded.")
        printed = self.text.find("$createInstancesHint", succeeded)
        self.assertGreater(succeeded, update)
        self.assertGreater(printed, succeeded, "the create hint must be printed only after SUCCEEDED")
        self.assertEqual(
            [ln.strip() for ln in self.text.splitlines() if "Write-" in ln and "$createInstancesHint" in ln],
            [ln.strip() for ln in self.text[succeeded:].splitlines() if "Write-" in ln and "$createInstancesHint" in ln],
        )

class KeylessSetupTests(unittest.TestCase):
    FIXTURE = r"""
$ErrorActionPreference = 'Stop'
$global:ProgressPreference = 'SilentlyContinue'
function global:Start-Sleep {}
function global:aws {
    $global:LASTEXITCODE = 0
    switch ("$($args[0]) $($args[1])") {
        'sts get-caller-identity' {
            '{"Account":"111111111111","Arn":"arn:aws:iam::111111111111:role/operator"}'
        }
        'organizations describe-organization' {
            if ($env:CNA_SETUP_CASE -eq 'standalone') {
                $global:LASTEXITCODE = 254
                'An error occurred (AWSOrganizationsNotInUseException) when calling the DescribeOrganization operation: fixture'
                return
            }
            $master = if ($env:CNA_SETUP_CASE -eq 'member') { '333333333333' } else { '111111111111' }
            '{"Organization":{"MasterAccountId":"' + $master + '"}}'
        }
        'iam get-role' {
            if ($env:CNA_SETUP_CASE -eq 'standalone') {
                $global:LASTEXITCODE = 254
                'An error occurred (NoSuchEntity) when calling the GetRole operation: fixture'
                return
            }
            $path = if ($env:CNA_SETUP_CASE -eq 'non-root') { '/legacy/' } else { '/' }
            @{ Role = @{ Path = $path; Arn = "arn:aws:iam::111111111111:role${path}CNA-Assessment-Scanner" } } |
                ConvertTo-Json -Compress
        }
        'cloudformation describe-stack-set' { '{"StackSet":{"StackSetName":"cna-assessment-scanner-role"}}' }
        'cloudformation list-stack-instances' {
            $status = if ($env:CNA_SETUP_CASE -eq 'stale') { 'OUTDATED' } else { 'CURRENT' }
            Write-Host "fixture:instances:$status"
            '{"Summaries":[{"Account":"333333333333","Region":"us-east-1","Status":"' + $status + '","OrganizationalUnitId":"ou-test-12345678"}]}'
        }
        'cloudformation describe-stack-instance' {
            if ($args -notcontains 'StackInstance.ParameterOverrides[].ParameterKey') {
                throw 'Expected to query parameter names only'
            }
            Write-Host 'fixture:override-keys-checked'
            if ($env:CNA_SETUP_CASE -eq 'override') { '["ExternalId"]' } else { 'null' }
        }
        'organizations enable-aws-service-access' { Write-Host 'fixture:write:trusted-access'; '{}' }
        'cloudformation update-stack-set' {
            if (@($args | Where-Object { $_ -eq '--parameters' }).Count -ne 1) {
                throw 'Expected one StackSet --parameters argument'
            }
            Write-Host 'fixture:write:stackset'
            '{"OperationId":"fixture"}'
        }
        'cloudformation describe-stack-set-operation' {
            $status = if ($env:CNA_SETUP_CASE -eq 'failed') { 'FAILED' } else { 'SUCCEEDED' }
            Write-Host "fixture:operation:$status"
            '{"StackSetOperation":{"Status":"' + $status + '"}}'
        }
        'iam create-role' { Write-Host 'fixture:write:create-entry'; '{}' }
        'iam update-assume-role-policy' { Write-Host 'fixture:write:entry-trust'; '{}' }
        'iam list-attached-role-policies' { '{"AttachedPolicies":[]}' }
        'iam list-role-policies' { '{"PolicyNames":[]}' }
        'iam put-role-policy' { Write-Host 'fixture:write:entry-policy'; '{}' }
        'organizations list-accounts' {
            '{"Accounts":[{"Id":"111111111111","Name":"entry","Status":"ACTIVE"},{"Id":"333333333333","Name":"target","Status":"ACTIVE"},{"Id":"444444444444","Name":"untargeted","Status":"ACTIVE"}]}'
        }
        default { throw "Unexpected fixture call: $($args[0]) $($args[1])" }
    }
}
$options = @{
    ApplianceIdentity = $true
    ScannerPrincipalArn = 'arn:aws:iam::222222222222:role/cna-dev-use1-ecs-api-task'
    ExternalId = 'cna-fixture-' + ('a' * 32)
    OrganizationWide = $env:CNA_SETUP_CASE -in @('stale', 'failed', 'override', 'current')
    ReplaceExistingTrust = $env:CNA_SETUP_CASE -ne 'no-consent'
    ReportDirectory = $env:CNA_SETUP_REPORT
}
try {
    & $env:CNA_SETUP_SCRIPT @options
    exit 0
} catch {
    [Console]::Error.WriteLine($_.Exception.Message)
    exit 1
}
"""

    def run_setup(self, case):
        executable = shutil.which("pwsh")
        if not executable:
            self.skipTest("pwsh is required for the offline scanner setup fixture")
        encoded = base64.b64encode(self.FIXTURE.encode("utf-16-le")).decode("ascii")
        with tempfile.TemporaryDirectory() as tmp:
            return subprocess.run(
                [executable, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                cwd=tmp,
                env={
                    **os.environ,
                    "PATH": "",
                    "CNA_SETUP_CASE": case,
                    "CNA_SETUP_SCRIPT": str(SCRIPT.resolve()),
                    "CNA_SETUP_REPORT": tmp,
                },
                capture_output=True,
                encoding="utf-8",
                timeout=30,
                check=False,
            )

    def test_bad_entry_role_or_unacknowledged_cutover_writes_nothing(self):
        for case, message in (
            ("member", "standalone account or the customer management account"),
            ("non-root", "not at the required root-path ARN"),
            ("no-consent", "-ReplaceExistingTrust"),
        ):
            with self.subTest(case=case):
                result = self.run_setup(case)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(message, result.stderr)
                self.assertNotIn("fixture:write:", result.stdout)

    def test_partial_member_rollout_stops_before_changing_entry_trust(self):
        for case in ("failed", "stale", "override"):
            with self.subTest(case=case):
                result = self.run_setup(case)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Keyless cutover incomplete", result.stderr)
                self.assertIn("fixture:write:stackset", result.stdout)
                self.assertNotIn("fixture:write:entry-trust", result.stdout)
                self.assertNotIn("Values for the Add Cloud Connection form", result.stdout)
                if case == "override":
                    self.assertIn("scanner parameter overrides remain", result.stderr)
                    self.assertIn("fixture:instances:CURRENT", result.stdout)

    def test_current_member_rollout_allows_the_entry_role_cutover(self):
        result = self.run_setup("current")
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        succeeded = result.stdout.index("fixture:operation:SUCCEEDED")
        current = result.stdout.index("fixture:instances:CURRENT", succeeded)
        overrides = result.stdout.index("fixture:override-keys-checked", current)
        update = result.stdout.index("fixture:write:entry-trust")
        self.assertLess(overrides, update)
        self.assertIn("Appliance identity (no access key)", result.stdout)
        self.assertIn("2 active account(s) with the keyless role configured", result.stdout)

    def test_standalone_setup_creates_the_root_role_without_an_org(self):
        result = self.run_setup("standalone")
        self.assertEqual(result.returncode, 0, result.stderr[-1500:])
        self.assertIn("fixture:write:create-entry", result.stdout)
        self.assertNotIn("fixture:write:stackset", result.stdout)


class WithdrawnSecurityCollectionTests(unittest.TestCase):
    """AWS #151: the security-findings grant is gone and cannot quietly return.

    `-IncludeSecurityCollection` granted Security Hub, GuardDuty and AWS Config
    finding reads on Resource "*" for a core collector that nothing calls, and
    the StackSet path could push that grant to every member account. The
    negative cases below are the regressions this guard exists to refuse.
    """

    @classmethod
    def setUpClass(cls):
        cls.text = read_script()

    def assert_refused(self, text, fragment):
        problems = withdrawn_security_problems(text)
        self.assertTrue(
            any(fragment in p for p in problems),
            f"expected a problem mentioning {fragment!r}; got {problems}",
        )

    def test_the_script_carries_no_security_findings_grant(self):
        self.assertEqual(
            withdrawn_security_problems(self.text),
            [],
            f"{SCRIPT.name} still carries part of the withdrawn security-findings "
            "grant (AWS #151). No core collector calls those APIs, so the grant is "
            "a standing read of the customer's security findings.",
        )

    def test_no_withdrawn_service_is_on_the_allowlist(self):
        self.assertFalse(set(WITHDRAWN_SECURITY_PREFIXES) & ALLOWED_SERVICE_PREFIXES)
        self.assertFalse(set(WITHDRAWN_SECURITY_ACTIONS) & ALL_EXPECTED_ACTIONS)

    def test_a_restored_statement_is_refused(self):
        restored = self.text.replace(
            "    # --- guard:optional-actions-end ---",
            "    if ($WithCostCollection) {\n"
            '        $statements += [ordered]@{ Sid = "Findings"; Effect = "Allow";'
            ' Action = @("guardduty:GetFindings"); Resource = @("*") }\n'
            "    }\n"
            "    # --- guard:optional-actions-end ---",
        )
        self.assertNotEqual(restored, self.text)
        self.assert_refused(restored, "guardduty:GetFindings")

    def test_a_service_wildcard_is_refused(self):
        self.assert_refused(self.text + '\n# "securityhub:*"\n', "securityhub:*")

    def test_the_old_function_switch_is_refused(self):
        self.assert_refused(
            self.text + "\n# -WithSecurityCollection:$x\n", "WithSecurityCollection"
        )

    def test_a_gate_that_no_longer_throws_is_refused(self):
        start, stop = span(self.text, "withdrawn-switches")
        neutered = (
            self.text[:start]
            + '\nif ($IncludeSecurityCollection) {\n    Write-Warn "ignored"\n}\n'
            + self.text[stop:]
        )
        self.assert_refused(neutered, "withdrawn-switches block must be exactly")

    def test_a_second_use_of_the_switch_is_refused(self):
        reused = self.text + "\n$x = [bool]$IncludeSecurityCollection\n"
        self.assert_refused(reused, "it may appear only")

    def test_a_visible_switch_is_refused(self):
        visible = re.sub(r"\[Parameter\(\s*DontShow\s*=\s*\$true\s*\)\]\s*", "", self.text, count=1)
        self.assertNotEqual(visible, self.text)
        self.assert_refused(visible, "hidden")

    def test_a_gate_after_the_functions_is_refused(self):
        start, stop = span(self.text, "withdrawn-switches")
        begin = "# --- guard:withdrawn-switches-begin ---"
        end = "# --- guard:withdrawn-switches-end ---"
        gate = self.text[start - len(begin) : stop + len(end)]
        moved = self.text.replace(gate, "", 1) + "\n" + gate + "\n"
        self.assert_refused(moved, "after a function is defined")

    def insert_before_gate(self, statement):
        anchor = "Set-StrictMode -Version Latest\n"
        self.assertEqual(self.text.count(anchor), 1)
        return self.text.replace(anchor, anchor + statement + "\n", 1)

    def test_the_pre_gate_code_is_only_the_allowed_statements(self):
        gate_at = self.text.find("# --- guard:withdrawn-switches-begin ---")
        self.assertEqual(pre_gate_problems(self.text[:gate_at]), [])

    def test_a_direct_aws_call_before_the_gate_is_refused(self):
        self.assert_refused(
            self.insert_before_gate("aws sts get-caller-identity"),
            "`aws sts get-caller-identity` runs before the withdrawal gate",
        )

    def test_an_invoke_aws_call_before_the_gate_is_refused(self):
        self.assert_refused(
            self.insert_before_gate('$caller = Invoke-Aws @("sts", "get-caller-identity")'),
            "Invoke-Aws",
        )

    def test_a_call_chained_onto_an_allowed_statement_is_refused(self):
        chained = self.text.replace(
            "Set-StrictMode -Version Latest\n",
            "Set-StrictMode -Version Latest; & aws sts get-caller-identity\n",
            1,
        )
        self.assertNotEqual(chained, self.text)
        self.assert_refused(chained, "runs before the withdrawal gate")

    def test_a_commented_call_before_the_gate_is_accepted(self):
        commented = self.insert_before_gate(
            "# aws sts get-caller-identity\n<# Invoke-Aws @('sts') #>"
        )
        self.assertEqual(withdrawn_security_problems(commented), [])

    def test_all_actions_and_service_wildcards_are_refused(self):
        # None of these names a withdrawn prefix, yet each grants its reads.
        at = self.text.find('Action   = @("ec2:DescribeRegions")')
        self.assertGreater(at, -1)
        for replacement in (
            'Action   = "*"',
            'Action   = "*:*"',
            "Action   = '*:Get*'",
            'Action   = "?uardduty:Get*"',
            'Action   = @("ec2:DescribeRegions", "*")',
            'Action   = @("*:Get*")',
            'NotAction = @("ec2:DescribeRegions")',
        ):
            with self.subTest(replacement=replacement):
                mutated = self.text.replace('Action   = @("ec2:DescribeRegions")', replacement, 1)
                problems = withdrawn_security_problems(mutated)
                self.assertTrue(
                    any("matches every service" in p or "NotAction" in p for p in problems), problems
                )

    def test_a_wildcard_in_the_stackset_template_is_refused(self):
        anchor = "Action: sts:AssumeRole"
        self.assertEqual(self.text.count(anchor), 1)
        for replacement in ('Action: "*"', "Action: ['*:*']", "NotAction: sts:AssumeRole"):
            with self.subTest(replacement=replacement):
                self.assertNotEqual(withdrawn_security_problems(self.text.replace(anchor, replacement)), [])

    def test_a_scalar_question_mark_wildcard_action_is_refused(self):
        # IAM's `?` matches one character: this is guardduty:GetFindings.
        scalar = self.text + '\n$s = [ordered]@{ Action = "guardduty:?etFindings"; Resource = "*" }\n'
        self.assert_refused(scalar, "guardduty:?")

    def gate_throwing(self, operand):
        start, stop = span(self.text, "withdrawn-switches")
        return (
            self.text[:start]
            + f"\nif ($IncludeSecurityCollection) {{\n    throw {operand}\n}}\n"
            + self.text[stop:]
        )

    def test_typographic_quotes_in_the_throw_operand_are_refused(self):
        # PowerShell closes "..." at “ ” „ and '...' at ‘ ’ ‚ ‛, so each operand
        # below is two strings joined around a call to AWS.
        for operand in (
            '("AWS #151 \u201c + (aws sts get-caller-identity) + \u201d end")',
            "('AWS #151 \u2018 + (aws sts get-caller-identity) + \u2019 end')",
        ):
            with self.subTest(operand=operand):
                self.assert_refused(self.gate_throwing(operand), "withdrawn-switches block must be exactly")

    def test_a_plain_throw_operand_is_accepted(self):
        self.assertEqual(withdrawn_security_problems(self.gate_throwing("('AWS #151 ' + \"withdrawn\")")), [])

    def test_a_parameter_default_that_runs_code_is_refused(self):
        anchor = '[string]$Region = "us-east-1",'
        self.assertEqual(self.text.count(anchor), 1)
        for default in (
            "$(aws sts get-caller-identity)",
            "(Invoke-Aws @('sts', 'get-caller-identity'))",
            '"$(aws configure get region)"',
            '"us-\u201d + (aws sts get-caller-identity) + \u201ceast-1"',
        ):
            with self.subTest(default=default):
                mutated = self.text.replace(anchor, f"[string]$Region = {default},", 1)
                self.assert_refused(mutated, "is evaluated before the withdrawal gate")

    def test_a_script_block_attribute_is_refused(self):
        anchor = '[string]$Region = "us-east-1",'
        mutated = self.text.replace(
            anchor, "[ValidateScript({ aws sts get-caller-identity; $true })]\n    " + anchor, 1
        )
        self.assert_refused(mutated, "is not plain attributes and a name")

    def test_a_call_after_the_param_block_on_its_line_is_refused(self):
        closed = self.text.replace(
            '    [string]$ReportDirectory = ".reports/assessment"\n)\n',
            '    [string]$ReportDirectory = ".reports/assessment"\n) aws sts get-caller-identity\n',
            1,
        )
        self.assertNotEqual(closed, self.text)
        self.assert_refused(closed, "runs before the withdrawal gate")

    def guard_block(self):
        begin = "# --- guard:withdrawn-switches-begin ---"
        end = "# --- guard:withdrawn-switches-end ---"
        start, stop = self.text.find(begin), self.text.find(end) + len(end)
        self.assertGreater(start, 0)
        return self.text[start:stop]

    def test_a_lowercase_switch_without_the_gate_is_refused(self):
        # PowerShell names are case-insensitive: this is still the switch, now
        # with nothing stopping the script when it is passed.
        renamed = self.text.replace(self.guard_block(), "", 1).replace(
            "$IncludeSecurityCollection", "$includesecuritycollection"
        )
        self.assertNotIn("$IncludeSecurityCollection", renamed)
        self.assert_refused(renamed, "guard:withdrawn-switches sentinels")

    def test_a_braced_or_scoped_use_of_the_switch_is_refused(self):
        for use in ("${IncludeSecurityCollection}", "$script:includeSecurityCollection"):
            with self.subTest(use=use):
                self.assert_refused(self.text + f"\n$x = [bool]{use}\n", "it may appear only")

    def test_a_command_substitution_in_the_message_is_refused(self):
        start, stop = span(self.text, "withdrawn-switches")
        substituted = (
            self.text[:start]
            + '\nif ($IncludeSecurityCollection) {\n'
            + '    throw ("AWS #151 $(aws sts get-caller-identity)")\n}\n'
            + self.text[stop:]
        )
        self.assert_refused(substituted, "throw <string literals>")

    def test_a_variable_in_the_message_is_refused(self):
        start, stop = span(self.text, "withdrawn-switches")
        expanded = (
            self.text[:start]
            + '\nif ($IncludeSecurityCollection) { throw "AWS #151 " + "$env:X" }\n'
            + self.text[stop:]
        )
        self.assert_refused(expanded, "throw <string literals>")

    def test_an_inert_single_quoted_message_is_accepted(self):
        start, stop = span(self.text, "withdrawn-switches")
        quoted = (
            self.text[:start]
            + "\nif ($IncludeSecurityCollection) { throw 'AWS #151 $(not run)' + \"done\" }\n"
            + self.text[stop:]
        )
        self.assertEqual(withdrawn_security_problems(quoted), [])

    def test_a_gate_inside_a_block_comment_is_refused(self):
        block = self.guard_block()
        wrapped = self.text.replace(block, "<#\n" + block + "\n#>", 1)
        self.assertNotEqual(wrapped, self.text)
        self.assert_refused(wrapped, "guard:withdrawn-switches sentinels")

    def test_a_gate_body_inside_a_block_comment_is_refused(self):
        start, stop = span(self.text, "withdrawn-switches")
        hidden = self.text[:start] + "\n<#" + self.text[start:stop] + "#>\n" + self.text[stop:]
        self.assert_refused(hidden, "withdrawn-switches block must be exactly")

    def test_a_block_comment_open_at_the_gate_is_refused(self):
        for pre_gate, fragment in (
            ("param()\n<#\n", "block comment is still open"),
            ('param()\n$x = @"\n', "string is still open"),
        ):
            with self.subTest(fragment=fragment):
                problems = pre_gate_problems(pre_gate)
                self.assertTrue(any(fragment in p for p in problems), problems)

    def test_removing_the_switch_entirely_is_accepted(self):
        start, stop = span(self.text, "withdrawn-switches")
        begin = "# --- guard:withdrawn-switches-begin ---"
        end = "# --- guard:withdrawn-switches-end ---"
        removed = self.text.replace(self.text[start - len(begin) : stop + len(end)], "", 1)
        removed = re.sub(
            r"\[Parameter\(\s*DontShow\s*=\s*\$true\s*\)\]\s*\[switch\]\$IncludeSecurityCollection,",
            "",
            removed,
        )
        self.assertEqual(withdrawn_security_problems(removed), [])


if __name__ == "__main__":
    unittest.main()
