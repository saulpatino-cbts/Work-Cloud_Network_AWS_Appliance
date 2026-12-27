"""Guard: the opt-in ALB -> web TLS mode is wired end to end (AWS #180).

Background. The ALB -> web hop was the one plaintext hop left inside the VPC
(AWS ARCH-06 / #75, accepted risk): closing it needed the core `cna:web-*`
image to terminate TLS. Core CORE #251 (Work-Cloud_Network_Core#303) added
CNA_WEB_TLS_MODE: `off` (default, unset or blank) keeps plain HTTP;
`self-signed` generates an in-memory ECDSA P-256, 30-day self-signed
certificate at every container start and serves HTTPS on the same PORT,
/api/health included; any other value makes the container exit 1. The ALB does
not validate target certificates — "The load balancer does not validate these
certificates. Therefore, you can use self-signed certificates or certificates
that have expired."
https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-target-groups.html
(retrieved 2026-12-21).

This repository's half is `var.web_tls_mode`. Four things must agree with the
one variable or the web tier goes dark (the container serves one protocol and
the ALB or ECS probes it with the other) or the variable becomes a lie:

1. The variable is declared in `modules/compute` and in both workload roots
   with `type = string`, `default = "off"`, `nullable = false` and the
   validation `contains(["off", "self-signed"], var.web_tls_mode)` — exactly
   the values the image accepts, so a typo fails at plan rather than as a
   crash-looping container. The default is `off` everywhere: an existing
   install plans no change to its target group or listener.
2. Both workload roots pass `web_tls_mode = var.web_tls_mode` to the module.
3. `modules/compute/locals.tf` derives everything from it: `web_tls_enabled`,
   `web_target_protocol` (HTTPS / HTTP), `web_target_protocol_version`
   (`"HTTP1"` — the container's forwarder offers no ALPN / HTTP/2),
   `web_target_type`, `web_target_group_identity` (every argument the provider
   replaces the group for), `web_target_group_name` (`<prefix>-web` or
   `<prefix>-tls` in the default shape — port 3000, HTTP1, ip — and
   `<prefix>-<7 hex of sha1(identity)>` otherwise, so a replacement never
   reuses the old name), and
   `web_container_health_command` (an HTTPS probe with
   `rejectUnauthorized:false` when self-signed, the pre-#180 command when off).
4. `aws_lb_target_group.web` takes name, protocol, protocol_version and the
   health-check protocol from those locals, and port, target_type and vpc_id
   from the same sources as the identity (ip_address_type and name_prefix
   unset), and carries
   `create_before_destroy = true`, so flipping the mode creates the new target
   group and moves the listener rule onto it before the old one is deleted
   (AWS refuses to delete a target group an action still references). The web
   task definition's container health check uses the local command. A lifecycle
   precondition refuses `self-signed` with port 3001 (as `web_target_port` or
   as PORT in `web_environment`): the core reserves 127.0.0.1:3001 for its
   loopback Next.js server in that mode and exits on start.
5. CNA_WEB_TLS_MODE is set in exactly one place: the compute module's
   `web_environment`, last in the merge (so a caller's `web_environment` can
   not override it), from `var.web_tls_mode`. Never in the api environment —
   the api is reached over Service Connect, never through this target group —
   and never as a literal anywhere else in the tree.
6. README.md documents the opt-in and CLAUDE.md lists the env var in the
   runtime contract.
7. Every workload plan (210 x3, 330, 350, 360) passes the raw
   `vars.CNA_WEB_TLS_MODE` and resolves it in bash with an exact,
   case-sensitive `=`, so only the literal `self-signed` opts in;
   `ResolverTests` runs that resolver, `SELF-SIGNED` included.

What this does NOT prove: that a real plan or apply succeeds, that the image in
ECR was built at or after CORE #251, that targets turn healthy, or that the
container logs its single `[cna-web] CNA_WEB_TLS_MODE=self-signed: TLS on` line. Those are live-only and are
listed in README.md. `test_service_connect_tls.py` independently asserts that
the target group's protocols are the local and never a literal.
"""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_web_tls_floor as tls_floor  # noqa: E402
import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM = ROOT / "infra" / "terraform"
MODULE = TERRAFORM / "modules" / "compute"
ROOTS = (
    TERRAFORM / "environments" / "dev" / "workload",
    TERRAFORM / "environments" / "prod" / "workload",
)
README = ROOT / "README.md"
CLAUDE = ROOT / "CLAUDE.md"

VARIABLE = "web_tls_mode"
ENV_NAME = "CNA_WEB_TLS_MODE"
CONDITION = 'contains(["off", "self-signed"], var.web_tls_mode)'

VARIABLE_HEADER = re.compile(r'(?m)^[ \t]*variable[ \t]+"(?P<name>[^"]+)"[ \t]*\{')
MODULE_HEADER = re.compile(r'(?m)^[ \t]*module[ \t]+"(?P<name>[^"]+)"[ \t]*\{')
RESOURCE_HEADER = re.compile(
    r'(?m)^[ \t]*resource[ \t]+"(?P<type>[^"]+)"[ \t]+"(?P<name>[^"]+)"[ \t]*\{'
)
LOCALS_HEADER = re.compile(r"(?m)^[ \t]*locals[ \t]*\{")
BLOCK_HEADER = re.compile(r"(?m)^[ \t]*(?P<name>[A-Za-z_][A-Za-z0-9_]*)[ \t]*\{")

#: The locals, whitespace-collapsed, that tie the mode to everything else.
REQUIRED_LOCALS = (
    'web_tls_enabled = var.web_tls_mode == "self-signed"',
    'web_target_protocol = local.web_tls_enabled ? "HTTPS" : "HTTP"',
    'web_target_protocol_version = "HTTP1"',
    'web_target_type = "ip"',
    "web_target_group_identity = { port = var.web_target_port "
    "protocol = local.web_target_protocol "
    "protocol_version = local.web_target_protocol_version "
    "target_type = local.web_target_type vpc_id = var.vpc_id }",
    "web_target_group_default_shape = ( var.web_target_port == 3000 && "
    'local.web_target_protocol_version == "HTTP1" && local.web_target_type == "ip" )',
    "web_target_group_name = ( local.web_target_group_default_shape ? "
    '(local.web_tls_enabled ? "${var.name_prefix}-tls" : "${var.name_prefix}-web") : '
    '"${var.name_prefix}-${substr(sha1(jsonencode(local.web_target_group_identity)), 0, 7)}" )',
    "web_container_health_command = local.web_tls_enabled ? (",
)

#: Every argument hashicorp/aws 5.100.0 marks ForceNew on aws_lb_target_group
#: (internal/service/elbv2/target_group.go), mapped to the one source the
#: resource and `web_target_group_identity` must both read. `name` is the
#: derived name; ip_address_type and name_prefix must stay unset.
FORCE_NEW_SOURCES = {
    "port": "var.web_target_port",
    "protocol": "local.web_target_protocol",
    "protocol_version": "local.web_target_protocol_version",
    "target_type": "local.web_target_type",
    "vpc_id": "var.vpc_id",
}
FORCE_NEW_UNSET = ("ip_address_type", "name_prefix")

#: The self-signed health probe must speak HTTPS and must not verify the
#: per-start certificate (there is no trust anchor to verify it against).
HTTPS_PROBE_TOKENS = (
    "require('https')",
    "host:'127.0.0.1'",
    "port:${var.web_target_port}",
    "path:'/api/health'",
    "rejectUnauthorized:false",
    "process.exit(r.statusCode<500||r.statusCode===503?0:1)",
    ".on('timeout',()=>process.exit(1))",
    ".on('error',()=>process.exit(1))",
)
# The `off` branch is the probe every default deployment runs; an edit to it
# rolls the web tier on the default path, so it is pinned byte for byte. It
# passes on 503 (database unreachable) so liveness does not depend on the
# database (AWS #189).
OFF_PROBE = (
    '"node -e \\"fetch(\'http://127.0.0.1:${var.web_target_port}/api/health\')'
    '.then(r=>process.exit(r.status<500||r.status===503?0:1)).catch(()=>process.exit(1))\\""'
)

WEB_ENVIRONMENT = (
    "web_environment = [ for k, v in merge(var.web_environment, { "
    "CNA_API_INTERNAL_URL = local.api_internal_url "
    "CNA_WEB_TLS_MODE = var.web_tls_mode "
    "}) : { name = k, value = v } ]"
)
API_ENVIRONMENT = "api_environment = [for k, v in var.api_environment : { name = k, value = v }]"

TARGET_GROUP_ATTRIBUTES = {
    "name": "local.web_target_group_name",
    "protocol": "local.web_target_protocol",
    "protocol_version": "local.web_target_protocol_version",
}

# Core apps/cna-web/runtime/tls.mjs TLS_UPSTREAM_PORT; start.mjs throws when
# parseInt(PORT) equals it in a TLS mode (core main 767c520, read 2026-12-21).
RESERVED_PORT = 3001
# The HCL string literal, `\\` escapes and all, exactly as top_level_attributes reads it.
RESERVED_PORT_PATTERN_HCL = r'"^\\s*\\+?0*3001(\\D|$)"'
RESERVED_PORT_CONDITION = (
    'var.web_tls_mode != "self-signed" || ( var.web_target_port != 3001 && '
    f'!can(regex({RESERVED_PORT_PATTERN_HCL}, lookup(var.web_environment, "PORT", ""))) )'
)

README_REQUIRED = (
    "web_tls_mode",
    "CNA_WEB_TLS_MODE",
    "self-signed",
    "create_before_destroy",
    "[cna-web] CNA_WEB_TLS_MODE=self-signed: TLS on",
    "scripts/ci/test_web_tls_mode.py",
    "load-balancer-target-groups.html",
)


# ─── helpers ─────────────────────────────────────────────────────────────────


def collapse(text):
    return re.sub(r"\s+", " ", text or "").strip()


def code(text):
    """Comments blanked, line endings normalised."""
    return tf_source.strip_comments(tf_source.normalise_newlines(text))


def top_level_attributes(body):
    """`{name: collapsed expression}` for every depth-0 `name = expr` line.

    An expression that opens a bracket runs until the brackets balance, so a
    multi-line ternary or merge is read whole. Nested blocks are skipped.
    """
    mask = tf_source.code_mask(body)
    attributes = {}
    depth = 0
    i = 0
    n = len(body)
    line_start = True
    while i < n:
        if mask[i] and body[i] in "{[(":
            depth += 1
        elif mask[i] and body[i] in "}])":
            depth -= 1
        if line_start and depth == 0:
            match = re.compile(r"[ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*=(?!=)").match(body, i)
            if match:
                start = match.end()
                j, inner = start, 0
                heredoc = re.compile(r"[ \t]*<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n").match(body, start)
                if heredoc:
                    # The scanner masks the closing line's newline too, so a
                    # heredoc value ends at its terminator, not at a newline.
                    closer = re.compile(
                        r"\n[ \t]*" + re.escape(heredoc.group(1)) + r"[ \t]*(?=\n|$)"
                    ).search(body, heredoc.end() - 1)
                    j = closer.end() if closer else n
                    n_end = j
                    attributes.setdefault(match.group(1), collapse(body[start:n_end]))
                    i = j
                    line_start = False
                    continue
                while j < n:
                    if mask[j] and body[j] in "{[(":
                        inner += 1
                    elif mask[j] and body[j] in "}])":
                        inner -= 1
                    elif body[j] == "\n" and inner <= 0 and mask[j]:
                        break
                    j += 1
                attributes.setdefault(match.group(1), collapse(body[start:j]))
                i = j
                line_start = True
                continue
        line_start = body[i] == "\n"
        i += 1
    return attributes


def nested_blocks(body, name):
    return [inner for match, inner in tf_source.blocks(body, BLOCK_HEADER)
            if match.group("name") == name]


# ─── 1. the variable ─────────────────────────────────────────────────────────


def variable_findings(text, where):
    text = code(text)
    found = [body for match, body in tf_source.blocks(text, VARIABLE_HEADER)
             if match.group("name") == VARIABLE]
    if len(found) != 1:
        return [f"{where}: expected exactly one `variable \"{VARIABLE}\"`, found {len(found)}."]
    body = found[0]
    findings = []
    attributes = top_level_attributes(body)
    expected = {"type": "string", "default": '"off"', "nullable": "false"}
    for attribute, value in expected.items():
        if attributes.get(attribute) != value:
            findings.append(
                f"{where}: `{VARIABLE}` has `{attribute} = {attributes.get(attribute)}`, "
                f"expected `{value}`. The default must be `off` so an existing "
                "install plans no change, and null must not be accepted."
            )
    conditions = [top_level_attributes(v).get("condition") for v in nested_blocks(body, "validation")]
    if conditions != [CONDITION]:
        findings.append(
            f"{where}: `{VARIABLE}` validation is {conditions}, expected exactly "
            f"[`{CONDITION}`] — the only values the core web image accepts for "
            f"{ENV_NAME}; any other value makes the container exit 1."
        )
    return findings


# ─── 2. the roots pass it ────────────────────────────────────────────────────


def root_wiring_findings(text, where):
    text = code(text)
    modules = [body for match, body in tf_source.blocks(text, MODULE_HEADER)
               if match.group("name") == "compute"]
    if len(modules) != 1:
        return [f"{where}: expected exactly one `module \"compute\"`, found {len(modules)}."]
    value = top_level_attributes(modules[0]).get(VARIABLE)
    if value != f"var.{VARIABLE}":
        return [
            f"{where}: `module \"compute\"` sets `{VARIABLE} = {value}`, expected "
            f"`var.{VARIABLE}`. A root that drops or hardcodes it silently "
            "ignores the operator's choice."
        ]
    return []


# ─── 3. the locals ───────────────────────────────────────────────────────────


def locals_findings(text, where):
    stripped = code(text)
    bodies = [body for _match, body in tf_source.blocks(stripped, LOCALS_HEADER)]
    joined = collapse("\n".join(bodies))
    findings = []
    for required in REQUIRED_LOCALS:
        if required not in joined:
            findings.append(f"{where}: missing the local `{required}` (AWS #180).")
    health = next(
        (top_level_attributes(b).get("web_container_health_command") for b in bodies
         if "web_container_health_command" in top_level_attributes(b)),
        None,
    )
    if health is None:
        findings.append(f"{where}: no `web_container_health_command` local.")
    else:
        https_branch, _, off_branch = health.partition(" : ")
        if off_branch.strip().strip("()").strip() != OFF_PROBE:
            findings.append(
                f"{where}: the `off` branch of `web_container_health_command` is "
                "not the unchanged HTTP probe; editing it rolls every default "
                "deployment's web tier (AWS #180)."
            )
        for token in HTTPS_PROBE_TOKENS:
            if token not in https_branch:
                findings.append(
                    f"{where}: the self-signed branch of `web_container_health_command` "
                    f"lacks `{token}`. The container serves HTTPS with a per-start "
                    "self-signed certificate, so an HTTP or verifying probe fails "
                    "and ECS replaces healthy tasks forever."
                )
    for required in (WEB_ENVIRONMENT, API_ENVIRONMENT):
        if required not in joined:
            findings.append(
                f"{where}: expected `{required}`. {ENV_NAME} goes to the web "
                "container only, set by the module last in the merge so a "
                "caller cannot override it."
            )
    return findings


# ─── 4. the target group and the container health check ─────────────────────


def target_group_findings(text, where):
    text = code(text)
    groups = [body for match, body in tf_source.blocks(text, RESOURCE_HEADER)
              if (match.group("type"), match.group("name")) == ("aws_lb_target_group", "web")]
    if len(groups) != 1:
        return [f"{where}: expected exactly one `aws_lb_target_group.web`, found {len(groups)}."]
    body = groups[0]
    findings = []
    attributes = top_level_attributes(body)
    for attribute, value in TARGET_GROUP_ATTRIBUTES.items():
        if attributes.get(attribute) != value:
            findings.append(
                f"{where}: `aws_lb_target_group.web` sets `{attribute} = "
                f"{attributes.get(attribute)}`, expected `{value}` (derived from "
                "var.web_tls_mode, AWS #180)."
            )
    for attribute, value in FORCE_NEW_SOURCES.items():
        if attribute not in TARGET_GROUP_ATTRIBUTES and attributes.get(attribute) != value:
            findings.append(
                f"{where}: `aws_lb_target_group.web` sets `{attribute} = "
                f"{attributes.get(attribute)}`, expected `{value}`: it forces "
                "replacement, so it must come from the same source as "
                "`web_target_group_identity`, or a change replaces the group "
                "under its old name and create_before_destroy fails with a "
                "duplicate name."
            )
    for attribute in FORCE_NEW_UNSET:
        if attribute in attributes:
            findings.append(
                f"{where}: `aws_lb_target_group.web` sets `{attribute}`, which "
                "forces replacement but is not in `web_target_group_identity`; "
                "add it there (and to this guard) or leave it unset."
            )
    checks = [top_level_attributes(b).get("protocol") for b in nested_blocks(body, "health_check")]
    if checks != ["local.web_target_protocol"]:
        findings.append(
            f"{where}: the web target group's health_check protocol is {checks}, "
            "expected [`local.web_target_protocol`]: an HTTP probe against an "
            "HTTPS container never passes."
        )
    lifecycles = [top_level_attributes(b).get("create_before_destroy")
                  for b in nested_blocks(body, "lifecycle")]
    if lifecycles != ["true"]:
        findings.append(
            f"{where}: `aws_lb_target_group.web` needs `lifecycle "
            "{ create_before_destroy = true }`. A mode change replaces the target "
            "group; without it Terraform deletes the old group first, which AWS "
            "refuses while the listener rule still forwards to it."
        )
    conditions = [
        top_level_attributes(p).get("condition")
        for lifecycle in nested_blocks(body, "lifecycle")
        for p in nested_blocks(lifecycle, "precondition")
    ]
    if conditions.count(RESERVED_PORT_CONDITION) != 1:
        findings.append(
            f"{where}: `aws_lb_target_group.web` needs exactly one lifecycle "
            f"precondition `{RESERVED_PORT_CONDITION}`. In self-signed mode the "
            f"core web image reserves 127.0.0.1:{RESERVED_PORT} for Next.js and "
            "exits when PORT (or the target port) is 3001, so every web task "
            "would crash-loop; the plan must refuse it (Copilot review on #191)."
        )
    return findings


def container_health_findings(text, where):
    text = code(text)
    tasks = [body for match, body in tf_source.blocks(text, RESOURCE_HEADER)
             if (match.group("type"), match.group("name")) == ("aws_ecs_task_definition", "web")]
    if len(tasks) != 1:
        return [f"{where}: expected exactly one `aws_ecs_task_definition.web`, found {len(tasks)}."]
    if '["CMD-SHELL", local.web_container_health_command]' not in collapse(tasks[0]):
        return [
            f"{where}: the web container healthCheck must be "
            '`["CMD-SHELL", local.web_container_health_command]`, so it speaks '
            "the protocol var.web_tls_mode gives the container."
        ]
    return []


# ─── 5. the env var lives in one place ───────────────────────────────────────


def env_var_findings(sources):
    """`sources` is `{relative path: text}` for the whole Terraform tree."""
    findings = []
    homes = []
    for path, text in sorted(sources.items()):
        stripped = code(text)
        mask = tf_source.code_mask(stripped)
        for match in re.finditer(r'"?\b' + ENV_NAME + r'\b"?', stripped):
            token = match.group(0)
            if token == f'"{ENV_NAME}"':
                # A quoted literal is how a second container would get it:
                # `{ name = "CNA_WEB_TLS_MODE", value = ... }`.
                findings.append(
                    f"{path}: `{token}` appears as a string literal. {ENV_NAME} is "
                    "set only by the compute module's web_environment local."
                )
            elif mask[match.start()]:
                homes.append(path)
    if homes != ["modules/compute/locals.tf"]:
        findings.append(
            f"{ENV_NAME} is assigned in code in {homes}, expected exactly once, in "
            "modules/compute/locals.tf (the web_environment merge)."
        )
    return findings


# ─── 6. docs ─────────────────────────────────────────────────────────────────


def doc_findings(readme, claude):
    findings = [
        f"README.md does not mention `{phrase}`." for phrase in README_REQUIRED
        if phrase not in readme
    ]
    if ENV_NAME not in claude:
        findings.append(f"CLAUDE.md's runtime contract does not list {ENV_NAME}.")
    return findings


# ─── tests ───────────────────────────────────────────────────────────────────


# ─── 7. the deploy's target-health gate (AWS #180 review H-1) ────────────────

WORKFLOWS = ROOT / ".github" / "workflows"
TG_NAME_LOOKUP = re.compile(r"describe-target-groups(?:[^\n\\]|\\(?!\n)|\\\n)*?--names")
TG_ARN_OUTPUT = 'web_target_group_arn=$(terraform output -raw web_target_group_arn)'
TG_ARN_JOB_OUTPUT = "web_target_group_arn: ${{ steps.export_ids.outputs.web_target_group_arn }}"
TG_ARN_CONSUMER = "WEB_TARGET_GROUP_ARN: ${{ needs.apply.outputs.web_target_group_arn }}"
ROOT_OUTPUT = 'output "web_target_group_arn"'
# Each workflow reads the mode from one variable. 210 resolves it before its
# compatibility check and keeps that result through all three workload plans.
# The `run` script resolves the raw value with bash's exact `=`: an
# expression's `==` cannot do this, because "GitHub ignores case when comparing
# strings" (and contains/startsWith/endsWith are "not case sensitive" either) —
# https://docs.github.com/en/actions/reference/workflows-and-actions/expressions
# (retrieved 2026-12-21) — so `vars.X == 'self-signed'` lets `SELF-SIGNED` opt in.
MODE_FROM_VARIABLE = "VAR_WEB_TLS_MODE: ${{ vars.CNA_WEB_TLS_MODE }}"
MODE_RESOLVER = (
    'if [ "$VAR_WEB_TLS_MODE" = "self-signed" ]; then export TF_VAR_web_tls_mode=self-signed; '
    "else export TF_VAR_web_tls_mode=off; fi"
)
WORKLOAD_PLANS = {
    "210-deploy.yml": 3,
    "330-teardown.yml": 1,
    "350-drift-dev.yml": 1,
    "360-drift-prod.yml": 1,
}
# The mode must never again be resolved by an expression (case-insensitive) or
# set straight from the step's env.
EXPRESSION_MODE = re.compile(r"CNA_WEB_TLS_MODE\s*[!=]=|TF_VAR_web_tls_mode\s*:")


def workflow_findings(workflows, deploy):
    """The web target group's name depends on the mode: no workflow may look it up by name."""
    findings = [
        f"{name}: looks a target group up by name (`describe-target-groups --names`); "
        "the web group is `-web` or `-tls` by web_tls_mode, so read "
        "`terraform output web_target_group_arn` instead."
        for name, text in sorted(workflows.items())
        if TG_NAME_LOOKUP.search(text)
    ]
    for name, expected in WORKLOAD_PLANS.items():
        required_counts = ((MODE_FROM_VARIABLE, 1), (MODE_RESOLVER, expected + (name == "210-deploy.yml")))
        for required, count in required_counts:
            found = workflows.get(name, "").count(required)
            if found != count:
                findings.append(
                    f"{name}: `{required}` appears {found} time(s), expected "
                    f"{count} — every plan must see the resolved mode."
                )
    findings += [
        f"{name}: resolves web_tls_mode in an expression or step env "
        f"(`{match.group(0)}`); an expression's `==` ignores case, so resolve it in "
        f"bash with `{MODE_RESOLVER}`."
        for name, text in sorted(workflows.items())
        for match in EXPRESSION_MODE.finditer(text)
    ]
    for required in (TG_ARN_OUTPUT, TG_ARN_JOB_OUTPUT, TG_ARN_CONSUMER):
        if required not in deploy:
            findings.append(
                f"210-deploy.yml: expected `{required}` — the target-health gate "
                "must read the ARN Terraform resolved for this mode."
            )
    return findings


class WebTLSFloorTests(unittest.TestCase):
    head = "b" * 40
    image = "docker.io/test/cna"
    tagged = f"{image}:web-sha-{tls_floor.TLS_FLOOR[:7]}"
    digest = f"sha256:{'a' * 64}"
    reference = f"{tagged}@{digest}"

    def page(self, *, digest=None, commit=None, parent=None, more=False, head=None):
        manifest = {
            "images": {"web": self.tagged},
            "digests": {"web": f"{self.image}@{digest or self.digest}"},
            "sha_tag": f"sha-{tls_floor.TLS_FLOOR[:7]}",
            "commit": commit or tls_floor.TLS_FLOOR,
        }
        return {
            "oid": head or self.head,
            "history": {
                "nodes": [{
                    "file": {"object": {"text": json.dumps(manifest), "isTruncated": False}},
                    "parents": {"totalCount": 1, "nodes": [{"oid": parent or manifest["commit"]}]},
                }],
                "pageInfo": {"hasNextPage": more, "endCursor": "next-catalog-page" if more else None},
            },
        }

    def test_exact_published_digest_can_be_found_in_older_catalog_snapshot(self):
        other_digest = f"sha256:{'c' * 64}"
        with patch.object(tls_floor, "catalog_page", side_effect=[self.page(digest=other_digest, more=True), self.page()]) as pages:
            self.assertEqual(tls_floor.published_commit(self.reference, "owner", "core"), tls_floor.TLS_FLOOR)
        self.assertEqual(pages.call_args_list[0].args, ("owner", "core", "refs/heads/main", None))
        self.assertEqual(pages.call_args_list[1].args, ("owner", "core", self.head, "next-catalog-page"))

    def test_release_pair_requires_exact_migrator_digest_in_the_same_entry(self):
        tag = f"{self.image}:migrator-sha-{tls_floor.TLS_FLOOR[:7]}"
        digest = f"sha256:{'b' * 64}"
        pair = self.page()
        node = pair["history"]["nodes"][0]["file"]["object"]
        manifest = json.loads(node["text"])
        manifest["images"]["migrator"] = tag
        manifest["digests"]["migrator"] = f"{self.image}@{digest}"
        node["text"] = json.dumps(manifest)
        for candidate, pages, expected in (
            (digest, pair, tls_floor.TLS_FLOOR),
            (digest, self.page(), None),
            (f"sha256:{'d' * 64}", pair, None),
        ):
            with self.subTest(candidate=candidate, expected=expected), patch.object(tls_floor, "catalog_page", return_value=pages):
                if expected is None:
                    with self.assertRaisesRegex(tls_floor.CannotVerify, "no release with both exact"):
                        tls_floor.published_commit(self.reference, "owner", "core", f"{tag}@{candidate}")
                else:
                    self.assertEqual(tls_floor.published_commit(self.reference, "owner", "core", f"{tag}@{candidate}"), expected)

    def test_catalog_refuses_a_tag_only_match_inconsistent_commit_and_changed_snapshot(self):
        cases = (
            ([self.page(digest=f"sha256:{'c' * 64}")], "no matching published web tag and digest"),
            ([self.page(commit="d" * 40)], "inconsistent commit metadata"),
            ([self.page(parent="d" * 40)], "not published directly atop its source commit"),
            ([self.page(digest=f"sha256:{'c' * 64}", more=True), self.page(head="d" * 40)], "changed during pagination"),
            ([{}], "malformed Core catalog history"),
        )
        for pages, reason in cases:
            with self.subTest(reason=reason), patch.object(tls_floor, "catalog_page", side_effect=pages):
                with self.assertRaisesRegex(tls_floor.CannotVerify, reason):
                    tls_floor.published_commit(self.reference, "owner", "core")

    def test_partial_catalog_response_cannot_provide_provenance(self):
        broken = self.page(more=True)
        broken["history"]["nodes"][0]["file"]["object"]["isTruncated"] = True
        with patch.object(tls_floor, "catalog_page", side_effect=[broken, self.page()]) as pages:
            with self.assertRaisesRegex(tls_floor.CannotVerify, "truncated"):
                tls_floor.published_commit(self.reference, "owner", "core")
            self.assertEqual(pages.call_count, 1)

    def test_catalog_client_refuses_graphql_errors_without_forwarding_aws_credentials(self):
        for reply, error in (
            (json.dumps({"errors": [{"message": "unavailable"}]}), "reported errors"),
            ("invalid JSON", "could not read"),
        ):
            with (
                self.subTest(reply=reply),
                patch.dict(os.environ, {"GH_TOKEN": "fixture-token", "AWS_SESSION_TOKEN": "fixture-aws-session"}, clear=True),
                patch.object(tls_floor.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, stdout=reply)) as run,
            ):
                with self.assertRaisesRegex(tls_floor.CannotVerify, error):
                    tls_floor.catalog_page("owner", "core", "refs/heads/main", None)
                self.assertEqual(run.call_args.kwargs["env"], {"GH_TOKEN": "fixture-token"})
        with patch.object(tls_floor.subprocess, "run", side_effect=subprocess.TimeoutExpired("gh", 25)):
            with self.assertRaisesRegex(tls_floor.CannotVerify, "TimeoutExpired"):
                tls_floor.catalog_page("owner", "core", "refs/heads/main", None)

    def test_only_verified_ancestry_of_the_full_catalog_commit_passes(self):
        environ = {
            "CORE_OWNER": "owner",
            "CORE_REPO": "core",
            "GH_TOKEN": "synthetic-token",
            "IMAGE_SIGNING_IDENTITY": "https://github.com/owner/core/.github/workflows/200-build-images.yml@refs/heads/main",
        }
        floor = tls_floor.TLS_FLOOR
        descendant = f"{floor[:7]}{'a' * 33}"
        for status, base, commit, expected in (
            ("identical", floor, floor, 0),
            ("ahead", floor, descendant, 0),
            ("behind", "e" * 40, descendant, 1),
            ("diverged", "e" * 40, descendant, 1),
            ("ahead", "e" * 40, descendant, 1),
        ):
            with (
                self.subTest(status=status, base=base),
                patch.dict(os.environ, environ, clear=True),
                patch.object(tls_floor, "catalog_page", return_value=self.page(commit=commit)),
                patch.object(tls_floor.GitHubCoreHistory, "_get", return_value={"status": status, "merge_base_commit": {"sha": base}}) as get,
                patch("builtins.print"),
            ):
                self.assertEqual(tls_floor.main(self.reference), expected)
                get.assert_called_once_with(f"compare/{floor}...{commit}?per_page=1")

    def test_sbom_is_required_only_for_a_catalog_v2_release(self):
        environ = {
            "CORE_OWNER": "owner",
            "CORE_REPO": "core",
            "GH_TOKEN": "synthetic-token",
            "IMAGE_SIGNING_IDENTITY": "https://github.com/owner/core/.github/workflows/200-build-images.yml@refs/heads/main",
        }

        def entry(extra):
            page = self.page()
            node = page["history"]["nodes"][0]["file"]["object"]
            node["text"] = json.dumps({**json.loads(node["text"]), **extra})
            return page

        cli = f"{self.image}:sha-{tls_floor.TLS_FLOOR[:7]}@{self.digest}"
        cli_page = entry({"images": {"cli": cli.split("@")[0]}, "digests": {"cli": f"{self.image}@{self.digest}"}})
        for reference, page, printed, status in (
            (self.reference, self.page(), "false", 0),
            (self.reference, entry({"schema_version": 2}), "true", 0),
            (self.reference, entry({"schema_version": 2, "evidence": {"sbom": "buildkit-spdx"}}), "true", 0),
            (self.reference, entry({"schema_version": 1}), "false", 0),
            (self.reference, entry({"evidence": {"sbom": "buildkit-spdx"}}), None, 1),
            (self.reference, entry({"registries": {"aws": []}}), None, 1),
            (self.reference, entry({"schema_version": 1, "evidence": {}}), None, 1),
            (self.reference, entry({"schema_version": 3}), None, 1),
            (self.reference, entry({"schema_version": "2"}), None, 1),
            (self.reference, entry({"schema_version": True}), None, 1),
            (self.reference, entry({"schema_version": None}), None, 1),
            (cli, cli_page, "false", 0),
            (cli, self.page(), None, 1),
            (f"{self.image}:web-sha-{tls_floor.TLS_FLOOR[:7]}", self.page(), None, 1),
        ):
            with (
                self.subTest(reference=reference, printed=printed),
                patch.dict(os.environ, environ, clear=True),
                patch.object(tls_floor, "catalog_page", return_value=page),
                patch("builtins.print") as output,
            ):
                self.assertEqual(tls_floor.check_sbom_required(reference), status)
                if printed is not None:
                    output.assert_called_once_with(printed)
        with patch.dict(os.environ, {**environ, "IMAGE_SIGNING_IDENTITY": "foreign"}, clear=True), patch("builtins.print"):
            self.assertEqual(tls_floor.check_sbom_required(self.reference), 1)

    def test_the_sbom_lookup_has_no_age_cutoff_but_refuses_a_looping_cursor(self):
        environ = {
            "CORE_OWNER": "owner",
            "CORE_REPO": "core",
            "GH_TOKEN": "synthetic-token",
            "IMAGE_SIGNING_IDENTITY": "https://github.com/owner/core/.github/workflows/200-build-images.yml@refs/heads/main",
        }

        def older(cursor):
            page = self.page(digest=f"sha256:{'c' * 64}", more=True)
            page["history"]["pageInfo"]["endCursor"] = cursor
            return page

        beyond = tls_floor.MAX_PAGES + 5
        history = [older(f"cursor-{n}") for n in range(beyond)] + [self.page()]
        with patch.dict(os.environ, environ, clear=True), patch("builtins.print") as output:
            with patch.object(tls_floor, "catalog_page", side_effect=history) as pages:
                self.assertEqual(tls_floor.check_sbom_required(self.reference), 0)
            output.assert_called_once_with("false")
            self.assertEqual(pages.call_count, beyond + 1)
            # The other gates keep their window; only the SBOM lookup reads it all.
            with patch.object(tls_floor, "catalog_page", side_effect=history):
                with self.assertRaisesRegex(tls_floor.CannotVerify, "history limit reached"):
                    tls_floor.published_commit(self.reference, "owner", "core")
            looping = [older("cursor-a"), older("cursor-b"), older("cursor-a"), self.page()]
            with patch.object(tls_floor, "catalog_page", side_effect=looping) as pages:
                self.assertEqual(tls_floor.check_sbom_required(self.reference), 1)
            self.assertEqual(pages.call_count, 3)


class RepositoryTests(unittest.TestCase):
    def test_the_variable_is_declared_with_a_safe_default_everywhere(self):
        findings = []
        for directory in (MODULE, *ROOTS):
            path = directory / "variables.tf"
            findings += variable_findings(tf_source.read(path), path.relative_to(ROOT).as_posix())
        self.assertEqual(findings, [])

    def test_both_roots_pass_it_to_the_module(self):
        findings = []
        for directory in ROOTS:
            path = directory / "main.tf"
            findings += root_wiring_findings(tf_source.read(path), path.relative_to(ROOT).as_posix())
        self.assertEqual(findings, [])

    def test_the_locals_derive_everything_from_it(self):
        path = MODULE / "locals.tf"
        self.assertEqual(locals_findings(tf_source.read(path), "modules/compute/locals.tf"), [])

    def test_the_target_group_and_container_health_check_follow_it(self):
        text = tf_source.read(MODULE / "main.tf")
        self.assertEqual(target_group_findings(text, "modules/compute/main.tf"), [])
        self.assertEqual(container_health_findings(text, "modules/compute/main.tf"), [])

    def test_the_env_var_is_set_once_for_the_web_container_only(self):
        self.assertEqual(env_var_findings(tf_source.terraform_sources(TERRAFORM)), [])

    def test_the_deploy_reads_the_target_group_arn_not_its_name(self):
        workflows = {
            p.name: p.read_text(encoding="utf-8")
            for p in sorted(WORKFLOWS.glob("*.yml"))
        }
        self.assertEqual(workflow_findings(workflows, workflows["210-deploy.yml"]), [])
        for root in ROOTS:
            text = (root / "outputs.tf").read_text(encoding="utf-8")
            self.assertIn(ROOT_OUTPUT, text, f"{root}: 210 needs this output")

    def test_a_name_lookup_is_a_finding(self):
        deploy = (WORKFLOWS / "210-deploy.yml").read_text(encoding="utf-8")
        regressed = deploy.replace(
            'for TG_ARN in "$WEB_TARGET_GROUP_ARN"; do',
            'for TG in "${NAME_PREFIX}-web"; do\n'
            '              TG_ARN=$(aws elbv2 describe-target-groups --names "$TG" --output text)',
        )
        self.assertNotEqual(regressed, deploy)
        workflows = {p.name: p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.yml")}
        workflows["210-deploy.yml"] = regressed
        findings = workflow_findings(workflows, regressed)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("by name", findings[0])

    def test_a_continued_name_lookup_is_a_finding(self):
        continued = 'TG_ARN=$(aws elbv2 describe-target-groups \\\n  --names "${NAME_PREFIX}-web" --output text)\n'
        findings = workflow_findings({"x.yml": continued}, "")
        self.assertTrue(any("x.yml" in f and "by name" in f for f in findings), findings)

    def test_a_workload_plan_without_the_mode_is_a_finding(self):
        workflows = {p.name: p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.yml")}
        workflows["350-drift-dev.yml"] = workflows["350-drift-dev.yml"].replace(MODE_FROM_VARIABLE, "")
        findings = workflow_findings(workflows, workflows["210-deploy.yml"])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("350-drift-dev.yml", findings[0])

    def test_a_plan_without_the_resolver_is_a_finding(self):
        workflows = {p.name: p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.yml")}
        workflows["360-drift-prod.yml"] = workflows["360-drift-prod.yml"].replace(MODE_RESOLVER, "")
        findings = workflow_findings(workflows, workflows["210-deploy.yml"])
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("360-drift-prod.yml", findings[0])

    def test_a_case_insensitive_expression_is_a_finding(self):
        """The pre-review form: `==` in an expression ignores case (Copilot review on #191)."""
        workflows = {p.name: p.read_text(encoding="utf-8") for p in WORKFLOWS.glob("*.yml")}
        workflows["330-teardown.yml"] = workflows["330-teardown.yml"].replace(
            MODE_FROM_VARIABLE,
            "TF_VAR_web_tls_mode: ${{ vars.CNA_WEB_TLS_MODE == 'self-signed' && 'self-signed' || 'off' }}",
        )
        findings = workflow_findings(workflows, workflows["210-deploy.yml"])
        self.assertTrue(any("330-teardown.yml" in f and "ignores case" in f for f in findings), findings)
        self.assertTrue(all("330-teardown.yml" in f for f in findings), findings)

    def test_the_docs_describe_it(self):
        self.assertEqual(
            doc_findings(README.read_text(encoding="utf-8"), CLAUDE.read_text(encoding="utf-8")),
            [],
        )


VARIABLE_FIXTURE = """variable "web_tls_mode" {
  description = "mode"
  type        = string
  default     = "off"
  nullable    = false

  validation {
    condition     = contains(["off", "self-signed"], var.web_tls_mode)
    error_message = "nope"
  }
}
"""

MODULE_FIXTURE = """module "compute" {
  source       = "../../../modules/compute"
  web_tls_mode = var.web_tls_mode
}
"""

TARGET_GROUP_FIXTURE = """resource "aws_lb_target_group" "web" {
  name             = local.web_target_group_name
  port             = var.web_target_port
  protocol         = local.web_target_protocol
  protocol_version = local.web_target_protocol_version
  vpc_id           = var.vpc_id
  target_type      = local.web_target_type

  health_check {
    path     = "/api/health"
    protocol = local.web_target_protocol
  }

  lifecycle {
    create_before_destroy = true

    precondition {
      condition = var.web_tls_mode != "self-signed" || (
        var.web_target_port != 3001 &&
        !can(regex("^\\\\s*\\\\+?0*3001(\\\\D|$)", lookup(var.web_environment, "PORT", "")))
      )
      error_message = "3001 is reserved."
    }
  }
}

resource "aws_ecs_task_definition" "web" {
  container_definitions = jsonencode([{
    healthCheck = {
      command = ["CMD-SHELL", local.web_container_health_command]
    }
  }])
}
"""

LOCALS_FIXTURE = """locals {
  web_tls_enabled     = var.web_tls_mode == "self-signed"
  web_target_protocol = local.web_tls_enabled ? "HTTPS" : "HTTP"

  web_target_protocol_version = "HTTP1"
  web_target_type             = "ip"

  web_target_group_identity = {
    port             = var.web_target_port
    protocol         = local.web_target_protocol
    protocol_version = local.web_target_protocol_version
    target_type      = local.web_target_type
    vpc_id           = var.vpc_id
  }

  web_target_group_default_shape = (
    var.web_target_port == 3000 &&
    local.web_target_protocol_version == "HTTP1" &&
    local.web_target_type == "ip"
  )

  web_target_group_name = (
    local.web_target_group_default_shape
    ? (local.web_tls_enabled ? "${var.name_prefix}-tls" : "${var.name_prefix}-web")
    : "${var.name_prefix}-${substr(sha1(jsonencode(local.web_target_group_identity)), 0, 7)}"
  )

  web_container_health_command = local.web_tls_enabled ? (
    "node -e \\"require('https').get({host:'127.0.0.1',port:${var.web_target_port},path:'/api/health',rejectUnauthorized:false,timeout:4000},r=>process.exit(r.statusCode<500||r.statusCode===503?0:1)).on('timeout',()=>process.exit(1)).on('error',()=>process.exit(1))\\""
    ) : (
    "node -e \\"fetch('http://127.0.0.1:${var.web_target_port}/api/health').then(r=>process.exit(r.status<500||r.status===503?0:1)).catch(()=>process.exit(1))\\""
  )

  api_environment = [for k, v in var.api_environment : { name = k, value = v }]
  web_environment = [
    for k, v in merge(var.web_environment, {
      CNA_API_INTERNAL_URL = local.api_internal_url
      CNA_WEB_TLS_MODE     = var.web_tls_mode
    }) : { name = k, value = v }
  ]
}
"""


class ResolverTests(unittest.TestCase):
    """Run the bash resolver lifted from every workload plan step (Copilot review on #191)."""

    BASH = shutil.which("bash")

    def resolve(self, value):
        lines = {
            line.strip()
            for path in WORKFLOWS.glob("*.yml")
            for line in path.read_text(encoding="utf-8").splitlines()
            if "TF_VAR_web_tls_mode=" in line
        }
        self.assertEqual(lines, {MODE_RESOLVER}, "every plan must run the one pinned resolver")
        env = {k: v for k, v in os.environ.items() if k not in ("VAR_WEB_TLS_MODE", "TF_VAR_web_tls_mode")}
        if value is not None:
            env["VAR_WEB_TLS_MODE"] = value
        result = subprocess.run(
            [self.BASH, "-c", MODE_RESOLVER + '\nprintf %s "$TF_VAR_web_tls_mode"'],
            env=env, capture_output=True, text=True, check=True,
        )
        return result.stdout

    @unittest.skipUnless(BASH, "bash is not on PATH")
    def test_only_the_exact_literal_opts_in(self):
        self.assertEqual(self.resolve("self-signed"), "self-signed")

    @unittest.skipUnless(BASH, "bash is not on PATH")
    def test_an_uppercase_or_other_value_does_not_opt_in(self):
        for value in ("SELF-SIGNED", "Self-Signed", "self-signed ", " self-signed", "on", "off", "", None):
            with self.subTest(value=value):
                self.assertEqual(self.resolve(value), "off")


class TargetGroupNameTests(unittest.TestCase):
    """The name changes whenever a ForceNew argument does (Copilot review on #191).

    A Python model of `web_target_group_name` (Terraform's jsonencode sorts
    object keys and emits no spaces, as json.dumps(sort_keys, compact) does).
    The vectors were produced by `terraform console` (v1.17.3, 2026-12-21) on the
    expressions copied from modules/compute/locals.tf with name_prefix
    cna-dev-use1, so the model is anchored to real Terraform output.
    """

    PREFIX = "cna-dev-use1"
    CONSOLE_VECTORS = {
        ("off", 3000, "vpc-a"): "cna-dev-use1-web",
        ("off", 3000, "vpc-b"): "cna-dev-use1-web",
        ("self-signed", 3000, "vpc-a"): "cna-dev-use1-tls",
        ("off", 8080, "vpc-a"): "cna-dev-use1-f06b1d1",
        ("off", 8080, "vpc-b"): "cna-dev-use1-b7fb91c",
        ("self-signed", 8080, "vpc-a"): "cna-dev-use1-69faf74",
        ("off", 8081, "vpc-a"): "cna-dev-use1-c954d17",
        ("self-signed", 8081, "vpc-a"): "cna-dev-use1-a63c0d1",
    }

    @classmethod
    def name(cls, mode, port, vpc, protocol_version="HTTP1", target_type="ip"):
        tls = mode == "self-signed"
        if port == 3000 and protocol_version == "HTTP1" and target_type == "ip":
            return f"{cls.PREFIX}-{'tls' if tls else 'web'}"
        identity = {
            "port": port,
            "protocol": "HTTPS" if tls else "HTTP",
            "protocol_version": protocol_version,
            "target_type": target_type,
            "vpc_id": vpc,
        }
        digest = hashlib.sha1(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
        return f"{cls.PREFIX}-{digest[:7]}"

    def test_the_model_matches_terraform_console(self):
        for config, expected in self.CONSOLE_VECTORS.items():
            with self.subTest(config=config):
                self.assertEqual(self.name(*config), expected)

    def test_the_default_off_name_is_unchanged(self):
        self.assertEqual(self.name("off", 3000, "vpc-a"), "cna-dev-use1-web")

    def test_every_replacing_change_outside_the_default_shape_renames(self):
        base = ("off", 8080, "vpc-a", "HTTP1", "ip")
        changes = {
            "mode/protocol": ("self-signed", 8080, "vpc-a", "HTTP1", "ip"),
            "port": ("off", 8081, "vpc-a", "HTTP1", "ip"),
            "port to default": ("off", 3000, "vpc-a", "HTTP1", "ip"),
            "vpc": ("off", 8080, "vpc-b", "HTTP1", "ip"),
            "protocol_version": ("off", 8080, "vpc-a", "HTTP2", "ip"),
            "target_type": ("off", 8080, "vpc-a", "HTTP1", "instance"),
        }
        for label, other in changes.items():
            with self.subTest(change=label):
                self.assertNotEqual(self.name(*base), self.name(*other))
        for label, other in (
            ("protocol_version from default", ("off", 3000, "vpc-a", "HTTP2", "ip")),
            ("target_type from default", ("off", 3000, "vpc-a", "HTTP1", "instance")),
            ("mode at default", ("self-signed", 3000, "vpc-a", "HTTP1", "ip")),
        ):
            with self.subTest(change=label):
                self.assertNotEqual(self.name("off", 3000, "vpc-a"), self.name(*other))

    def test_the_hashed_suffix_is_eight_characters(self):
        # `-` plus 7 hex: name_prefix <= 24 keeps the name within 32 (precondition).
        self.assertEqual(len(self.name("off", 8080, "vpc-a")) - len(self.PREFIX), 8)


class FixtureTests(unittest.TestCase):
    def test_the_fixtures_are_clean(self):
        self.assertEqual(variable_findings(VARIABLE_FIXTURE, "f"), [])
        self.assertEqual(root_wiring_findings(MODULE_FIXTURE, "f"), [])
        self.assertEqual(target_group_findings(TARGET_GROUP_FIXTURE, "f"), [])
        self.assertEqual(container_health_findings(TARGET_GROUP_FIXTURE, "f"), [])
        self.assertEqual(locals_findings(LOCALS_FIXTURE, "f"), [])
        self.assertEqual(env_var_findings({"modules/compute/locals.tf": LOCALS_FIXTURE}), [])

    def test_crlf_fixtures_are_clean(self):
        crlf = lambda s: s.replace("\n", "\r\n")  # noqa: E731
        self.assertEqual(variable_findings(crlf(VARIABLE_FIXTURE), "f"), [])
        self.assertEqual(target_group_findings(crlf(TARGET_GROUP_FIXTURE), "f"), [])
        self.assertEqual(locals_findings(crlf(LOCALS_FIXTURE), "f"), [])

    def test_a_heredoc_description_does_not_hide_the_attributes_after_it(self):
        text = VARIABLE_FIXTURE.replace(
            '  description = "mode"\n', "  description = <<-EOT\n    mode = x\n  EOT\n"
        )
        self.assertEqual(variable_findings(text, "f"), [])
        self.assertEqual(variable_findings(text.replace("\n", "\r\n"), "f"), [])

    def test_a_widened_validation_is_a_finding(self):
        text = VARIABLE_FIXTURE.replace('"self-signed"]', '"self-signed", "on"]')
        self.assertEqual(len(variable_findings(text, "f")), 1)

    def test_a_missing_validation_is_a_finding(self):
        text = re.sub(r"(?s)\n  validation \{.*?\n  \}\n", "\n", VARIABLE_FIXTURE)
        self.assertEqual(len(variable_findings(text, "f")), 1)

    def test_a_default_other_than_off_is_a_finding(self):
        text = VARIABLE_FIXTURE.replace('default     = "off"', 'default     = "self-signed"')
        self.assertIn("default", variable_findings(text, "f")[0])

    def test_a_nullable_variable_is_a_finding(self):
        text = VARIABLE_FIXTURE.replace("  nullable    = false\n", "")
        self.assertEqual(len(variable_findings(text, "f")), 1)

    def test_a_commented_out_variable_is_a_finding(self):
        text = "/*\n" + VARIABLE_FIXTURE + "*/\n"
        self.assertEqual(len(variable_findings(text, "f")), 1)

    def test_a_hardcoded_root_value_is_a_finding(self):
        text = MODULE_FIXTURE.replace("= var.web_tls_mode", '= "self-signed"')
        self.assertEqual(len(root_wiring_findings(text, "f")), 1)

    def test_a_dropped_root_value_is_a_finding(self):
        text = MODULE_FIXTURE.replace("  web_tls_mode = var.web_tls_mode\n", "")
        self.assertEqual(len(root_wiring_findings(text, "f")), 1)

    def test_a_literal_https_target_group_is_a_finding(self):
        text = TARGET_GROUP_FIXTURE.replace(
            "protocol         = local.web_target_protocol", 'protocol         = "HTTPS"'
        )
        self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_a_literal_health_check_protocol_is_a_finding(self):
        text = TARGET_GROUP_FIXTURE.replace(
            "    protocol = local.web_target_protocol", '    protocol = "HTTP"'
        )
        self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_a_dropped_protocol_version_is_a_finding(self):
        text = TARGET_GROUP_FIXTURE.replace(
            "  protocol_version = local.web_target_protocol_version\n", ""
        )
        self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_a_fixed_name_is_a_finding(self):
        text = TARGET_GROUP_FIXTURE.replace(
            "local.web_target_group_name", '"${var.name_prefix}-web"'
        )
        self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_a_missing_create_before_destroy_is_a_finding(self):
        text = TARGET_GROUP_FIXTURE.replace("create_before_destroy = true", "prevent_destroy = false")
        self.assertIn("create_before_destroy", target_group_findings(text, "f")[0])

    def test_a_missing_reserved_port_precondition_is_a_finding(self):
        text = re.sub(r"(?s)\n    precondition \{.*?\n    \}\n", "\n", TARGET_GROUP_FIXTURE)
        self.assertNotEqual(text, TARGET_GROUP_FIXTURE)
        findings = target_group_findings(text, "f")
        self.assertEqual(len(findings), 1)
        self.assertIn("3001", findings[0])

    def test_a_name_that_ignores_the_immutable_settings_is_a_finding(self):
        # The pre-review formula: only the mode reaches the name, so a port or
        # VPC change replaces the group under the same name.
        text = re.sub(
            r"(?s)  web_target_group_name = \(.*?\n  \)\n",
            '  web_target_group_name = local.web_tls_enabled ? "${var.name_prefix}-tls" : "${var.name_prefix}-web"\n',
            LOCALS_FIXTURE,
        )
        self.assertNotEqual(text, LOCALS_FIXTURE)
        self.assertEqual(len(locals_findings(text, "f")), 1)

    def test_an_identity_without_the_vpc_is_a_finding(self):
        text = LOCALS_FIXTURE.replace("    vpc_id           = var.vpc_id\n", "")
        self.assertNotEqual(text, LOCALS_FIXTURE)
        self.assertEqual(len(locals_findings(text, "f")), 1)

    def test_a_wider_default_shape_is_a_finding(self):
        text = LOCALS_FIXTURE.replace("    var.web_target_port == 3000 &&\n", "")
        self.assertEqual(len(locals_findings(text, "f")), 1)

    def test_a_literal_force_new_argument_is_a_finding(self):
        for old, new in (
            ("target_type      = local.web_target_type", 'target_type      = "ip"'),
            ("port             = var.web_target_port", "port             = 3000"),
            ("vpc_id           = var.vpc_id", 'vpc_id           = "vpc-1"'),
        ):
            with self.subTest(attribute=old.split()[0]):
                text = TARGET_GROUP_FIXTURE.replace(old, new)
                self.assertNotEqual(text, TARGET_GROUP_FIXTURE)
                self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_an_unhashed_force_new_argument_is_a_finding(self):
        for attribute in FORCE_NEW_UNSET:
            with self.subTest(attribute=attribute):
                text = TARGET_GROUP_FIXTURE.replace(
                    "  target_type      = local.web_target_type\n",
                    f'  target_type      = local.web_target_type\n  {attribute} = "x"\n',
                )
                self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_a_reserved_port_check_that_ignores_port_in_the_environment_is_a_finding(self):
        text = re.sub(
            r'(?s) &&\n        !can\(regex\(.*?""\)\)\)\n', "\n", TARGET_GROUP_FIXTURE
        )
        self.assertNotEqual(text, TARGET_GROUP_FIXTURE)
        self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_a_reserved_port_check_in_off_mode_too_is_a_finding(self):
        text = TARGET_GROUP_FIXTURE.replace('var.web_tls_mode != "self-signed" || ', "")
        self.assertEqual(len(target_group_findings(text, "f")), 1)

    def test_the_reserved_port_pattern_matches_what_parseInt_reads_as_3001(self):
        # Terraform's regex is RE2; \\s, \\+, \\D and $ mean the same in Python's re.
        pattern = re.compile(RESERVED_PORT_PATTERN_HCL[1:-1].replace("\\\\", "\\"))
        for value in ("3001", " 3001", "\t3001", "+3001", "03001", "+003001", "3001x", "3001.5", "3001 "):
            with self.subTest(value=value):
                self.assertTrue(pattern.search(value))
        for value in ("", "3000", "13001", "30010", "-3001", "30 01", "x3001", "8080"):
            with self.subTest(value=value):
                self.assertIsNone(pattern.search(value))

    def test_a_literal_container_health_command_is_a_finding(self):
        text = TARGET_GROUP_FIXTURE.replace(
            "local.web_container_health_command", '"node -e \\"fetch(\'http://x\')\\""'
        )
        self.assertEqual(len(container_health_findings(text, "f")), 1)

    def test_an_https_probe_without_port_or_exits_is_a_finding(self):
        for token in ("port:${var.web_target_port},", ".on('error',()=>process.exit(1))", "r.statusCode<500||r.statusCode===503?0:1"):
            with self.subTest(removed=token):
                source = LOCALS_FIXTURE.replace(token, "")
                self.assertNotEqual(source, LOCALS_FIXTURE)
                self.assertTrue(locals_findings(source, "fixture"))
    def test_an_edited_off_probe_is_a_finding(self):
        source = LOCALS_FIXTURE.replace("r.status<500||r.status===503?0:1", "r.ok?0:1")
        findings = locals_findings(source, "fixture")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("`off` branch", findings[0])

    def test_a_probe_that_fails_on_503_is_a_finding(self):
        # AWS #189: liveness must survive a database outage in both modes.
        for old, new in (
            ("r.status<500||r.status===503?0:1", "r.status<500?0:1"),
            ("r.statusCode<500||r.statusCode===503?0:1", "r.statusCode<500?0:1"),
        ):
            with self.subTest(branch=old):
                source = LOCALS_FIXTURE.replace(old, new)
                self.assertNotEqual(source, LOCALS_FIXTURE)
                self.assertEqual(len(locals_findings(source, "fixture")), 1)
    def test_a_verifying_https_probe_is_a_finding(self):
        text = LOCALS_FIXTURE.replace("rejectUnauthorized:false", "rejectUnauthorized:true")
        self.assertEqual(len(locals_findings(text, "f")), 1)

    def test_an_http_probe_in_the_tls_branch_is_a_finding(self):
        text = LOCALS_FIXTURE.replace("require('https')", "require('http')")
        self.assertEqual(len(locals_findings(text, "f")), 1)

    def test_a_caller_overridable_env_var_is_a_finding(self):
        # Merged FIRST, a caller's web_environment would win.
        text = LOCALS_FIXTURE.replace(
            "merge(var.web_environment, {\n"
            "      CNA_API_INTERNAL_URL = local.api_internal_url\n"
            "      CNA_WEB_TLS_MODE     = var.web_tls_mode\n"
            "    })",
            "merge({\n"
            "      CNA_API_INTERNAL_URL = local.api_internal_url\n"
            "      CNA_WEB_TLS_MODE     = var.web_tls_mode\n"
            "    }, var.web_environment)",
        )
        self.assertEqual(len(locals_findings(text, "f")), 1)

    def test_the_env_var_on_the_api_is_a_finding(self):
        text = LOCALS_FIXTURE.replace(
            "for k, v in var.api_environment :",
            "for k, v in merge(var.api_environment, { CNA_WEB_TLS_MODE = var.web_tls_mode }) :",
        )
        self.assertEqual(len(locals_findings(text, "f")), 1)
        self.assertEqual(len(env_var_findings({"modules/compute/locals.tf": text})), 1)

    def test_a_quoted_env_var_elsewhere_is_a_finding(self):
        sources = {
            "modules/compute/locals.tf": LOCALS_FIXTURE,
            "modules/compute/extra.tf": 'locals {\n  x = [{ name = "CNA_WEB_TLS_MODE", value = "off" }]\n}\n',
        }
        self.assertEqual(len(env_var_findings(sources)), 1)

    def test_the_env_var_in_a_comment_or_description_is_not_a_finding(self):
        sources = {
            "modules/compute/locals.tf": LOCALS_FIXTURE,
            "modules/compute/variables.tf": (
                "# CNA_WEB_TLS_MODE is set in locals.tf\n"
                'variable "x" {\n  description = "Injected as CNA_WEB_TLS_MODE."\n}\n'
            ),
        }
        self.assertEqual(env_var_findings(sources), [])

    def test_missing_docs_are_findings(self):
        self.assertEqual(len(doc_findings("", "")), len(README_REQUIRED) + 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
