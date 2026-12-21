"""Offline guard: the in-VPC encryption decision, in both directions.

Board AWS ARCH-06 (#75). Two hops inside the VPC were plain HTTP. The owner's
answer was "fix now, would prefer HTTPS", and the two hops turned out to need
opposite treatments. This guard pins both, because each one regresses in a
different direction and each regression is silent.

  web -> api, over ECS Service Connect, carrying the CNA_API_TOKEN bearer
  token. Fixable here, and fixed here, behind `var.enable_service_connect_tls`
  — ON in both workload roots since 2026-12-13, off in the module itself.
  Turning it on provisions an AWS Private CA that bills monthly, per deployed
  appliance. The regression to stop is the gate rotting: a resource that slips
  the `count`, a CA quietly switched to general-purpose mode at eight times the
  price, the `tls` block deleted while the CA stays and bills, or a root
  default flipped back to `false` so the token goes back on the wire in clear.

  ALB -> web. Needed the core `cna:web-*` image to terminate TLS, which it
  does since core CORE #251 when CNA_WEB_TLS_MODE = self-signed; the opt-in
  here is `var.web_tls_mode` (AWS #180, guarded in full by
  `test_web_tls_mode.py`). The regression this guard still stops is the one it
  always stopped: a target group "hardened" to a LITERAL protocol that can
  disagree with what the container serves — HTTPS against a container in mode
  `off`, or HTTP against one in `self-signed` — producing an ALB whose health
  checks never pass and whose Terraform reads as fixed. So the target group
  and its health check must name the one local derived from the mode.

This is the same lesson `test_cloudfront_viewer_tls.py` records for the viewer
TLS floor: a setting that reads as hardened and is not is worse than the
finding it claims to close. So this guard asserts the honest shape in both
places, and asserts that README.md still explains why each one is what it is.

WHAT THIS GUARD ASSERTS, exactly:

 1. THE GATE EXISTS, AND EACH DOCUMENT DECLARES THE DEFAULT IT IS SUPPOSED TO.
    `enable_service_connect_tls` is declared in the compute module and in both
    workload roots, is `bool`, and its description names the price and the AWS
    pricing URL. The module defaults to `false`; BOTH WORKLOAD ROOTS default to
    `true` (owner decision, 2026-12-13). That asymmetry is asserted as a fact,
    in both directions: a module that drifts to `true` bills a future caller
    that omits the argument, and a root that drifts to `false` silently puts
    the CNA_API_TOKEN bearer credential back on the wire in clear. An operator
    who does not want the charge declines it in their own tfvars, which leaves
    these defaults alone.

    This section said "THE GATE EXISTS AND IS OFF" until 2026-12-13, when the
    owner decided both roots should ship on. The reasons recorded with that
    decision: the hop carries a bearer credential that is full API access until
    rotated, and the Azure appliance encrypts the equivalent hop at no cost, so
    an opt-in here would let the two clouds diverge on posture by accident.
 2. NOTHING IS HALF-GATED. Every resource in the compute module's
    `service_connect_tls.tf` carries `count = local.service_connect_tls_enabled`,
    and that local is exactly `var.enable_service_connect_tls ? 1 : 0`. A CA
    that slips the gate bills with nothing using it; a `tls` block that slips it
    fails the plan.
 3. NO acm-pca RESOURCE LIVES ANYWHERE ELSE under `infra/terraform`. One gated
    file, or the gate means nothing.
 4. THE CA IS CHEAP AND REACHABLE. `usage_mode = "SHORT_LIVED_CERTIFICATE"`,
    which AWS recommends for Service Connect and which costs $50 per CA per
    month against $400 for general purpose; and the tag
    `AmazonECSManaged = "true"`, without which every acm-pca action in
    `AmazonECSInfrastructureRolePolicyForServiceConnectTransportLayerSecurity`
    is denied by its `aws:ResourceTag/AmazonECSManaged` condition and TLS never
    comes up.
 5. THE TLS BLOCK IS WIRED. The api service's Service Connect `service` block
    holds a `dynamic "tls"` driven by the CA, naming both
    `issuer_cert_authority.aws_pca_authority_arn` and `role_arn`.
 6. THE INFRASTRUCTURE ROLE IS BOUNDED. It sets `permissions_boundary`, spelled
    as a reference. `test_deploy_role_least_privilege.py` asserts this across
    the whole tree; it is repeated here because this is the role that would
    otherwise be added without one.
 7. THE API CONNECTION STAYS HTTP; THE WEB HOP FOLLOWS ITS MODE.
    `api_internal_url` begins `http://`: the application's connection to the
    api is HTTP because the Service Connect proxy terminates TLS and the
    application talks to its own sidecar, so `https://` there would break the
    call and harden nothing. The ALB -> web hop is not fixed to either
    protocol: it depends on `var.web_tls_mode` (AWS #180), so the web target
    group and its health check name `local.web_target_protocol` — never a
    literal — and their protocol is the one the mode gives the container.
 8. THE STATEMENT SURVIVES. README.md still carries the operator-facing
    section: the price, the pricing URL, the extra grants an apply needs, and
    why the ALB -> web hop's TLS depended on the core web image and is now
    the opt-in `web_tls_mode`.

WHAT IT DOES NOT PROVE:

  * Nothing about a live account. No plan, no apply, no AWS call. It has not
    watched a TLS handshake, has not seen a certificate issued, and cannot show
    that an enabled deployment actually encrypts anything.
  * It has never been executed with the flag true. The resources below are
    structurally valid (`terraform validate` passes) and have never been
    applied.
  * It does not re-check AWS. Prices, the recommended usage mode, the managed
    policy name and the proxy's behaviour were read from the pages cited in
    `infra/terraform/modules/compute/service_connect_tls.tf` on 2026-12-12 and
    are pinned here as text. If AWS changes any of them this guard will keep
    enforcing the old truth until a human updates it.
  * It does not decide whether the bill is worth paying. That is the owner's
    call, recorded on board #75.
  * It reads literal HCL as text. Anything outside the small grammar below is
    reported as CANNOT RESOLVE OFFLINE and FAILS by that name; it is never
    treated as acceptable.

Python standard library only; no Terraform, no cloud, no init.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import tf_source  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
TERRAFORM_DIR = ROOT / "infra" / "terraform"
COMPUTE_DIR = TERRAFORM_DIR / "modules" / "compute"
SC_TLS_TF = COMPUTE_DIR / "service_connect_tls.tf"
COMPUTE_MAIN_TF = COMPUTE_DIR / "main.tf"
COMPUTE_LOCALS_TF = COMPUTE_DIR / "locals.tf"
COMPUTE_VARIABLES_TF = COMPUTE_DIR / "variables.tf"
README = ROOT / "README.md"

WORKLOAD_VARIABLE_FILES = (
    TERRAFORM_DIR / "environments" / "dev" / "workload" / "variables.tf",
    TERRAFORM_DIR / "environments" / "prod" / "workload" / "variables.tf",
)

GATE_VARIABLE = "enable_service_connect_tls"
GATE_LOCAL = "service_connect_tls_enabled"
GATE_LOCAL_EXPRESSION = f"var.{GATE_VARIABLE} ? 1 : 0"
GATE_COUNT = f"local.{GATE_LOCAL}"

# The cheap mode. AWS: "While Amazon ECS supports both modes, we recommend using
# short-lived certificates... running in short-lived mode offers significant
# cost savings over general purpose."
REQUIRED_USAGE_MODE = "SHORT_LIVED_CERTIFICATE"

# Without this tag every acm-pca action in the managed policy is denied by its
# aws:ResourceTag/AmazonECSManaged condition.
REQUIRED_CA_TAG = "AmazonECSManaged"
REQUIRED_CA_TAG_VALUE = "true"

ACMPCA_PREFIX = "aws_acmpca_"

PRICING_URL = "https://aws.amazon.com/private-ca/pricing/"
PRICE_PHRASE = "$50 per private CA per month"

PERMISSIONS_BOUNDARY_REFERENCES = (
    "local.permissions_boundary_arn",
    "var.permissions_boundary_arn",
)

# Phrases the operator-facing section must keep. Each is a fact a reader needs
# before flipping the gate or before changing how the ALB -> web hop follows
# web_tls_mode.
README_REQUIRED = (
    "Encryption in transit inside the VPC",
    GATE_VARIABLE,
    PRICE_PHRASE,
    PRICING_URL,
    REQUIRED_USAGE_MODE,
    REQUIRED_CA_TAG,
    "CNA_API_TOKEN",
    # The grants an apply needs. These used to be absent and the README said
    # so; they exist now, and the README must say THAT, because a reader who
    # still believes the old sentence will not run the bootstrap script.
    "acm-pca",
    "iam:PassRole",
    "ecs.amazonaws.com",
    # Who pays, and that it is on by default. A customer must be able to learn
    # the recurring charge from this file without reading Terraform.
    "per deployed appliance",
    # How to decline it.
    "enable_service_connect_tls = false",
    # The dev verification. The `http://`-client claim is an inference, not an
    # AWS sentence, and nothing has applied this yet; the README has to carry
    # the observable that settles it. ECSServiceConnectForTLS is the CloudTrail
    # roleSessionName AWS documents for this role, which is what shows the
    # handshake machinery actually ran.
    "ECSServiceConnectForTLS",
    # Why the ALB -> web hop's TLS needed the core web image, and where it is
    # now: opt-in through web_tls_mode (AWS #180), not plain by rule.
    "the core web image",
    "scripts/ci/test_service_connect_tls.py",
)


class CannotResolve(Exception):
    """Raised for any expression outside the documented grammar."""


# ─── Reading HCL as text ─────────────────────────────────────────────────────

RESOURCE_HEADER = re.compile(r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{')
VARIABLE_HEADER = re.compile(r'variable\s+"(?P<name>[^"]+)"\s*\{')
LOCALS_HEADER = re.compile(r"(?m)^[ \t]*locals[ \t]*\{")


def _block_header(keyword):
    return re.compile(r"(?m)^[ \t]*" + re.escape(keyword) + r"[ \t]*\{")


def _labelled_header(keyword, label):
    return re.compile(
        r"(?m)^[ \t]*"
        + re.escape(keyword)
        + r'[ \t]+"'
        + re.escape(label)
        + r'"[ \t]*\{'
    )


def blocks(text, header_pattern):
    return tf_source.blocks(text, header_pattern)


def collapse(expression):
    """Whitespace, including newlines, to single spaces; trailing comma gone."""
    return re.sub(r"\s+", " ", expression).strip().rstrip(",").strip()


def _matching(text, mask, start, opener, closer):
    depth = 0
    for i in range(start, len(text)):
        if not mask[i]:
            continue
        if text[i] == opener:
            depth += 1
        elif text[i] == closer:
            depth -= 1
            if depth == 0:
                return i
    return None


def attribute_expression(body, attribute):
    """The right-hand side of `attribute = ...` at any depth of this body, or
    None when the attribute is absent."""
    mask = tf_source.code_mask(body)
    for match in re.finditer(rf"(?m)^[ \t]*{re.escape(attribute)}[ \t]*=[ \t]*", body):
        if not mask[match.start()]:
            continue
        start = match.end()
        # A bracketed value, or a function call such as
        # `merge(var.tags, { ... })`, is taken whole by matching its bracket.
        # Walking lines instead stops at the first `Name = ...` inside the
        # literal and reads a truncated expression — which is how an earlier
        # draft of this guard decided the real CA had no AmazonECSManaged tag.
        opener_index = start
        call = re.match(r"[A-Za-z_][A-Za-z0-9_.]*\(", body[start:])
        if call:
            opener_index = start + call.end() - 1
        if opener_index < len(body) and body[opener_index] in "[{(":
            opener = body[opener_index]
            closer = {"[": "]", "{": "}", "(": ")"}[opener]
            end = _matching(body, mask, opener_index, opener, closer)
            if end is None:
                raise CannotResolve(f"`{attribute}` has an unbalanced {opener}")
            return collapse(body[start : end + 1])
        # A heredoc runs to its terminator, not to the first blank line. The
        # gate variable's description is one, and a line-walking reader stopped
        # at its first paragraph break and concluded the price was missing.
        heredoc = re.match(r"<<-?([A-Za-z_][A-Za-z0-9_]*)[ \t]*\n", body[start:])
        if heredoc:
            closer = re.search(
                r"\n[ \t]*" + re.escape(heredoc.group(1)) + r"[ \t]*(\n|$)",
                body[start:],
            )
            end = start + (closer.end() if closer else len(body) - start)
            return collapse(body[start:end])

        rest = body[start:]
        lines, taken = rest.split("\n"), []
        for index, line in enumerate(lines):
            taken.append(line)
            if index + 1 >= len(lines):
                break
            following = lines[index + 1]
            if re.match(r"[ \t]*[A-Za-z_][A-Za-z0-9_]*[ \t]*[={]", following):
                break
            if not following.strip():
                break
        return collapse("\n".join(taken))
    return None


QUOTED = re.compile(r'^"(?P<value>[^"\\]*)"$')


def unquote(expression):
    match = QUOTED.match((expression or "").strip())
    return match.group("value") if match else None


def declares_type_prefix(text, prefix):
    """True when this document declares any resource whose type starts with
    `prefix`, however it is spaced. Anchored on the `resource` keyword, which is
    code; the type name itself sits in a string and is masked."""
    mask = tf_source.code_mask(text)
    pattern = re.compile(r'resource\s*"' + re.escape(prefix))
    return any(mask[m.start()] for m in pattern.finditer(text))


# ─── 1. The gate variable ────────────────────────────────────────────────────


def gate_variable_findings(text, where, require_price=True, expected_default="false"):
    """Findings about `variable "enable_service_connect_tls"` in one document.

    `expected_default` is the default this document is SUPPOSED to declare, not
    a relaxation. The module and the two workload roots want opposite values
    and both wants are load-bearing, so one is pinned per document:

      modules/compute                   false — a shared module that defaults
                                              to provisioning a billable CA is
                                              a trap for any future caller that
                                              omits the argument.
      environments/{dev,prod}/workload  true  — owner decision, 2026-12-13. The
                                              hop carries CNA_API_TOKEN, and
                                              the Azure appliance encrypts the
                                              same hop for free, so an opt-in
                                              would let the clouds diverge.

    A document whose default is not the one named here is a finding either way.
    Flipping a root back to `false` silently is as much a regression as the
    module acquiring a `true`: the first is a security regression against a
    recorded decision, the second is a surprise bill.
    """
    findings = []
    parsed = 0
    for match, body in blocks(text, VARIABLE_HEADER):
        if match.group("name") != GATE_VARIABLE:
            continue
        parsed += 1
        try:
            kind = attribute_expression(body, "type")
            default = attribute_expression(body, "default")
            description = attribute_expression(body, "description")
        except CannotResolve as error:
            findings.append(f"{where}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if collapse(kind or "") != "bool":
            findings.append(
                f"{where}: `{GATE_VARIABLE}` is type `{kind}`, expected `bool`"
            )
        if collapse(default or "") != expected_default:
            if expected_default == "false":
                why = (
                    "An AWS Private CA bills monthly from the moment it exists, "
                    "so no caller of this module gets one by omitting the "
                    "argument. The workload roots, which own the bill, say "
                    "`true` explicitly."
                )
            else:
                why = (
                    "This root is on by the owner's decision of 2026-12-13: the "
                    "web -> api hop carries CNA_API_TOKEN, a bearer credential "
                    "that is full API access until rotated, and the Azure "
                    "appliance encrypts the same hop for free. Turning it off "
                    "for one deployment is a tfvars entry, not a change to this "
                    "default."
                )
            findings.append(
                f"{where}: `{GATE_VARIABLE}` defaults to `{default}`, expected "
                f"`{expected_default}`. {why}"
            )
        if require_price:
            text_of_description = description or ""
            for phrase in (PRICE_PHRASE, PRICING_URL):
                if phrase not in text_of_description:
                    findings.append(
                        f"{where}: `{GATE_VARIABLE}`'s description no longer says "
                        f"{phrase!r}. The recurring cost has to be readable where "
                        "the switch is, not only in the README."
                    )
    if parsed == 0:
        if declares_gate_variable(text):
            findings.append(
                f"{where}: CANNOT RESOLVE OFFLINE — `{GATE_VARIABLE}` appears as a "
                "variable declaration but no block could be parsed out of it. "
                "This guard does not pass what it cannot read."
            )
        else:
            findings.append(f"{where}: `{GATE_VARIABLE}` is not declared")
    return findings


def declares_gate_variable(text):
    mask = tf_source.code_mask(text)
    pattern = re.compile(r'variable\s*"' + re.escape(GATE_VARIABLE) + r'"')
    return any(mask[m.start()] for m in pattern.finditer(text))


# ─── 2. The local, and nothing half-gated ────────────────────────────────────


def gate_local_findings(text, where):
    """`local.service_connect_tls_enabled` is exactly the ternary on the gate."""
    for _match, body in blocks(text, LOCALS_HEADER):
        try:
            expression = attribute_expression(body, GATE_LOCAL)
        except CannotResolve as error:
            return [f"{where}: CANNOT RESOLVE OFFLINE — {error}"]
        if expression is None:
            continue
        if collapse(expression) != GATE_LOCAL_EXPRESSION:
            return [
                f"{where}: `{GATE_LOCAL}` is `{expression}`, expected "
                f"`{GATE_LOCAL_EXPRESSION}`. Every resource in this file counts "
                "off it, so anything else re-aims the whole gate at once."
            ]
        return []
    return [f"{where}: `{GATE_LOCAL}` is not defined"]


def gating_findings(text, where):
    """Every resource in the document counts off the gate local."""
    findings = []
    parsed = 0
    for match, body in blocks(text, RESOURCE_HEADER):
        parsed += 1
        label = f"{match.group('type')}.{match.group('name')}"
        try:
            count = attribute_expression(body, "count")
        except CannotResolve as error:
            findings.append(f"{where}: {label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if count is None:
            findings.append(
                f"{where}: {label} has no `count`, so it is created whatever "
                f"`{GATE_VARIABLE}` says. An AWS Private CA outside the gate "
                "bills every month with nothing using it."
            )
        elif collapse(count) != GATE_COUNT:
            findings.append(
                f"{where}: {label} counts off `{count}`, expected `{GATE_COUNT}` "
                "— one gate, or the parts can disagree with each other."
            )
    if parsed == 0:
        findings.append(
            f"{where}: CANNOT RESOLVE OFFLINE — no resource block could be parsed "
            "out of this document. This guard does not pass what it cannot read."
        )
    return findings


# ─── 3./4. The certificate authority ─────────────────────────────────────────

CA_TYPE = "aws_acmpca_certificate_authority"


def certificate_authority_findings(text, where):
    findings = []
    parsed = 0
    for match, body in blocks(text, RESOURCE_HEADER):
        if match.group("type") != CA_TYPE:
            continue
        parsed += 1
        label = f"{CA_TYPE}.{match.group('name')}"
        try:
            usage_mode = attribute_expression(body, "usage_mode")
            tags = attribute_expression(body, "tags")
        except CannotResolve as error:
            findings.append(f"{where}: {label}: CANNOT RESOLVE OFFLINE — {error}")
            continue

        if unquote(usage_mode) != REQUIRED_USAGE_MODE:
            findings.append(
                f"{where}: {label}: `usage_mode` is `{usage_mode}`, expected "
                f'"{REQUIRED_USAGE_MODE}". General-purpose mode is eight times '
                "the monthly charge ($400 against $50) and AWS recommends "
                "short-lived for Service Connect; certificates here rotate every "
                "five days and never need a longer life."
            )
        if tags is None:
            findings.append(f"{where}: {label}: no `tags`")
        elif not re.search(
            re.escape(REQUIRED_CA_TAG)
            + r'\s*=\s*"'
            + re.escape(REQUIRED_CA_TAG_VALUE)
            + r'"',
            tags,
        ):
            findings.append(
                f"{where}: {label}: tags do not set "
                f'`{REQUIRED_CA_TAG} = "{REQUIRED_CA_TAG_VALUE}"`. Every acm-pca '
                "action in the ECS managed policy is conditioned on "
                "`aws:ResourceTag/AmazonECSManaged`, so an untagged CA is one ECS "
                "cannot use: the service deploys and then issues no certificate."
            )
    if parsed == 0:
        findings.append(f"{where}: no {CA_TYPE} found to check")
    return findings


def stray_acmpca_findings(sources):
    """`{relative path: text}` -> findings. No acm-pca resource outside the one
    gated file."""
    allowed = SC_TLS_TF.relative_to(TERRAFORM_DIR).as_posix()
    return [
        f"{path}: declares an `{ACMPCA_PREFIX}*` resource outside {allowed}. "
        "The gate covers that one file; a private CA declared anywhere else is "
        "outside it and bills regardless."
        for path, text in sorted(sources.items())
        if path != allowed and declares_type_prefix(text, ACMPCA_PREFIX)
    ]


# ─── 5. The tls block on the api service ─────────────────────────────────────


def tls_block_findings(text, where):
    """The api service's Service Connect `service` block carries a gated
    `dynamic "tls"` naming the CA and the role."""
    findings = []
    services = 0
    for match, body in blocks(text, RESOURCE_HEADER):
        if match.group("type") != "aws_ecs_service" or match.group("name") != "api":
            continue
        services += 1
        configurations = [
            inner
            for _h, inner in blocks(
                body, _block_header("service_connect_configuration")
            )
        ]
        if len(configurations) != 1:
            findings.append(
                f"{where}: aws_ecs_service.api has {len(configurations)} "
                "`service_connect_configuration` blocks, expected 1"
            )
            continue
        inner_services = [
            i for _h, i in blocks(configurations[0], _block_header("service"))
        ]
        if len(inner_services) != 1:
            findings.append(
                f"{where}: aws_ecs_service.api has {len(inner_services)} Service "
                "Connect `service` blocks, expected 1"
            )
            continue
        findings.extend(_one_tls(where, inner_services[0]))
    if services != 1:
        findings.append(
            f"{where}: CANNOT RESOLVE OFFLINE — {services} `aws_ecs_service.api` "
            "blocks parsed, expected 1. This guard does not pass what it cannot "
            "read."
        )
    return findings


def _one_tls(where, service_body):
    findings = []
    dynamics = [i for _h, i in blocks(service_body, _labelled_header("dynamic", "tls"))]
    statics = [i for _h, i in blocks(service_body, _block_header("tls"))]
    if len(dynamics) + len(statics) == 0:
        findings.append(
            f"{where}: aws_ecs_service.api's Service Connect `service` block has "
            "no `tls` block, so the web -> api hop — the one carrying the "
            "CNA_API_TOKEN bearer token — is plain TCP between the two proxies. "
            "AWS ARCH-06 (#75) is the finding this closes."
        )
        return findings
    if statics:
        findings.append(
            f"{where}: aws_ecs_service.api has a static `tls` block. It must be "
            f'`dynamic "tls"` driven by the gated CA, or TLS is configured '
            "against a certificate authority that does not exist and the plan "
            "fails."
        )
        return findings
    if len(dynamics) != 1:
        findings.append(f'{where}: {len(dynamics)} `dynamic "tls"` blocks, expected 1')
        return findings

    body = dynamics[0]
    try:
        for_each = attribute_expression(body, "for_each")
        role_arn = attribute_expression(body, "role_arn")
        authority = attribute_expression(body, "aws_pca_authority_arn")
    except CannotResolve as error:
        return [f"{where}: CANNOT RESOLVE OFFLINE — {error}"]

    expected_for_each = "aws_acmpca_certificate_authority.service_connect"
    if collapse(for_each or "") != expected_for_each:
        findings.append(
            f'{where}: `dynamic "tls"` iterates `{for_each}`, expected '
            f"`{expected_for_each}` — driving it from the gated CA is what keeps "
            "the block and the authority switched on and off together."
        )
    if role_arn is None:
        findings.append(
            f"{where}: the `tls` block sets no `role_arn`. ECS needs the "
            "infrastructure role to issue certificates and to store their "
            "private keys."
        )
    if authority is None:
        findings.append(
            f"{where}: the `tls` block sets no "
            "`issuer_cert_authority.aws_pca_authority_arn`."
        )
    return findings


# ─── 6. The infrastructure role is bounded ───────────────────────────────────


def bounded_role_findings(text, where):
    findings = []
    for match, body in blocks(text, RESOURCE_HEADER):
        if match.group("type") != "aws_iam_role":
            continue
        label = f"aws_iam_role.{match.group('name')}"
        try:
            boundary = attribute_expression(body, "permissions_boundary")
        except CannotResolve as error:
            findings.append(f"{where}: {label}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        if (
            boundary is None
            or collapse(boundary) not in PERMISSIONS_BOUNDARY_REFERENCES
        ):
            findings.append(
                f"{where}: {label}: `permissions_boundary` is `{boundary}`, "
                f"expected one of {', '.join(PERMISSIONS_BOUNDARY_REFERENCES)}. The "
                "deploy role's `iam:CreateRole` grant is conditioned on "
                "`iam:PermissionsBoundary`, so an unbounded role is denied at "
                "apply, not warned about."
            )
    return findings


# ─── 7. The api connection stays HTTP; the web hop follows web_tls_mode ─────


def api_internal_url_findings(text, where):
    for _match, body in blocks(text, LOCALS_HEADER):
        try:
            url = attribute_expression(body, "api_internal_url")
        except CannotResolve as error:
            return [f"{where}: CANNOT RESOLVE OFFLINE — {error}"]
        if url is None:
            continue
        if not collapse(url).startswith('"http://'):
            return [
                f"{where}: `api_internal_url` is `{url}`. It must stay `http://`: "
                "the application talks to the Service Connect proxy in its own "
                "task, and the proxy — not the application — terminates TLS. "
                "Writing `https://` here encrypts nothing extra and breaks the "
                "call, which is the failure mode this guard exists to prevent."
            ]
        return []
    return [f"{where}: `api_internal_url` is not defined"]


WEB_TARGET_PROTOCOL = "local.web_target_protocol"


def web_target_group_findings(text, where):
    """The web target group and its health check take their protocol from the
    one local derived from `var.web_tls_mode` — never from a literal."""
    findings = []
    parsed = 0
    for match, body in blocks(text, RESOURCE_HEADER):
        if match.group("type") != "aws_lb_target_group" or match.group("name") != "web":
            continue
        parsed += 1
        try:
            protocol = attribute_expression(body, "protocol")
        except CannotResolve as error:
            findings.append(f"{where}: CANNOT RESOLVE OFFLINE — {error}")
            continue
        health = [i for _h, i in blocks(body, _block_header("health_check"))]
        values = [protocol] + [attribute_expression(h, "protocol") for h in health]
        for value in values:
            if collapse(value or "") != WEB_TARGET_PROTOCOL:
                findings.append(
                    f"{where}: the web target group sets `protocol = {value}`, "
                    f"expected `{WEB_TARGET_PROTOCOL}`. The core `cna:web-*` "
                    "image serves HTTPS only when CNA_WEB_TLS_MODE is "
                    "`self-signed` and plain HTTP otherwise (core CORE #251), "
                    "and this module sets that variable from var.web_tls_mode "
                    "(AWS #180). A literal protocol can disagree with the "
                    "container, which gives an ALB whose health checks never "
                    "pass, and Terraform that reads as fixed."
                )
    if parsed != 1:
        findings.append(
            f"{where}: CANNOT RESOLVE OFFLINE — {parsed} `aws_lb_target_group.web` "
            "blocks parsed, expected 1."
        )
    return findings


# ─── 8. The README statement ─────────────────────────────────────────────────


def readme_findings(readme_text):
    return [
        f"README.md no longer contains {phrase!r}; the operator-facing statement "
        "of the in-VPC encryption decision is how its price, its prerequisites "
        "and its cross-repo half stay visible."
        for phrase in README_REQUIRED
        if phrase not in readme_text
    ]


# ─── Tests over the real tree ────────────────────────────────────────────────


class RepositoryTests(unittest.TestCase):
    def setUp(self):
        self.sc_tls = tf_source.read(SC_TLS_TF)
        self.compute_main = tf_source.read(COMPUTE_MAIN_TF)
        self.compute_locals = tf_source.read(COMPUTE_LOCALS_TF)

    def test_the_gate_is_declared_and_off_in_the_module(self):
        findings = gate_variable_findings(
            tf_source.read(COMPUTE_VARIABLES_TF), "modules/compute/variables.tf"
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_gate_is_declared_and_on_in_both_workload_roots(self):
        """Both roots, not one. The two clouds and the two environments all
        agree on purpose; a root that drifts back to `false` is a silent
        downgrade of a decision the owner recorded on 2026-12-13."""
        self.assertEqual(
            len(WORKLOAD_VARIABLE_FILES),
            2,
            "this guard expects exactly the dev and prod workload roots; a "
            "third root would need its own intended default recorded here.",
        )
        for path in WORKLOAD_VARIABLE_FILES:
            where = path.relative_to(ROOT).as_posix()
            with self.subTest(root=where):
                findings = gate_variable_findings(
                    tf_source.read(path), where, expected_default="true"
                )
                self.assertEqual(findings, [], "\n".join(findings))

    def test_the_module_default_stays_off_while_the_roots_are_on(self):
        """The asymmetry itself, asserted as one fact rather than two.

        It is the shape that is easy to "tidy" into agreement in either
        direction, and both tidyings are defects: a module default of `true`
        bills a future caller that omits the argument, and a root default of
        `false` quietly undoes the owner's decision.
        """
        module = attribute_expression(
            next(
                body
                for match, body in blocks(
                    tf_source.read(COMPUTE_VARIABLES_TF), VARIABLE_HEADER
                )
                if match.group("name") == GATE_VARIABLE
            ),
            "default",
        )
        self.assertEqual(
            collapse(module or ""),
            "false",
            "modules/compute must keep defaulting the gate to false even "
            "though both roots set it true.",
        )
        for path in WORKLOAD_VARIABLE_FILES:
            where = path.relative_to(ROOT).as_posix()
            root = attribute_expression(
                next(
                    body
                    for match, body in blocks(tf_source.read(path), VARIABLE_HEADER)
                    if match.group("name") == GATE_VARIABLE
                ),
                "default",
            )
            self.assertEqual(
                collapse(root or ""),
                "true",
                f"{where} must set the gate true explicitly; it cannot inherit "
                "the module's deliberately-off default.",
            )

    def test_the_gate_local_is_the_ternary_on_the_gate(self):
        findings = gate_local_findings(self.sc_tls, "service_connect_tls.tf")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_every_resource_in_the_file_counts_off_the_gate(self):
        findings = gating_findings(self.sc_tls, "service_connect_tls.tf")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_certificate_authority_is_short_lived_and_ecs_managed(self):
        findings = certificate_authority_findings(self.sc_tls, "service_connect_tls.tf")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_no_acmpca_resource_lives_outside_the_gated_file(self):
        findings = stray_acmpca_findings(tf_source.terraform_sources(TERRAFORM_DIR))
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_api_service_carries_the_gated_tls_block(self):
        findings = tls_block_findings(self.compute_main, "modules/compute/main.tf")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_infrastructure_role_carries_a_permissions_boundary(self):
        findings = bounded_role_findings(self.sc_tls, "service_connect_tls.tf")
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_api_internal_url_stays_http(self):
        findings = api_internal_url_findings(
            self.compute_locals, "modules/compute/locals.tf"
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_web_target_group_follows_the_mode(self):
        findings = web_target_group_findings(
            self.compute_main, "modules/compute/main.tf"
        )
        self.assertEqual(findings, [], "\n".join(findings))

    def test_the_readme_still_states_the_decision(self):
        findings = readme_findings(README.read_text(encoding="utf-8"))
        self.assertEqual(findings, [], "\n".join(findings))


# ─── Negative self-tests ─────────────────────────────────────────────────────

GATE_VAR = """variable "enable_service_connect_tls" {
  description = "Costs $50 per private CA per month, see https://aws.amazon.com/private-ca/pricing/ for the rest."
  type        = bool
  default     = false
}
"""

LOCALS = """locals {
  service_connect_tls_enabled = var.enable_service_connect_tls ? 1 : 0
}
"""

CA = """resource "aws_acmpca_certificate_authority" "service_connect" {
  count      = local.service_connect_tls_enabled
  type       = "ROOT"
  usage_mode = "SHORT_LIVED_CERTIFICATE"

  tags = merge(var.tags, {
    Name             = local.service_connect_ca_name
    AmazonECSManaged = "true"
  })
}
"""

ROLE = """resource "aws_iam_role" "service_connect_tls" {
  count                = local.service_connect_tls_enabled
  name                 = local.service_connect_tls_role_name
  permissions_boundary = var.permissions_boundary_arn
}
"""

SERVICE = """resource "aws_ecs_service" "api" {
  name = local.api_service_name

  service_connect_configuration {
    enabled = true

    service {
      port_name = local.api_discovery_name

      client_alias {
        port     = var.api_target_port
        dns_name = local.api_discovery_name
      }

      dynamic "tls" {
        for_each = aws_acmpca_certificate_authority.service_connect

        content {
          role_arn = aws_iam_role.service_connect_tls[0].arn

          issuer_cert_authority {
            aws_pca_authority_arn = tls.value.arn
          }
        }
      }
    }
  }
}
"""

TARGET_GROUP = """resource "aws_lb_target_group" "web" {
  name     = local.web_target_group_name
  protocol = local.web_target_protocol

  health_check {
    path     = "/api/health"
    protocol = local.web_target_protocol
  }
}
"""

URL_LOCALS = """locals {
  api_discovery_name = "api"
  api_internal_url   = "http://${local.api_discovery_name}:${var.api_target_port}"
}
"""


class GuardCatchesTheDefectTests(unittest.TestCase):
    # ── the gate ─────────────────────────────────────────────────────────────

    def test_the_real_gate_passes(self):
        self.assertEqual(gate_variable_findings(GATE_VAR, "fixture"), [])

    def test_a_gate_defaulting_to_true_is_a_finding(self):
        # The defect that bills the owner $50 a month without a decision.
        findings = gate_variable_findings(
            GATE_VAR.replace("default     = false", "default     = true"), "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("bills monthly", findings[0])

    def test_a_root_gate_defaulting_to_false_is_a_finding(self):
        """The opposite regression, now that the roots are on.

        `false` in a workload root is the easy, innocent-looking edit that
        undoes the owner's 2026-12-13 decision and puts CNA_API_TOKEN back on
        the wire in clear. It has to fail as hard as a surprise bill does.
        """
        findings = gate_variable_findings(
            GATE_VAR, "fixture", expected_default="true"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CNA_API_TOKEN", findings[0])

    def test_a_root_gate_defaulting_to_true_is_accepted(self):
        findings = gate_variable_findings(
            GATE_VAR.replace("default     = false", "default     = true"),
            "fixture",
            expected_default="true",
        )
        self.assertEqual(findings, [])

    def test_a_gate_that_is_not_a_bool_is_a_finding(self):
        findings = gate_variable_findings(
            GATE_VAR.replace("type        = bool", "type        = string"), "fixture"
        )
        self.assertTrue(any("expected `bool`" in f for f in findings), findings)

    def test_a_description_that_drops_the_price_is_a_finding(self):
        findings = gate_variable_findings(
            GATE_VAR.replace("Costs $50 per private CA per month, see ", "See "),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(PRICE_PHRASE, findings[0])

    def test_a_missing_gate_is_a_finding(self):
        findings = gate_variable_findings('variable "other" {}\n', "fixture")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("is not declared", findings[0])

    def test_a_commented_out_gate_is_not_read_as_declared(self):
        findings = gate_variable_findings(
            '# variable "enable_service_connect_tls" { default = false }\n', "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("is not declared", findings[0])

    def test_an_unparsable_gate_fails_closed(self):
        findings = gate_variable_findings(
            'variable"enable_service_connect_tls"\n', "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    # ── the local and the gating ─────────────────────────────────────────────

    def test_the_real_local_passes(self):
        self.assertEqual(gate_local_findings(LOCALS, "fixture"), [])

    def test_a_local_aimed_at_another_variable_is_a_finding(self):
        findings = gate_local_findings(
            LOCALS.replace("var.enable_service_connect_tls", "var.enable_xray"),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("re-aims the whole gate", findings[0])

    def test_a_local_hardwired_on_is_a_finding(self):
        findings = gate_local_findings(
            LOCALS.replace("var.enable_service_connect_tls ? 1 : 0", "1"), "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(GATE_LOCAL_EXPRESSION, findings[0])

    def test_the_real_resources_are_gated(self):
        self.assertEqual(gating_findings(CA + ROLE, "fixture"), [])

    def test_a_resource_that_slips_the_gate_is_a_finding(self):
        # The expensive defect: a CA created unconditionally.
        findings = gating_findings(
            CA.replace("  count      = local.service_connect_tls_enabled\n", "") + ROLE,
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("bills every month with nothing using it", findings[0])

    def test_a_resource_gated_on_something_else_is_a_finding(self):
        findings = gating_findings(
            CA.replace("local.service_connect_tls_enabled", "var.enable_xray ? 1 : 0")
            + ROLE,
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("one gate", findings[0])

    def test_a_document_with_no_parsable_resource_fails_closed(self):
        findings = gating_findings("# nothing here\n", "fixture")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    # ── the certificate authority ────────────────────────────────────────────

    def test_the_real_authority_passes(self):
        self.assertEqual(certificate_authority_findings(CA, "fixture"), [])

    def test_general_purpose_mode_is_a_finding(self):
        # The 8x bill, arrived at by deleting one word.
        findings = certificate_authority_findings(
            CA.replace('"SHORT_LIVED_CERTIFICATE"', '"GENERAL_PURPOSE"'), "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("eight times the monthly charge", findings[0])

    def test_an_absent_usage_mode_is_a_finding(self):
        # AWS defaults to GENERAL_PURPOSE, so silence is the expensive answer.
        findings = certificate_authority_findings(
            CA.replace('  usage_mode = "SHORT_LIVED_CERTIFICATE"\n', ""), "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("eight times the monthly charge", findings[0])

    def test_a_missing_ecs_managed_tag_is_a_finding(self):
        findings = certificate_authority_findings(
            CA.replace('    AmazonECSManaged = "true"\n', ""), "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("aws:ResourceTag/AmazonECSManaged", findings[0])

    def test_the_ecs_managed_tag_set_to_false_is_a_finding(self):
        findings = certificate_authority_findings(
            CA.replace('AmazonECSManaged = "true"', 'AmazonECSManaged = "false"'),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("aws:ResourceTag/AmazonECSManaged", findings[0])

    def test_a_file_with_no_authority_is_a_finding(self):
        findings = certificate_authority_findings(ROLE, "fixture")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("no aws_acmpca_certificate_authority", findings[0])

    def test_an_authority_declared_elsewhere_is_a_finding(self):
        findings = stray_acmpca_findings({"modules/security/main.tf": CA})
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("outside", findings[0])

    def test_the_gated_file_itself_is_not_a_stray(self):
        allowed = SC_TLS_TF.relative_to(TERRAFORM_DIR).as_posix()
        self.assertEqual(stray_acmpca_findings({allowed: CA}), [])

    def test_an_authority_named_only_in_a_comment_is_not_a_stray(self):
        self.assertEqual(
            stray_acmpca_findings(
                {
                    "modules/x/main.tf": '# resource "aws_acmpca_certificate_authority" "x"\n'
                }
            ),
            [],
        )

    # ── the tls block ────────────────────────────────────────────────────────

    def test_the_real_service_passes(self):
        self.assertEqual(tls_block_findings(SERVICE, "fixture"), [])

    def test_a_service_with_no_tls_block_is_a_finding(self):
        # The state this issue found the repository in.
        start = SERVICE.index('      dynamic "tls"')
        end = SERVICE.index("    }\n  }\n}")
        findings = tls_block_findings(SERVICE[:start] + SERVICE[end:], "fixture")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CNA_API_TOKEN", findings[0])

    def test_a_tls_block_iterating_something_else_is_a_finding(self):
        findings = tls_block_findings(
            SERVICE.replace(
                "for_each = aws_acmpca_certificate_authority.service_connect",
                "for_each = var.enable_service_connect_tls ? [1] : []",
            ),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("switched on and off together", findings[0])

    def test_a_tls_block_without_a_role_is_a_finding(self):
        findings = tls_block_findings(
            SERVICE.replace(
                "          role_arn = aws_iam_role.service_connect_tls[0].arn\n", ""
            ),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("role_arn", findings[0])

    def test_a_static_tls_block_is_a_finding(self):
        findings = tls_block_findings(
            SERVICE.replace('dynamic "tls" {', "tls {").replace(
                "        for_each = aws_acmpca_certificate_authority.service_connect\n\n"
                "        content {\n",
                "",
            ),
            "fixture",
        )
        self.assertTrue(findings)
        self.assertIn("static `tls` block", findings[0])

    def test_a_missing_api_service_fails_closed(self):
        findings = tls_block_findings(
            'resource "aws_ecs_service" "web" {}\n', "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    # ── the bounded role ─────────────────────────────────────────────────────

    def test_the_real_role_passes(self):
        self.assertEqual(bounded_role_findings(ROLE, "fixture"), [])

    def test_an_unbounded_role_is_a_finding(self):
        findings = bounded_role_findings(
            ROLE.replace("  permissions_boundary = var.permissions_boundary_arn\n", ""),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("denied at apply", findings[0])

    def test_a_literal_boundary_arn_is_a_finding(self):
        findings = bounded_role_findings(
            ROLE.replace("var.permissions_boundary_arn", '"arn:aws:iam::1:policy/x"'),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("permissions_boundary", findings[0])

    # ── the api connection stays HTTP ────────────────────────────────────────

    def test_the_real_url_passes(self):
        self.assertEqual(api_internal_url_findings(URL_LOCALS, "fixture"), [])

    def test_an_https_internal_url_is_a_finding(self):
        # The plausible-looking "fix" that breaks the call and hardens nothing.
        findings = api_internal_url_findings(
            URL_LOCALS.replace('"http://', '"https://'), "fixture"
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("breaks the call", findings[0])

    def test_the_real_target_group_passes(self):
        self.assertEqual(web_target_group_findings(TARGET_GROUP, "fixture"), [])

    def test_a_literal_https_target_group_is_a_finding(self):
        findings = web_target_group_findings(
            TARGET_GROUP.replace(
                "  protocol = local.web_target_protocol\n\n", '  protocol = "HTTPS"\n\n'
            ),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("core `cna:web-*`", findings[0])

    def test_a_literal_http_target_group_is_a_finding(self):
        # The pre-#180 shape: correct only while the mode is `off`, and silently
        # wrong the moment an operator opts in.
        findings = web_target_group_findings(
            TARGET_GROUP.replace(
                "  protocol = local.web_target_protocol\n\n", '  protocol = "HTTP"\n\n'
            ),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("var.web_tls_mode", findings[0])

    def test_a_literal_https_health_check_is_a_finding(self):
        findings = web_target_group_findings(
            TARGET_GROUP.replace(
                "    protocol = local.web_target_protocol", '    protocol = "HTTPS"'
            ),
            "fixture",
        )
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("health checks never pass", findings[0])

    def test_a_missing_target_group_fails_closed(self):
        findings = web_target_group_findings("# none\n", "fixture")
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("CANNOT RESOLVE OFFLINE", findings[0])

    # ── whitespace and line endings ──────────────────────────────────────────
    #
    # Every anchor has to mean the same thing under LF and CRLF, whatever
    # `.gitattributes` pins a checkout to (LF, since AWS #150). Each case
    # checks BOTH directions: the good value still parses and passes, and the
    # bad value is still caught. Asserting only "does not fail" would pass just
    # as well on a fixture that stopped parsing altogether.

    WHITESPACE_VARIANTS = {
        "CRLF throughout": lambda t: t.replace("\n", "\r\n"),
        "lone CR line endings": lambda t: t.replace("\n", "\r"),
        "tabs for indentation": lambda t: re.sub(r"(?m)^ +", "\t", t),
        "ragged alignment": lambda t: re.sub(r" +=", " =", t),
        "blank lines inside blocks": lambda t: t.replace("{\n", "{\n\n"),
    }

    def test_the_authority_reads_the_same_under_every_whitespace_variant(self):
        bad = CA.replace('"SHORT_LIVED_CERTIFICATE"', '"GENERAL_PURPOSE"')
        for label, mutate in self.WHITESPACE_VARIANTS.items():
            with self.subTest(variant=label):
                good_text = tf_source.normalise_newlines(mutate(CA))
                # The fixture must still be READ, not merely not-fail.
                self.assertEqual(
                    len([m for m, _b in blocks(good_text, RESOURCE_HEADER)]),
                    1,
                    f"the {label} fixture no longer parses, so the case is vacuous",
                )
                self.assertEqual(
                    certificate_authority_findings(good_text, "fixture"), []
                )
                findings = certificate_authority_findings(
                    tf_source.normalise_newlines(mutate(bad)), "fixture"
                )
                self.assertEqual(len(findings), 1, f"{label}: {findings}")
                self.assertIn("eight times", findings[0])

    def test_the_gate_reads_the_same_under_every_whitespace_variant(self):
        bad = GATE_VAR.replace("default     = false", "default     = true")
        for label, mutate in self.WHITESPACE_VARIANTS.items():
            with self.subTest(variant=label):
                good_text = tf_source.normalise_newlines(mutate(GATE_VAR))
                self.assertEqual(
                    len([m for m, _b in blocks(good_text, VARIABLE_HEADER)]),
                    1,
                    f"the {label} fixture no longer parses, so the case is vacuous",
                )
                self.assertEqual(gate_variable_findings(good_text, "fixture"), [])
                findings = gate_variable_findings(
                    tf_source.normalise_newlines(mutate(bad)), "fixture"
                )
                self.assertTrue(
                    any("bills monthly" in f for f in findings), f"{label}: {findings}"
                )

    # ── the README statement ─────────────────────────────────────────────────

    def test_a_readme_with_every_phrase_passes(self):
        self.assertEqual(readme_findings("\n".join(README_REQUIRED)), [])

    def test_a_readme_that_drops_the_price_is_a_finding(self):
        text = "\n".join(p for p in README_REQUIRED if p != PRICE_PHRASE)
        findings = readme_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn(PRICE_PHRASE, findings[0])

    def test_a_readme_that_drops_the_cross_repo_reason_is_a_finding(self):
        text = "\n".join(p for p in README_REQUIRED if p != "the core web image")
        findings = readme_findings(text)
        self.assertEqual(len(findings), 1, findings)
        self.assertIn("the core web image", findings[0])


if __name__ == "__main__":
    unittest.main(verbosity=2)
