"""Record the live ECS Service Connect TLS verdict into the deployment manifest.

AWS #156, the AWS half of the question AZURE #114 answered for Container Apps:
can the control that encrypts the web -> api hop be switched off out of band
without `terraform plan` noticing?

WHAT THE PROVIDER SOURCE SAYS (hashicorp/terraform-provider-aws v5.100.0, the
version every `.terraform.lock.hcl` here pins; read 2026-12-21)

The `tls` block is NOT write-only. In internal/service/ecs/service.go:

  * `expandTLS` (L2747-2767) writes `issuer_cert_authority`, `kms_key` and
    `role_arn`; `flattenServiceConnectTLSConfiguration` (L2769-2783) and
    `flattenServiceConnectTLSCertificateAuthority` (L2802-2810) read every one
    of them back, and `flattenServiceConnectServices` (L2705-2707) sets `tls`
    only when the API returns it -- so a service whose TLS was removed reads
    back with no `tls` block and the next plan shows a diff.
  * `resourceServiceRead` (L1415-1421) takes that configuration from the
    deployment whose status is PRIMARY, which is where DescribeServices
    returns it (`deployments[].serviceConnectConfiguration`).

So the Azure defect -- the encrypting property written and never read -- does
not exist here. Two narrower gaps do, and they are why this check exists anyway:

  1. `resourceServiceRead` sets `service_connect_configuration` only
     `if v := deployment.ServiceConnectConfiguration; v != nil` (L1417). A
     PRIMARY deployment that carries no Service Connect configuration at all
     leaves the previous state untouched, so that case is invisible to plan.
  2. Terraform only sees drift when somebody runs a plan. This check reads the
     live service on every deploy, from the same session that applied it, and
     makes the deployment's health verdict depend on what it read.

THE CHECK

`210-deploy.yml` reads the `service_connect_tls` Terraform output (whether TLS
is meant to be on, the expected CA ARN, and which services publish behind it),
asks this script which services to read (`--services-to-read`), calls
`aws ecs describe-services` on them, and hands the raw stdout and both exit
codes here. For every expected service the PRIMARY deployment's
`serviceConnectConfiguration.services[].tls.issuerCertificateAuthority
.awsPcaAuthorityArn` must equal the expected CA ARN.

EVIDENCE, NOT A HARD FAILURE -- like the Bedrock path check in the same job and
Azure's peer-encryption recorder. The verdict lands in the manifest's
`validation_checks`; `scripts/ci/evaluate_deployment_evidence.py` (shared with
the Azure appliance, unchanged) already refuses `healthy` while any check is
neither `passed` nor `not_applicable`.

DOES NOT FAIL OPEN. Four verdicts:

  * `passed`         -- read, the PRIMARY deployment is the ONLY deployment,
                        and every published endpoint on it has TLS from the
                        expected CA.
  * `failed`         -- read, and it is not so: TLS absent, another CA, Service
                        Connect gone from the PRIMARY deployment. A wrong
                        PRIMARY is `failed` even mid-rollout.
  * `unreadable`     -- nothing trustworthy was read: the Terraform output or the
                        AWS call failed, returned nothing, or returned a shape
                        this script does not recognise; or a right PRIMARY is
                        still listed beside another deployment (a rollout in
                        flight, whose older tasks may lack TLS). NOT a pass,
                        and not the same as `failed`.
  * `not_applicable` -- `enable_service_connect_tls = false` in that root,
                        recorded explicitly so the manifest says TLS was
                        declined rather than silently unchecked.

Reads from environment variables:
  MANIFEST_PATH            -- path to deployment-manifest.json
  SC_TLS_EXPECTED          -- `terraform output -json service_connect_tls`
  SC_TLS_EXPECTED_EXIT     -- exit code of that command, as a string
  SC_TLS_DESCRIBE_RAW      -- stdout of `aws ecs describe-services --output json`
  SC_TLS_DESCRIBE_EXIT     -- exit code of that command, as a string
  SC_TLS_CHECK_NAME        -- optional, defaults to service_connect_tls

`--services-to-read` reads only the two SC_TLS_EXPECTED* variables and prints
the service names to describe, one per line, or nothing when TLS is off or the
expectation is unreadable. Otherwise always exits 0. Standard library only: CI
runs this with a bare `python3`.
"""

import json
import os
import sys
from pathlib import Path

#: The validation_checks key the verify job's evaluator will see.
DEFAULT_CHECK_NAME = "service_connect_tls"

PASSED = "passed"
FAILED = "failed"
UNREADABLE = "unreadable"
NOT_APPLICABLE = "not_applicable"

#: Worst first: one failed endpoint makes the deployment failed even if another
#: endpoint could not be read, because a confirmed plaintext hop is the stronger
#: statement.
_SEVERITY = (FAILED, UNREADABLE, PASSED)


class Expectation:
    """What Terraform says the live services must carry."""

    def __init__(self, enabled, ca_arn=None, service_names=()):
        self.enabled = enabled
        self.ca_arn = ca_arn
        self.service_names = tuple(service_names)


def _exit_failed(exit_code):
    return (exit_code or "").strip() not in ("", "0")


def parse_expectation(raw, exit_code):
    """Return (Expectation or None, message). None means unreadable.

    Pure: no file, no network, no environment.
    """
    if _exit_failed(exit_code):
        return None, (
            "`terraform output -json service_connect_tls` failed (exit %s), so it is not "
            "known whether TLS is meant to be on or which CA it must use."
            % exit_code.strip()
        )
    try:
        value = json.loads(raw or "")
    except ValueError:
        return None, "the service_connect_tls Terraform output is empty or not JSON."
    if not isinstance(value, dict):
        return None, "the service_connect_tls Terraform output is not an object."
    enabled = value.get("enabled")
    if not isinstance(enabled, bool):
        return None, "the service_connect_tls Terraform output has no boolean `enabled`."
    if not enabled:
        return Expectation(False), (
            "enable_service_connect_tls is false for this environment: Service Connect "
            "TLS was declined, so there is nothing to observe. The web -> api hop is "
            "plaintext inside the private subnets by that decision."
        )
    ca_arn = value.get("ca_arn")
    if not isinstance(ca_arn, str) or not ca_arn.startswith("arn:"):
        return None, (
            "TLS is enabled but the service_connect_tls Terraform output carries no CA "
            "ARN, so there is nothing to compare the live services against."
        )
    names = value.get("service_names")
    if (
        not isinstance(names, list)
        or not names
        or not all(isinstance(n, str) and n.strip() for n in names)
    ):
        return None, (
            "TLS is enabled but the service_connect_tls Terraform output names no "
            "service to read."
        )
    return Expectation(True, ca_arn, names), "TLS is enabled; expected CA %s." % ca_arn


def _primary_deployment(service):
    deployments = service.get("deployments")
    if not isinstance(deployments, list):
        return None, "returned no deployments list"
    primary = [
        d for d in deployments if isinstance(d, dict) and d.get("status") == "PRIMARY"
    ]
    if len(primary) != 1:
        return None, "has %d PRIMARY deployments, expected exactly one" % len(primary)
    return primary[0], ""


def classify_service(service, expected_ca):
    """Return (state, message) for one service object from DescribeServices.

    A PRIMARY that is itself wrong is `failed` whatever else is running. A
    PRIMARY that is right is `passed` only when it is the ONLY deployment
    (#196 review). API_Deployment defines ACTIVE as "a service deployment that
    still has running tasks, but are in the process of being replaced with a
    new PRIMARY deployment", and INACTIVE as one "completely replaced". The
    services-stable waiter earlier in 210 only warns on timeout, so a
    rollout can still be in flight here: older tasks, which may predate TLS,
    still serve the hop. Counting `runningCount` instead would be weaker. It
    ignores PENDING tasks (`pendingCount`) about to run, and the field is
    optional. So any second entry, whatever its status or counts, is
    `unreadable`: the hop was not observed settled, which is not a pass.
    """
    name = service.get("serviceName", "?")
    primary, why = _primary_deployment(service)
    if primary is None:
        return UNREADABLE, "%s %s." % (name, why)
    state, message = _classify_primary(name, primary, expected_ca)
    if state != PASSED:
        return state, message
    others = [d for d in service["deployments"] if d is not primary]
    if others:
        statuses = ", ".join(
            str(d.get("status", "?")) if isinstance(d, dict) else "?" for d in others
        )
        return UNREADABLE, (
            "%s: the PRIMARY deployment has TLS from the expected CA, but %d other "
            "deployment(s) are still listed (%s). Tasks from a deployment being "
            "replaced may not use TLS, so the hop was NOT observed fully encrypted. "
            "Re-run once the rollout has settled to a single PRIMARY deployment. "
            "This is not a pass." % (name, len(others), statuses)
        )
    return PASSED, message


def _classify_primary(name, primary, expected_ca):
    """Return (state, message) for the PRIMARY deployment alone."""
    config = primary.get("serviceConnectConfiguration")
    if config is None:
        # Provider v5.100.0 skips setting state in exactly this case (service.go
        # L1417), so this is the one form of the drift plan cannot see.
        return FAILED, (
            "%s: the PRIMARY deployment carries NO Service Connect configuration. "
            "terraform plan will not report this: the AWS provider leaves the previous "
            "state in place when the PRIMARY deployment has none." % name
        )
    if not isinstance(config, dict):
        return UNREADABLE, "%s: serviceConnectConfiguration is not an object." % name
    enabled = config.get("enabled")
    if enabled is False:
        return FAILED, "%s: Service Connect is disabled on the PRIMARY deployment." % name
    if enabled is not True:
        return UNREADABLE, "%s: serviceConnectConfiguration.enabled is missing." % name

    endpoints = config.get("services")
    if endpoints is None or endpoints == []:
        return FAILED, (
            "%s: the PRIMARY deployment publishes no Service Connect endpoint, so "
            "nothing on it is served over TLS." % name
        )
    if not isinstance(endpoints, list):
        return UNREADABLE, "%s: serviceConnectConfiguration.services is not a list." % name

    for endpoint in endpoints:
        if not isinstance(endpoint, dict):
            return UNREADABLE, "%s: a Service Connect endpoint is not an object." % name
        port = endpoint.get("portName", "?")
        tls = endpoint.get("tls")
        if tls is None:
            return FAILED, (
                "%s: endpoint %s has NO tls block on the PRIMARY deployment; the hop "
                "is plaintext." % (name, port)
            )
        if not isinstance(tls, dict):
            return UNREADABLE, "%s: endpoint %s tls is not an object." % (name, port)
        issuer = tls.get("issuerCertificateAuthority")
        actual = issuer.get("awsPcaAuthorityArn") if isinstance(issuer, dict) else None
        if not actual:
            return FAILED, (
                "%s: endpoint %s tls names no issuer certificate authority." % (name, port)
            )
        if actual != expected_ca:
            return FAILED, (
                "%s: endpoint %s is issued by %s, not the CA this deployment created "
                "(%s)." % (name, port, actual, expected_ca)
            )
    return PASSED, "%s: every endpoint has TLS from %s." % (name, expected_ca)


def classify(expectation, raw, exit_code):
    """Return (state, [messages]) for one DescribeServices result.

    Pure: the guard feeds it canned DescribeServices JSON.
    """
    if not expectation.enabled:
        return NOT_APPLICABLE, ["Service Connect TLS is disabled by variable."]
    if _exit_failed(exit_code):
        return UNREADABLE, [
            "`aws ecs describe-services` failed (exit %s), so Service Connect TLS was "
            "NOT observed. This is not a pass." % exit_code.strip()
        ]
    try:
        document = json.loads(raw or "")
    except ValueError:
        return UNREADABLE, [
            "`aws ecs describe-services` returned nothing or non-JSON, so Service "
            "Connect TLS was NOT observed. This is not a pass."
        ]
    if not isinstance(document, dict) or not isinstance(document.get("services"), list):
        return UNREADABLE, ["DescribeServices returned no `services` list."]

    by_name = {}
    for service in document["services"]:
        if isinstance(service, dict) and isinstance(service.get("serviceName"), str):
            by_name[service["serviceName"]] = service
    failures = document.get("failures") or []
    reasons = {}
    if isinstance(failures, list):
        for f in failures:
            if isinstance(f, dict):
                reasons[str(f.get("arn", "?"))] = str(f.get("reason", "?"))

    results = []
    for name in expectation.service_names:
        service = by_name.get(name)
        if service is None:
            hint = "; ".join("%s: %s" % kv for kv in reasons.items()) or "not returned"
            results.append((UNREADABLE, "%s was not returned (%s)." % (name, hint)))
            continue
        results.append(classify_service(service, expectation.ca_arn))

    states = {state for state, _ in results}
    for state in _SEVERITY:
        if state in states:
            return state, [message for _, message in results]
    return UNREADABLE, ["no service was evaluated."]


def evaluate(env):
    """(state, [messages]) from the step's environment. Pure over `env`."""
    expectation, message = parse_expectation(
        env.get("SC_TLS_EXPECTED", ""), env.get("SC_TLS_EXPECTED_EXIT", "")
    )
    if expectation is None:
        return UNREADABLE, [message + " This is not a pass."]
    state, messages = classify(
        expectation, env.get("SC_TLS_DESCRIBE_RAW", ""), env.get("SC_TLS_DESCRIBE_EXIT", "")
    )
    return state, [message] + messages


def services_to_read(env):
    expectation, _ = parse_expectation(
        env.get("SC_TLS_EXPECTED", ""), env.get("SC_TLS_EXPECTED_EXIT", "")
    )
    if expectation is None or not expectation.enabled:
        return []
    return list(expectation.service_names)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ
    if argv == ["--services-to-read"]:
        names = services_to_read(env)
        # Bytes, not text: a Windows text stdout would append \r to every name.
        sys.stdout.buffer.write("".join(n + "\n" for n in names).encode("utf-8"))
        return 0
    if argv:
        print("usage: record_service_connect_tls_evidence.py [--services-to-read]")
        return 2

    manifest = Path(env["MANIFEST_PATH"])
    check_name = env.get("SC_TLS_CHECK_NAME") or DEFAULT_CHECK_NAME
    state, messages = evaluate(env)

    print("Service Connect TLS: %s" % state)
    for message in messages:
        print("  - %s" % message)
    if state == NOT_APPLICABLE:
        print("::notice::Service Connect TLS is not_applicable: enable_service_connect_tls is false.")
    elif state != PASSED:
        print(
            "::error::Service Connect TLS is '%s' — %s The verify job will not report "
            "this deployment healthy." % (state, " ".join(messages))
        )

    with manifest.open() as f:
        data = json.load(f)
    data.setdefault("validation_checks", {})[check_name] = state
    with manifest.open("w") as f:
        json.dump(data, f, indent=2)
        f.write("\n")

    print("Updated manifest: %s" % manifest)
    print("  %s = %s" % (check_name, state))
    return 0


if __name__ == "__main__":
    sys.exit(main())
