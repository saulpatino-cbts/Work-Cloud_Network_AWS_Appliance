#!/usr/bin/env python3
"""Fail closed unless the ALB certificate covers the CloudFront origin hostname
(board AWS R-004, #57).

CloudFront reaches the ALB over HTTPS only and validates the origin certificate
against the origin's domain name. The ALB's own `*.elb.amazonaws.com` name can
never be on a customer ACM certificate, so the origin is a hostname in the
customer's DNS zone (CNA_ALB_ORIGIN_DOMAIN_NAME) that resolves to the ALB, and
the regional ALB certificate (CNA_ALB_CERTIFICATE_ARN) must cover that exact
name. If it does not, every edge request fails the origin TLS handshake and the
site returns 502 although the targets are healthy.

Usage, reading `aws acm describe-certificate --output json` on stdin:

    aws acm describe-certificate --certificate-arn "$ARN" --output json \
      | python3 scripts/ci/check_alb_origin_certificate.py "$ORIGIN_HOSTNAME"

Empty or unparsable input (for example a failed `aws` call upstream of a pipe
without pipefail) is a failure, never a pass. Standard library only.
"""

import json
import re
import sys

HOSTNAME = re.compile(r"^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def name_covers(certificate_name, hostname):
    """True when one certificate DNS name matches `hostname`.

    An exact name matches itself. A wildcard `*.example.com` matches exactly
    one leftmost label (`origin.example.com`), never the apex and never two
    labels, which is how TLS clients, CloudFront included, match it."""
    name = certificate_name.strip().lower().rstrip(".")
    if name == hostname:
        return True
    if name.startswith("*."):
        label, _, rest = hostname.partition(".")
        return bool(label) and rest == name[2:]
    return False


def check(document, hostname):
    """Return a list of error messages; empty means the certificate is usable."""
    hostname = (hostname or "").strip().lower()
    if not HOSTNAME.match(hostname):
        return [
            "CNA_ALB_ORIGIN_DOMAIN_NAME must be a DNS hostname in your zone "
            "(for example origin.<your-domain>) without a scheme, wildcard, "
            "port, path or trailing dot."
        ]
    certificate = document.get("Certificate") if isinstance(document, dict) else None
    if not isinstance(certificate, dict):
        return ["The ACM response has no Certificate object; cannot verify CNA_ALB_CERTIFICATE_ARN."]
    errors = []
    status = certificate.get("Status")
    if status != "ISSUED":
        errors.append(f"CNA_ALB_CERTIFICATE_ARN is {status or 'in an unknown state'}, not ISSUED.")
    names = [certificate.get("DomainName") or ""]
    names.extend(certificate.get("SubjectAlternativeNames") or [])
    if not any(name_covers(name, hostname) for name in names if isinstance(name, str)):
        errors.append(
            f"CNA_ALB_CERTIFICATE_ARN does not cover CNA_ALB_ORIGIN_DOMAIN_NAME ({hostname}). "
            "CloudFront validates the origin certificate against that name, so every "
            "request would fail with 502. Issue the regional ALB certificate for the "
            "origin hostname, or set the hostname to a name the certificate covers."
        )
    return errors


def main(argv, stdin):
    if len(argv) != 2:
        print("usage: check_alb_origin_certificate.py <origin-hostname> < describe-certificate.json", file=sys.stderr)
        return 2
    raw = stdin.read()
    try:
        document = json.loads(raw)
    except ValueError:
        print("::error::Could not read the ACM certificate (empty or invalid describe-certificate output).")
        return 1
    errors = check(document, argv[1])
    for error in errors:
        print(f"::error::{error}")
    if errors:
        return 1
    print(f"ALB certificate is ISSUED and covers the origin hostname {argv[1].strip().lower()}.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv, sys.stdin))
