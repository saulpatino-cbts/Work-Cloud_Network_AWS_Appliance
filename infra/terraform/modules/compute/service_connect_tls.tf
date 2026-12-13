#  ─── ECS Service Connect TLS (AWS ARCH-06, board #75) ────────────────────────
#
# The web tier reaches the api tier over Service Connect at
# `http://api:<api_target_port>` (locals.tf, `api_internal_url`) and that call
# carries the `CNA_API_TOKEN` bearer token. Between the two tasks' Service
# Connect proxies the bytes are plain TCP. Private subnets and the app security
# group (which admits only itself on the api port, see
# `aws_vpc_security_group_ingress_rule.app_to_api`) decide who can reach the
# port; they do not encrypt what crosses it. Anything that can already read
# packets on the app subnet -- a VPC traffic mirror, a compromised sidecar in
# either task, a future third service placed in the same security group -- reads
# the token in clear.
#
# Everything in this file is gated on `var.enable_service_connect_tls`, which
# defaults to FALSE IN THIS MODULE and is set TRUE BY BOTH WORKLOAD ROOTS
# (owner decision, 2026-12-13). Turning it on provisions an AWS Private CA,
# which bills every month whether or not a certificate is issued -- $50 per CA
# per month, per deployed appliance, charged to whoever operates it. The module
# default stays false so that a future caller which omits the argument does not
# acquire a bill by accident; the roots, which own the bill, say true. The price
# and the operator-facing explanation are in README.md under "Encryption in
# transit inside the VPC"; the gate and both roots' defaults are pinned by
# scripts/ci/test_service_connect_tls.py.
#
# NOT YET PROVEN AGAINST A LIVE ACCOUNT. No apply in this repository has watched
# a certificate issued or a handshake succeed. Apply dev and run the check in
# README.md before any customer applies prod.
#
# WHAT ENABLING THIS DOES AND DOES NOT CHANGE
#
# It does not change the application. Service Connect injects a proxy sidecar
# into every enrolled task and the application talks to that proxy, not to the
# network:
#   "Applications only use the proxy to connect to Service Connect endpoints.
#    There is no additional configuration to use the proxy."
#   "There are no changes available for Service Connect in client task
#    definitions."
#   https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-connect-concepts.html
#   "Only inbound and outbound traffic passing though the Amazon ECS agent is
#    encrypted."
#   https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-connect-tls.html
# So `api_internal_url` stays `http://api:<port>`: the scheme names the hop
# between the api container and its own proxy, inside one task's network
# namespace, which is the hop that is never on the wire. Rewriting it to
# `https://` would not harden anything and would break the call -- the proxy
# does not serve TLS to its own application container. The guard asserts the
# `http://` stays, for that reason and no other.
#
# The provider schema confirms the asymmetry: `tls` is a block of
# `service_connect_configuration.service`, and only a service that PUBLISHES a
# port has a `service` block. The web service is client-only (no `service`
# block, see main.tf) and therefore has nothing to configure here. Read from
# `terraform providers schema -json`, hashicorp/aws 5.100.0, on 2026-12-12.
#
# Sources for the resource shape below, all read 2026-12-12:
#   https://docs.aws.amazon.com/AmazonECS/latest/developerguide/service-connect-tls.html
#     - "While Amazon ECS supports both modes, we recommend using short-lived
#        certificates. By default, certificates rotate every five days, and
#        running in short-lived mode offers significant cost savings over
#        general purpose."  -> usage_mode = "SHORT_LIVED_CERTIFICATE"
#     - "Add the required tag `AmazonECSManaged : true` in your AWS Private CA."
#     - "You can either choose to use an AWS owned key that AWS manages for you,
#        or you can choose an existing AWS KMS key."  -> `kms_key` is omitted, so
#        the AWS owned key is used. A customer-managed key would add a monthly
#        charge AND require a key policy granting this role kms:Encrypt,
#        kms:Decrypt, kms:GenerateDataKey and kms:GenerateDataKeyPair; neither is
#        needed to encrypt this hop.
#     - "Your AWS KMS key, if provided, IAM role, and AWS Private CA
#        dependencies should be deleted after your Amazon ECS service."  -> the
#        api service takes a depends_on below.
#   https://docs.aws.amazon.com/AmazonECS/latest/developerguide/infrastructure_IAM_role.html
#     - the infrastructure role trusts `ecs.amazonaws.com` and carries
#       `AmazonECSInfrastructureRolePolicyForServiceConnectTransportLayerSecurity`.

locals {
  service_connect_tls_enabled = var.enable_service_connect_tls ? 1 : 0

  service_connect_ca_name       = "${var.name_prefix}-sc-ca"
  service_connect_tls_role_name = "${var.name_prefix}-sc-tls"

  # The managed policy sitting behind this role. Note the `service-role/` path:
  # the sibling ManagedInstances policy has no path and copying that spelling
  # yields a NoSuchEntity at apply.
  service_connect_tls_policy_arn = join("", [
    "arn:${data.aws_partition.current.partition}:iam::aws:policy/service-role/",
    "AmazonECSInfrastructureRolePolicyForServiceConnectTransportLayerSecurity",
  ])
}

data "aws_partition" "current" {}

# ─── The private certificate authority ────────────────────────────────────────
# `AmazonECSManaged = "true"` is not decoration. The managed policy above scopes
# every acm-pca action with
# `"Condition": {"StringEquals": {"aws:ResourceTag/AmazonECSManaged": "true"}}`,
# so a CA without the tag is one ECS is denied access to: the service would
# deploy and then fail to issue certificates. The guard asserts the tag.
resource "aws_acmpca_certificate_authority" "service_connect" {
  count = local.service_connect_tls_enabled

  type       = "ROOT"
  usage_mode = "SHORT_LIVED_CERTIFICATE"
  enabled    = true

  # The floor AWS allows. The default is 30 days, during which a deleted CA goes
  # on billing; this appliance has no reason to want a month of restore window
  # on a CA whose certificates all expire within seven days.
  permanent_deletion_time_in_days = 7

  certificate_authority_configuration {
    key_algorithm     = "EC_prime256v1"
    signing_algorithm = "SHA256WITHECDSA"

    subject {
      common_name = local.service_connect_ca_name
    }
  }

  tags = merge(var.tags, {
    Name             = local.service_connect_ca_name
    AmazonECSManaged = "true"
  })
}

# A ROOT CA signs its own certificate; without this the CA stays in
# PENDING_CERTIFICATE and issues nothing.
resource "aws_acmpca_certificate" "service_connect_root" {
  count = local.service_connect_tls_enabled

  certificate_authority_arn   = aws_acmpca_certificate_authority.service_connect[0].arn
  certificate_signing_request = aws_acmpca_certificate_authority.service_connect[0].certificate_signing_request
  signing_algorithm           = "SHA256WITHECDSA"
  template_arn                = "arn:${data.aws_partition.current.partition}:acm-pca:::template/RootCACertificate/V1"

  validity {
    type  = "YEARS"
    value = 10
  }
}

resource "aws_acmpca_certificate_authority_certificate" "service_connect" {
  count = local.service_connect_tls_enabled

  certificate_authority_arn = aws_acmpca_certificate_authority.service_connect[0].arn
  certificate               = aws_acmpca_certificate.service_connect_root[0].certificate
  certificate_chain         = aws_acmpca_certificate.service_connect_root[0].certificate_chain
}

# ─── The ECS infrastructure role ──────────────────────────────────────────────
# Assumed by ECS itself (`ecs.amazonaws.com`), not by the tasks. ECS uses it to
# issue end-entity certificates from the CA above and to hold their private keys
# in Secrets Manager under the `ecs-sc!` prefix.
data "aws_iam_policy_document" "service_connect_tls_assume" {
  statement {
    sid     = "AllowAccessToECSForInfrastructureManagement"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ecs.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "service_connect_tls" {
  count = local.service_connect_tls_enabled

  name               = local.service_connect_tls_role_name
  assume_role_policy = data.aws_iam_policy_document.service_connect_tls_assume.json

  # Required, not optional: the deploy role's `iam:CreateRole` grant is
  # conditioned on `iam:PermissionsBoundary` equalling this ARN, so a role
  # created without it is denied at apply rather than warned about.
  # scripts/ci/test_deploy_role_least_privilege.py asserts every aws_iam_role in
  # the tree sets this.
  permissions_boundary = var.permissions_boundary_arn

  tags = merge(var.tags, { Name = local.service_connect_tls_role_name })

  lifecycle {
    # `permissions_boundary = null` is valid Terraform and creates an unbounded
    # role, which the deploy role is then denied from creating. Fail in plan,
    # with the reason, rather than at apply with AccessDenied.
    precondition {
      condition     = var.permissions_boundary_arn != null
      error_message = "enable_service_connect_tls requires permissions_boundary_arn: the deploy role's iam:CreateRole grant is conditioned on iam:PermissionsBoundary equalling it."
    }
  }
}

resource "aws_iam_role_policy_attachment" "service_connect_tls" {
  count = local.service_connect_tls_enabled

  role       = aws_iam_role.service_connect_tls[0].name
  policy_arn = local.service_connect_tls_policy_arn
}
