# Cloud Network Assessment (CNA) — AWS Appliance

[![Validate](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/actions/workflows/300-validate.yml/badge.svg)](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/actions/workflows/300-validate.yml)

This repository deploys and operates the **Cloud Network Assessment platform on AWS**.
It contains the AWS Terraform and the workflows that deploy, update, watch and tear
down an environment — and nothing else. The application itself (web, API, CLI) lives in
the **core** repository, [`Work-Cloud_Network_Core`](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core),
which builds the container images this appliance runs. Features ship once, in those images; this
appliance picks them up.

Its sibling, [`Work-Cloud_Network_Azure_Appliance`](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance), does the same
for Azure. The appliances are intended to share workflow numbers, inputs, release-catalog
contracts and documentation structure, with cloud-specific implementation where needed. Current
parity for the AWS client-target and BYO-AI hardening changes is not verified; board issue AWS T-115 ([#52](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/52))
tracks the Azure/Core contract follow-up. Do not assume the appliance inputs or files are currently
identical.

> **Status:** the AWS Terraform and workflows are authored; local formatting and backend-disabled validation pass. No AWS workflow has been verified against a live customer account. Account/backend/OIDC setup (AWS R-001 – R-003: [#54](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/54), [#55](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/55), [#56](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/56)), the required ALB certificate (AWS R-004, [#57](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/57); R-013 is resolved, see CHANGELOG), and account-backed permission, approval, and security gates remain open on the [CNA Total Workboard](https://github.com/users/saulpatino-cbts/projects/1). The initializer prepares client-specific bootstrap resources, but does not establish that GitHub environment protections or effective AWS permissions are correct. Some client deployment inputs and guards are AWS-specific; parity with the Azure appliance is not claimed while AWS T-115 ([#52](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/52)) remains open.

---

## What is here, and what is not

| Here | Not here |
|---|---|
| `infra/terraform/` — AWS modules and the `dev` / `prod` environment roots (platform + workload, split state) | Application code — `apps/`, `cna/`, Dockerfiles (core) |
| `.github/workflows/` — bootstrap, validate, deploy, fast redeploy, image update, publish, teardown, drift | Image builds — `200-build-images.yml` (core) |
| `.deployment-catalog/{dev,prod}/` — the release catalog every deploy writes (images, `ai_mode`, evidence) | Anything for Azure |
| `scripts/` — bootstrap and CI evidence helpers | Long-form documentation — the core's [Wiki](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/wiki) |

### Identical to the sibling, except

| Cloud-specific in this appliance | Here (AWS) | Sibling (Azure) |
|---|---|---|
| Terraform module implementations (`infra/terraform/modules/*`) | ECS Fargate + ALB, RDS PostgreSQL, Secrets Manager, CloudFront + WAF, Bedrock | Container Apps, PostgreSQL Flexible Server, Key Vault, Front Door + WAF, Azure Firewall, AI Foundry |
| Terraform state backend and `000-bootstrap-backend` inputs | `s3` + DynamoDB lock table (`region`, `region_short`, `tfstate_bucket`, `tfstate_lock_table`) | `azurerm`: storage account + container (`location`, `region_short`, `tfstate_resource_group`, `tfstate_storage_account`, `tfstate_container`) |
| CI identity (OIDC) and its secret names | `aws-actions/configure-aws-credentials` — `AWS_DEPLOY_ROLE_ARN` | `azure/login` — `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID` |
| Runtime secret store (written by Terraform, read by the tasks) | AWS Secrets Manager | Azure Key Vault |
| Fast redeploy command (`220-fast-redeploy`) | `aws ecs update-service` | `az containerapp update` |
| SaaS AI engine (`ai_mode: saas`) | Amazon Bedrock (`bedrock`) | Azure OpenAI on the AI Foundry account (`azure-openai`) |
| Delivery-portal storage (`320-publish-portal`) | Amazon S3 (private bucket, pre-signed access) | Azure Blob Storage |

The shared contract is intended to cover workflow numbers and names, `210-deploy`'s release
contract, `230-image-update` behavior, the catalog schema, and `README.md`/`CLAUDE.md` structure.
Treat byte identity and matching client-specific inputs as unverified until board issue AWS T-115 ([#52](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/52)) is closed.

---

## Documentation map

Four documents plus `CLAUDE.md`; everything long-form is in the core's Wiki.

| Document | Contains |
|---|---|
| `README.md` (this file) | What this appliance is, how to operate it, configuration, conventions |
| [`CHANGELOG.md`](CHANGELOG.md) | Completed work in this repository, by release |
| [CNA Total Workboard](https://github.com/users/saulpatino-cbts/projects/1) | The backlog and the human decisions for all three repositories |
| [`CLAUDE.md`](CLAUDE.md) | Rules for AI coding agents — above all: app code lives in the core, and every structural change is mirrored to the sibling |

---

## Repository layout

```
.github/workflows/
├── 000-bootstrap-backend.yml   Create the Terraform state backend (once per environment)
├── 100-validate-prereqs.yml    Read-only preflight: secrets, variables, identity, registries
├── 210-deploy.yml              Full release or rollback: policy gates → plan → apply → verify
├── 220-fast-redeploy.yml       Image-only rollout for emergencies (does not update the catalog)
├── 230-image-update.yml        Picks up new core images: auto-deploys dev, opens the prod request
├── 300-validate.yml            CI for this repository: secrets scan, docs guard, terraform fmt/validate
├── 310-build-engagement-bundle.yml  Build and attest an engagement bundle for 320 (default branch only; no cloud session)
├── 320-publish-portal.yml      Publish an engagement's client portal to Amazon S3
├── 330-teardown.yml            Destroy an environment (typed confirmation required)
├── 350-drift-dev.yml           Daily drift detection against the dev release catalog
├── 360-drift-prod.yml          Drift detection for prod (manual until prod exists)
└── 380-project-board.yml       Adds new issues and PRs to the shared project board (inert until core R-012; see the `PROJECT_BOARD_TOKEN` row under Secrets)
.github/ISSUE_TEMPLATE/update-available.md   The prod update request 230 opens
.deployment-catalog/{dev,prod}/              Release catalog: latest.json + one archive per run
infra/terraform/
├── modules/{ai,compute,database,identity,observability,runtime,security,storage}
└── environments/{dev,prod}/{platform,workload}
scripts/                                     ci/ evidence helpers, setup helpers, docs guard
```

---

## Operating the appliance

After the one-time client bootstrap, day-to-day operations are workflow runs from the
**Actions → Run workflow** dialog, in band order. The initializer is an operator-run PowerShell
script and `000` confirms the already-created environment backend.

## Client installation and first deployment

This repository is the customer's deployment repository; it is not the image publisher. Keep
the client deployment identity (`<owner>/<deployment-repo>`) separate from the trusted upstream
image producer (`CORE_OWNER` / `CORE_REPO` and `IMAGE_SIGNING_IDENTITY`). The workflow rejects
missing account, region, backend, image and certificate inputs; replace every angle-bracket
placeholder with a customer-owned value before running a command. Never put passwords, API keys,
tokens or other credentials in workflow inputs, Terraform `-var` arguments, repository variables,
or files.

### Prerequisites and bootstrap

- A distinct customer AWS account for each environment. This draft fails closed if `dev` and
  `prod` share an account, because the current deploy policy is not yet proven least-privilege
  within one account. Choose a Region and a separate state backend for each account, and use an
  administrator who can create the OIDC provider, scoped deploy role, state bucket and lock table.
  The initializer verifies the active AWS identity and requires the other environment's account
  and lock-table names before making changes.
- A dedicated GitHub deployment repository, PowerShell 7, AWS CLI v2, and authenticated `gh`
  with repository administration rights. Use a separate named AWS CLI profile for each account.
- Private Docker Hub pull credentials and an Entra application. These are the only runtime
  secrets a person supplies, because they are issued outside AWS. The database master password,
  the Auth.js secret and the credential-encryption key are generated by Terraform and stored in
  Secrets Manager (see [Where runtime secrets live](#where-runtime-secrets-live)). The core repository owner must provide its
  actual image-publisher identity; the client repository owner is not a substitute.
- For `ai_mode: saas`, select `CNA_BEDROCK_MODEL_ID` for each environment from the current AWS
  Bedrock model/Region documentation. Supply a model ID only when it supports on-demand inference
  in the selected Region; for a profile-only model supply its system-defined inference profile,
  as the ARN or as the bare profile ID (for example `us.<provider>.<model>`), which Terraform
  turns into this account and Region's profile ARN. The deployment creates an application
  inference profile from that source by default and injects its ARN as `CNA_BEDROCK_MODEL_ID`;
  the source ARN remains the fallback when profile creation is disabled. No model ID is
  hard-coded as a client default. Confirm model access and cross-Region implications with the
  account owner before deployment; `210`'s in-environment probe is the live acceptance check.
  See [Bedrock model access and the task role's grant](#bedrock-model-access-and-the-task-roles-grant).
- An ACM certificate in the deployment account and Region for the ALB. The optional custom domain
  requires a hostname and a matching issued CloudFront certificate in `us-east-1`. Mixed-case
  hostnames pass preflight; Terraform lowercases only the CloudFront alias.
  Terraform checks the viewer hostname/certificate pair and its format, not issuance or SAN
  coverage. For the HTTPS-only CloudFront-to-ALB hop, the ALB certificate must cover the hostname
  CloudFront actually uses to contact the origin, and the ALB's own `*.elb.amazonaws.com` name
  can never be on a customer certificate. So the origin is a hostname in your zone,
  `CNA_ALB_ORIGIN_DOMAIN_NAME` (for example `origin.<your-domain>`), that resolves to the ALB and
  that the regional ALB certificate covers; the viewer Host is not forwarded. `100`, `210` and the
  drift workflows read the certificate from ACM and refuse to plan unless it is `ISSUED` and
  covers that name (AWS R-004, [#57](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/57)).
  Domain, zone and records remain the customer's: the deploy never writes the origin record.
- Viewer TLS floor on the CloudFront distribution, and when it is TLSv1. Without a custom domain
  and certificate the distribution serves its `*.cloudfront.net` name on the default CloudFront
  certificate, and **AWS fixes the viewer security policy at `TLSv1`** — so the appliance accepts
  TLSv1.0 and TLSv1.1 from viewers. This is not a setting this repository can raise: AWS documents
  that with the default certificate "CloudFront automatically sets the security policy to TLSv1
  regardless of the value that you set here"
  ([ViewerCertificate](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ViewerCertificate.html),
  checked 2026-12-12), and a policy such as `TLSv1.2_2021` is selectable only with a custom
  certificate and SNI
  ([Distribution settings](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistValuesGeneral.html)).
  Supply `CNA_CUSTOM_DOMAIN_NAME` and `CNA_CLOUDFRONT_CERTIFICATE_ARN` (ACM, `us-east-1`) and the
  distribution moves to `TLSv1.2_2021`; leave them unset and the TLSv1 floor is what you have
  accepted. If the domain's public hosted zone is in Route 53 in the same account, set the
  environment variable `CNA_ROUTE53_ZONE_ID` (workload root variable `route53_zone_id`, default off,
  [#51](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/51)) can be used
  in place of the certificate ARN. With it set, the security module requests a DNS-validated ACM
  certificate for `custom_domain_name` in `us-east-1`, writes only ACM's `_…` validation CNAME,
  waits for issuance and then attaches the certificate
  ([CloudFront certificate requirements](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/cnames-and-https-requirements.html),
  [ACM DNS validation](https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html)).
  The zone ID and the certificate ARN are mutually exclusive. No alias record is created; pointing
  the name at the distribution stays with the DNS owner. The deploy role holds
  `route53:ChangeResourceRecordSets` only while a zone is named, and then only on that hosted zone
  and only for `_*.<custom domain>` CNAMEs. Enabling the zone path on an environment that already
  exists is therefore two steps: first widen the role, by re-running
  `Initialize-CnaAwsGitHubSecrets.ps1` with `-Route53ZoneId` and `-CustomDomainName` (it updates the
  inline bootstrap policy and the permissions boundary, which caps the managed policy), then set
  the zone. The apply that adds the grant to the managed policy and writes the record runs both
  at once with no ordering between them, so if the boundary does not yet allow the write, that
  first apply fails on the record and a re-run succeeds. `aws_acm_certificate_validation` waits up
  to its 75-minute default for issuance: if the zone is not the one the domain's registrar
  delegates to, ACM never sees the record and the apply hangs for that long before failing
  ([ACM DNS validation](https://docs.aws.amazon.com/acm/latest/userguide/dns-validation.html)).
  The preflights in `100`, `210` and the drift workflows accept the domain with exactly one of
  `CNA_CLOUDFRONT_CERTIFICATE_ARN` or `CNA_ROUTE53_ZONE_ID`, and the plan steps pass the zone as
  `TF_VAR_route53_zone_id` only when it is set. The Terraform deliberately keeps the literal `TLSv1` on the default-certificate arm
  rather than writing a stronger value AWS would ignore, and
  `scripts/ci/test_cloudfront_viewer_tls.py` fails the build if either arm moves. Whether prod must
  have a custom domain is tracked as AWS R-004
  ([#57](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/57)).
- Encryption in transit inside the VPC, what is encrypted today and what costs money to encrypt.
  Everything from a viewer to the ALB is TLS. Inside the VPC two hops were plain by default, and
  they have **different** answers (AWS ARCH-06,
  [#75](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/75)).

  **web → api, over ECS Service Connect — fixable here, and ON BY DEFAULT.** This hop carries the
  `CNA_API_TOKEN` bearer token, which is why it matters more than the other one. Private subnets
  and the app security group decide *who can reach* the api port; they do not encrypt what crosses
  it. With `enable_service_connect_tls = true` the compute module provisions an AWS Private CA and
  an ECS infrastructure role and turns on Service Connect TLS, which encrypts the hop between the
  two tasks' Service Connect proxies with certificates that rotate every five days.

  > **Read this before you deploy: it costs money, every month, on your bill.**
  >
  > **`$50 per private CA per month`, per deployed appliance** — one private CA per appliance, so
  > the charge is per deployment and lands on whoever operates that deployment, not on CBTS. Add
  > `$0.058` per certificate, pro-rated for partial months. The first private CA in a Region is
  > **free for 30 days**, so a trial costs nothing
  > (<https://aws.amazon.com/private-ca/pricing/>, read 2026-12-13 — AWS changes prices; re-check).
  >
  > **To decline the charge**, set `enable_service_connect_tls = false` in that deployment's
  > tfvars. Nothing else changes and no CA is created. The `CNA_API_TOKEN` bearer token then
  > crosses the web → api hop in clear inside the private subnets, readable by anything that can
  > already see packets there — a VPC traffic mirror, a compromised sidecar in either task, or a
  > future third service placed in the same security group.

  **Why it is on by default** (owner decision, 2026-12-13). The token on this hop is a bearer
  credential: whoever reads it has full API access until it is rotated. And the Azure appliance
  encrypts the equivalent hop at no extra cost, so making this one opt-in would let the two clouds
  drift apart on security posture by accident — the exact divergence the core ↔ appliance contract
  exists to prevent. The module's own default stays `false`, deliberately: a shared module that
  provisions a billable resource when a caller omits an argument is a trap. Both workload roots
  say `true` explicitly, where the bill is owned.

  The module always asks for `SHORT_LIVED_CERTIFICATE`, the mode AWS recommends for Service
  Connect; general-purpose mode is `$400` per CA per month for no benefit here. No customer-managed
  KMS key is created: ECS uses an AWS owned key, which costs nothing extra.

  **Not yet proven against a live account — verify dev before any customer deploys prod.** No
  apply in this repository has watched a certificate issued or a handshake succeed, and the claim
  in the next paragraph (that the application keeps speaking `http://`) is assembled from three
  separate AWS statements plus the provider schema, never stated by AWS in one sentence. If it is
  wrong, the web → api call breaks. Apply the **dev** workload root first and check all three:

  1. **The CA issued something.** `aws acm-pca describe-certificate-authority` on the
     `<prefix>-sc-ca` CA reports `Status: ACTIVE`, and
     `aws secretsmanager list-secrets --filters Key=name,Values=ecs-sc!` lists a secret per
     enrolled service. No secret means no certificate was ever issued.
  2. **ECS actually assumed the role.** CloudTrail shows `AssumeRole` events for
     `<prefix>-sc-tls` with `roleSessionName` = `ECSServiceConnectForTLS`, followed by
     `IssueCertificate` calls. AWS documents that session name for this role, so its absence means
     the infrastructure role was never used and nothing is encrypted whatever the Terraform says.
  3. **The application still works.** The web tier's own health and any page that calls the api
     must still succeed end to end, and the api task log must show requests arriving. This is the
     one that falsifies the inference: if `CNA_API_INTERNAL_URL` needed to become `https://`, the
     web → api calls fail here, with connection or protocol errors in the web task log, while
     steps 1 and 2 both pass.

  Only when all three hold should a customer deployment of prod go ahead.

  **No application change is needed and none should be made.** The Service Connect proxy sidecar
  terminates TLS, not the container, so `CNA_API_INTERNAL_URL` stays `http://api:<port>` — that
  scheme names the hop from the api container to its *own* proxy, inside one task, which is never
  on the wire. Rewriting it to `https://` would harden nothing and break the call.

  **The deploy-role prerequisite is satisfied — but an existing deployment must re-run the
  bootstrap.** This used to say the deploy role carried no `acm-pca` grant and no `iam:PassRole`
  to `ecs.amazonaws.com`, so an apply with the flag set failed with `AccessDenied`. Both grants
  were added on 2026-12-13, in `scripts/Initialize-CnaAwsGitHubSecrets.ps1` and
  `infra/terraform/modules/identity/main.tf` together (`test_deploy_role_least_privilege.py`
  fails the build if the two drift). The grant is thirteen named `acm-pca` actions, not
  `acm-pca:*` — the omitted `CreatePermission`, `PutPolicy`, `DeletePolicy` and `DeletePermission`
  are the ones that can share a private CA with another AWS account — and the `iam:PassRole` is
  conditioned on `iam:PassedToService` equalling `ecs.amazonaws.com` and scoped to this
  deployment's own `<prefix>-*` roles. The same thirteen actions are in the permissions boundary,
  which caps both the deploy role and the ECS infrastructure role it creates.

  **An appliance bootstrapped before 2026-12-13 has the older, narrower boundary**, and the
  boundary is created by the bootstrap script, never by Terraform — a principal that can rewrite
  its own ceiling has no ceiling. Re-run `scripts/Initialize-CnaAwsGitHubSecrets.ps1` for that
  environment before the first apply with TLS on, or the apply fails with `AccessDenied` on
  `acm-pca:CreateCertificateAuthority`. The script re-versions the existing boundary in place; it
  does not need the role deleted.

  The CA must also keep its `AmazonECSManaged = "true"` tag: every `acm-pca` action in the ECS
  managed policy is conditioned on it, so an untagged CA deploys and then issues no certificate.

  **Drift: Terraform does read TLS back, and every deploy reads it live as well (AWS #156).**
  Azure found (Azure #114) that its mutual-TLS flag writes two properties and reads back only one,
  so the one that encrypts can be switched off with `terraform plan` showing nothing. **That
  write-only gap does not exist here.** In `hashicorp/aws` 5.100.0, the version every
  `.terraform.lock.hcl` pins, all three `tls` fields are read back. Sources (read 2026-12-21):
  - The write path `expandTLS` is at
    [service.go L2747-2767](https://github.com/hashicorp/terraform-provider-aws/blob/v5.100.0/internal/service/ecs/service.go#L2747-L2767).
  - The read `resourceServiceRead` takes `serviceConnectConfiguration` from the **PRIMARY**
    deployment
    ([L1415-1421](https://github.com/hashicorp/terraform-provider-aws/blob/v5.100.0/internal/service/ecs/service.go#L1415-L1421)).
    `flattenServiceConnectServices` writes `tls` only when the API returns it
    ([L2705-2707](https://github.com/hashicorp/terraform-provider-aws/blob/v5.100.0/internal/service/ecs/service.go#L2705-L2707)),
    and `flattenServiceConnectTLSConfiguration` reads the issuer CA ARN, `kms_key` and `role_arn`
    ([L2769-2810](https://github.com/hashicorp/terraform-provider-aws/blob/v5.100.0/internal/service/ecs/service.go#L2769-L2810)).

  So removing TLS, or pointing it at another CA, shows up as a diff. ECS returns the value on the
  deployment
  ([`Deployment.serviceConnectConfiguration`](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Deployment.html),
  [`ServiceConnectTlsConfiguration`](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_ServiceConnectTlsConfiguration.html)).

  Two gaps remain:
  - **The read is skipped in one case.** When the PRIMARY deployment carries no Service Connect
    configuration at all, the read is skipped (the `!= nil` guard at L1417), so state keeps the
    old TLS block and plan shows nothing.
  - **Drift is seen only when someone runs a plan.**

  The apply job in `210-deploy.yml` therefore runs **Verify Service Connect TLS on the live
  services** after every apply. It closes the first gap at deploy time only: between deploys the
  drift checks 350/360 still run `terraform plan` alone and do not read the live value. The step:
  - It calls `aws ecs describe-services` with the session that applied. `ecs:Describe*` is
    already in the deploy role's `ECSRead` statement, so no IAM change was needed.
  - It checks that the PRIMARY deployment of every service in the `service_connect_tls` Terraform
    output has a `tls` block issued by that output's CA ARN.
  - It records the verdict as `validation_checks.service_connect_tls` in the deployment manifest.

  The verdict has four possible values:
  - **`passed`:** the PRIMARY deployment is the service's only deployment, and every endpoint on
    it has TLS from the expected CA.
  - **`failed`:** a `tls` block is missing, the CA is different, or Service Connect is gone from
    the PRIMARY deployment. A wrong PRIMARY deployment is `failed` even while a rollout is still
    in progress.
  - **`unreadable`:** the API call or the Terraform output failed, or came back empty or in a
    shape the check does not know. The verdict is also `unreadable` when the PRIMARY deployment
    is correct but another deployment is still listed beside it.
    - **Why a second deployment counts as unreadable.** The services-stable waiter earlier in the
      job only warns when it times out, so the rollout may still be in progress. AWS defines an
      `ACTIVE` deployment as one that "still has running tasks, but are in the process of being
      replaced with a new PRIMARY deployment"
      ([API_Deployment](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_Deployment.html)).
      Those older tasks may not use TLS.
    - **Why the check ignores task counts.** It does not rely on `runningCount`, because that
      count misses tasks that are still `PENDING`.
    - **What to do.** Re-run the deploy once the service has settled to a single deployment.
  - **`not_applicable`:** recorded only when `enable_service_connect_tls` is false.

  A `failed` or `unreadable` verdict does not fail the apply itself; a crash of the recorder does,
  and then the manifest is not uploaded, so verification still fails closed. The verify job's evaluator does not report `healthy`
  unless the verdict is `passed` or `not_applicable`, so a check that could not read the value is
  never counted as a pass. `scripts/ci/record_service_connect_tls_evidence.py` holds the logic,
  and `test_service_connect_tls_live.py` tests it.

  What the check does **not** cover:
  - **It is not a handshake test.** The dev go/no-go checks above, especially step 3 for the
    `http://` inference, **still have to be run by hand on dev** before prod.
  - **It does not read the CA's status.** The provider reads the CA as `enabled` for any status
    other than `DISABLED`, so a CA in `EXPIRED` or `FAILED` status is not drift to Terraform
    either
    ([certificate_authority.go L395](https://github.com/hashicorp/terraform-provider-aws/blob/v5.100.0/internal/service/acmpca/certificate_authority.go#L395)).
    Step 1 above is the check for that.
  - **It does not replace the bootstrap re-run.** An environment bootstrapped before 2026-12-13
    must still re-run `scripts/Initialize-CnaAwsGitHubSecrets.ps1` first.

  **ALB → web — opt-in here, OFF by default** (AWS
  [#180](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/180)). Closing
  this hop needed the core web image to terminate TLS, and since core CORE #251 it can: the runtime
  variable `CNA_WEB_TLS_MODE` is `off` (the default; unset or blank is also `off`) or
  `self-signed`, which makes the container generate an in-memory ECDSA P-256, 30-day self-signed
  certificate at every start and serve HTTPS on the same port 3000, `/api/health` included. Any
  other value makes the container exit 1. The bar is low on purpose: **the ALB does not validate
  target certificates** — "The load balancer does not validate these certificates. Therefore, you
  can use self-signed certificates or certificates that have expired." — and AWS argues the hop is
  already protected: "traffic between the load balancer and the targets is authenticated at the
  packet level, so it is not at risk of man-in-the-middle attacks or spoofing even if the
  certificates on the targets are not valid"
  ([Target groups](https://docs.aws.amazon.com/elasticloadbalancing/latest/application/load-balancer-target-groups.html),
  retrieved 2026-12-21). That is why this hop is opt-in while the token-carrying one is on by
  default. It costs nothing: no ACM certificate, CA or secret is involved.

  The Terraform side is one variable, `web_tls_mode` (`"off"` or `"self-signed"`, validated to
  exactly those two, default `"off"`), declared in both workload roots and passed to the compute
  module. From it the module derives everything that must agree with what the container serves:
  `CNA_WEB_TLS_MODE` in the **web** container's environment only (set last, so a caller's
  `web_environment` cannot override it); the target group's protocol and its health check's
  protocol (`HTTPS` or `HTTP`), always with `protocol_version = "HTTP1"` (the container's forwarder
  offers no ALPN or HTTP/2); the target group's name (`<prefix>-tls` or `<prefix>-web` with the
  default `web_target_port` of 3000, otherwise `<prefix>-<7 hex characters>` hashed from every
  setting that forces a new target group — port, protocol, protocol version, target type and VPC
  — because the group is created before the old one is destroyed and two groups cannot share a
  name; that form needs `name_prefix` of at most 24 characters, and a VPC move at port 3000 keeps
  the fixed name and so still collides); and
  the ECS container health check (an HTTPS probe that skips certificate verification for the
  loopback call, or the HTTP probe; both pass below status 500 and on the `503` that
  `/api/health` returns while the database is unreachable, so a database outage does not restart
  the web tier, and fail on any other 5xx, a timeout or no answer —
  [#189](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/189)). With
  the default an existing deployment plans no
  change to its target group or listener rule; it gets a new web task definition revision that
  adds `CNA_WEB_TLS_MODE=off` (which the image already treats as the default), so the web service
  rolls its tasks once.

  **To opt in** — dev first, in a maintenance window; prod later, in its own:

  1. Make sure the web image on Docker Hub was built from the core at or after CORE #251. An older image
     ignores the variable, keeps serving HTTP, and every HTTPS health check fails.
  2. **Pause automatic dev updates.** `230` redeploys dev through 210 whenever the core publishes
     an image set (a dispatch, or its six-hourly poll), so without a pause a 210 run can start
     right after the variable changes, outside the window. Its `update-dev` job runs only while
     `vars.AUTO_UPDATE_DEV != 'false'`; that job has no environment, so this is a **repository**
     variable. Note its current value (usually unset), then set `AUTO_UPDATE_DEV` to `false`.
  3. **Wait for active deployments to finish.** Actions → *210 · Deploy* and *230 · Image Update*
     must show no queued or in-progress run for dev. 210 serialises per environment
     (`concurrency: cna-<environment>`, `cancel-in-progress: false`), so a run that was already
     queued still runs after the pause, and it would plan with whatever the variable holds then.
  4. Set `CNA_WEB_TLS_MODE` to `self-signed` as a **`dev` environment variable** (Settings →
     Environments → `dev` → Environment variables), **not** a repository variable. A repository
     variable is inherited by every environment, `hub` (prod) included, so the next prod plan — a
     210 run or 360's drift check — would pick it up outside prod's window. An environment
     variable overrides a repository one of the same name ("if an organization, repository, and
     environment all have a variable with the same name, the environment-level variable takes
     precedence" —
     [Variables reference](https://docs.github.com/en/actions/reference/workflows-and-actions/variables),
     retrieved 2026-12-21). Set it on `hub` separately, only in prod's own window, repeating these
     steps for prod (230 never deploys prod, so steps 2 and 9 — the `AUTO_UPDATE_DEV` pause and
     restore — do not apply there; step 8's live verification does).
  5. **Preview the plan, then run 210 with what is already deployed.**
     - *Preview (dev).* 210 has no plan-only or dry-run input — its dispatch inputs are
       `environment`, `api_image`, `web_image`, `migrator_image`, `previous_api_image`,
       `previous_web_image`, `deploy_mode` and `ai_mode` — and in dev it goes from plan to
       `terraform apply -auto-approve` without stopping. The plan-only path is **350 · Drift
       Detection · dev** (Run workflow): it plans the dev workload with the catalog's images and
       `ai_mode`, the `dev` variables (this one and `CNA_BEDROCK_MODEL_ID` included, passed
       exactly as 210 passes them, so a `saas` environment's plan validates), and never applies.
       Its log shows the step 6 changes as "drift". Review that before running 210. For prod, 360 is the same
       preview, and 210 itself pauses there: its `apply` job waits for its own `hub` approval
       after `apply_platform` has published the final workload plan's address/action table.
     - *Inputs.* Open `.deployment-catalog/<env>/latest.json` (the latest release for that
       environment) and run 210 with `environment` = that environment, `deploy_mode` = `release`,
       **`ai_mode` = its `ai_mode`**, and `api_image`, `web_image`, `migrator_image` = its
       `api_image`, `web_image`, `migrator_image` pinned references, pasted unchanged. Leave the
       `previous_*` inputs empty. The dialog defaults `ai_mode` to `saas`: accepting that default
       on an environment recorded with another mode would switch its AI mode, and other images
       would turn the TLS change into an image release too. This change should move only the web
       tier's TLS.
     - *Build provenance is not carried over.* 210 records `source_repo` and
       `source_manifest_run_id` only from `workflow_call` inputs, which the dispatch dialog does
       not have; a manual run writes `source_repo` = this repository and an empty
       `source_manifest_run_id` into the new `<run id>.json` and `latest.json`. A release that
       came from 230 therefore loses its core build reference in `latest.json`. 230 cannot
       re-release instead: it never deploys images the catalog already has. Before running 210, note
       `latest.json`'s `workflow_run_id`, `source_repo` and `source_manifest_run_id` in the change
       record. The earlier `<workflow_run_id>.json` in the same directory keeps them, and the
       pinned digests are unchanged. Nothing in the pipeline reads these two fields back.

     Every workload plan — 210, the drift checks 350/360 and teardown 330 —
     passes the raw variable to its step and resolves `TF_VAR_web_tls_mode` in bash with an exact
     `=`: only the literal `self-signed` opts in, and anything else — `SELF-SIGNED`, a stray
     space, unset — is `off`. It is not resolved in an expression because "GitHub ignores case when
     comparing strings"
     ([Expressions](https://docs.github.com/en/actions/reference/workflows-and-actions/expressions),
     retrieved 2026-12-21). Do not edit the root variable's default (the guard requires `off`) or
     a local tfvars (ignored by git, so the pipeline never sees it).
  6. Read the plan. Changing the mode **replaces** `aws_lb_target_group.web` (a target group's
     protocol cannot change in place). The resource carries `create_before_destroy`, and the name
     differs per mode, so Terraform creates the new HTTPS target group, updates
     `aws_lb_listener_rule.origin_verify` and `aws_ecs_service.web` in place to point at it, and
     only then deletes the old one. Without that ordering AWS refuses the delete — "You can delete
     a target group if it is not referenced by any actions"
     ([DeleteTargetGroup](https://docs.aws.amazon.com/elasticloadbalancing/latest/APIReference/API_DeleteTargetGroup.html),
     retrieved 2026-12-21). The service is updated, not replaced: "For services using the rolling
     update (`ECS`) you can update … load balancers"
     ([UpdateService](https://docs.aws.amazon.com/AmazonECS/latest/APIReference/API_UpdateService.html),
     retrieved 2026-12-21), and the pinned provider (hashicorp/aws 5.100.0) does not force a new
     service when `load_balancer` changes. A plan that shows the service or the listener being
     replaced is not this change — stop: in dev, do not run 210 after such a 350 preview; in prod,
     reject the `hub` approval. A dev 210 run applies without a stop, so its own plan output can
     only be reviewed afterwards; the 350 preview and the dev window are the safeguards there.
  7. **Expect a short outage.** Once the listener rule forwards to the new target group it has no
     healthy target until the new web tasks start, register and pass their first HTTPS health
     check; until then the ALB answers 503. Typically a minute or two.
  8. **Verify (live only — nothing in this repository can).** The target group `<prefix>-tls`
     (`<prefix>-<hash>` if `web_target_port` is not 3000; take the name from the plan)
     reports its targets `healthy`; the site loads through CloudFront; and each new web task's log
     shows exactly one `[cna-web] CNA_WEB_TLS_MODE=self-signed: TLS on` line at start-up.
  9. **Restore automatic dev updates**: put `AUTO_UPDATE_DEV` back to the value noted in step 2
     (delete it if it was unset).

  **Older images.** While the mode is `self-signed`, every web image must be from CORE #251 or later.
  210 checks the selected web image for both releases and rollbacks before planning, and binds
  the plan and apply to the checked mode. 220 refuses every web image (AWS #240), so it cannot
  change web or the mode. 210 requires the exact web tag
  and digest in Core `main`'s build catalog history and verify that the recorded source commit
  contains [Core PR #303](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/pull/303).
  Older or unverifiable images block the rollout. If an old build is no longer verifiable within
  the bounded catalog lookup, use a newer published web image. With the mode `off`, the TLS
  check adds no Core catalog lookup; the existing signature and database migration floor checks
  still apply. Use a fresh run from current `main`, not a rerun of an older workflow revision.

  **To roll back**, repeat steps 2–9 in a window, except that at step 4 you set the
  environment's `CNA_WEB_TLS_MODE` variable explicitly to `off`, and at step 8 it is
  `<prefix>-web` whose targets must be `healthy` and the site must load through CloudFront. Skip
  step 8's log check: in `off` mode the core's `apps/cna-web/runtime/start.mjs` loads the Next.js
  standalone server and returns before the TLS start-up log line (core `main` at `93b1508`,
  read 2026-12-21), so there is no start-up line to look for. **Do not delete it**: a deleted
  environment variable falls back to a repository variable of the same name, if one exists, so a
  repository-level `self-signed` would silently keep TLS on. The same create-before-destroy dance
  brings back the HTTP target group `<prefix>-web`, with the same short 503 window. The app
  security group rule on port 3000 is unchanged in both modes. The ALB's HTTPS listener uses a TLS
  1.3 policy, so its connections to HTTPS targets use `ELBSecurityPolicy-TLS13-1-0-2021-06`, which
  the container's TLS 1.2+ listener accepts. A future change that replaces the target group for
  another reason *without* changing the mode would collide on the name; change the mode or the name
  scheme in the same change. The Azure appliance keeps this mode `off` (Azure #115).

  `scripts/ci/test_web_tls_mode.py` fails the build if the variable's values or default, the root
  wiring, the derived locals, the target group's protocols, name and `create_before_destroy`, the
  container health check, the web-only placement of `CNA_WEB_TLS_MODE`, or the case-sensitive
  bash mode resolver change; it runs that resolver and proves `SELF-SIGNED` does
  not opt in.

  `scripts/ci/test_service_connect_tls.py` pins all of this — the gate's default, the CA's mode
  and tag, the `tls` block, the scheme of `CNA_API_INTERNAL_URL` that must stay plain, and a web
  target group whose protocol follows `web_tls_mode` rather than a literal — and fails the build if
  any of it moves.
- CloudFront-only ALB ingress, and what it does and does not stop. By default the platform root
  admits ALB traffic only from CloudFront: `restrict_alb_ingress_to_cloudfront = true` allows TCP
  443 from the AWS-managed prefix list `com.amazonaws.global.cloudfront.origin-facing` and opens no
  other port. The ALB then answers **only from CloudFront edge servers (any distribution)**, so its
  own DNS name is no longer reachable from an arbitrary client.
  On its own this is a narrowing, not the whole control. The managed prefix list covers the
  origin-facing ranges of *every* CloudFront distribution worldwide, and the WAF web ACL here is
  `CLOUDFRONT`-scoped and attached to this deployment's distribution only — so someone who creates
  their own distribution pointing at this ALB's DNS name arrives from inside the prefix list, with
  no WAF in front of them. **The secret origin header below closes that** (AWS ARCH-13); the two
  controls are a pair, and neither is sufficient alone.
  Expect a direct `curl` of the ALB's own DNS name to **time out** under the default. That is the
  restriction working, not a fault: the security group drops the connection, so the client sees a
  hang rather than a refusal or an HTTP error. Verify the application through the CloudFront domain.
- The secret origin header, which is what actually closes the bypass (AWS ARCH-13). CloudFront
  stamps a generated secret onto every request it sends to the ALB (`custom_header` on the custom
  origin). The ALB's HTTPS listener **defaults to a fixed `403`**, and the only rule that reaches
  the web target group conditions on that header. A request from any other source — including from
  another CloudFront distribution inside the prefix list — is refused at the listener before it
  reaches a target. There is deliberately **no switch that turns this off**: a toggle is how the
  control would come back off by accident, and `scripts/ci/test_secret_origin_header.py` fails the
  build if one appears, if the header disappears from the origin, if the listener default forwards
  again, or if any origin-verify value becomes a literal anywhere in the repository.
  The secret is **never typed, committed, passed as a workflow input or put on a command line**.
  Two values are generated in-infrastructure (`random_password` in the runtime module, slots `a`
  and `b`) and written to Secrets Manager as `<name-prefix>/alb-origin-verify-a` and `-b`, encrypted
  with the platform customer-managed KMS key like every other secret here (AWS ARCH-05).
  Know where the value *is* readable, because it is more places than the two above and this is
  inherent to the AWS pattern rather than a defect in it:
  Terraform **state** (as for every generated secret), **Secrets Manager**,
  `elasticloadbalancing:DescribeRules` (both slots, in cleartext),
  `cloudfront:GetDistributionConfig` (the active slot, in cleartext), and the **request itself** —
  an ALB cannot strip a header, so the web tasks receive it and any request-logging middleware in
  the core's image could write it to CloudWatch. `DescribeRules` and `GetDistributionConfig` are
  in `ReadOnlyAccess`, `SecurityAudit` and most CSPM roles, so this control's strength is bounded
  by read-only IAM hygiene in the deployment account. It is a second layer behind the prefix list,
  not a secret of the same class as a signing key.
  Operator-visible inputs, all with safe defaults, so an ordinary deploy sets none of them:
  `alb_origin_verify_header_name` (default `x-cna-origin-verify`),
  `alb_origin_verify_active_slot` (default `a`) and `alb_origin_verify_rotation_ids`
  (default `{ a = "1", b = "1" }`). To reproduce an origin request by hand, read the active slot's
  secret from Secrets Manager with your own credentials and send it as that header; the workload
  root outputs the header name, the active slot and the two secret **names**, never the values.
- Rotating the origin-verify secret, with no outage window. The ALB accepts **both** slots at all
  times and CloudFront sends one, so the new value is already accepted before anything starts
  sending it and no apply ordering between the listener rule and the distribution can drop a
  request. Three steps, each an ordinary `210` release:
  1. Change the **idle** slot's entry in `alb_origin_verify_rotation_ids` (if `a` is active, change
     `b`). Apply. The idle value is regenerated; nothing sends it yet, so nothing changes for
     traffic.
  2. Flip `alb_origin_verify_active_slot` to that slot. Apply. CloudFront begins sending the new
     value, which the ALB already accepts. A distribution update takes a few minutes to propagate
     across edge locations; during that window some edges send the old value and some the new, and
     both are accepted — that is the point of the two slots.
  3. **Once the distribution has finished propagating** — `aws cloudfront get-distribution
     --id <id> --query 'Distribution.Status'` reads `Deployed`, not `InProgress` — change the
     now-idle (old) slot's rotation id and apply, to retire the old value. Retiring it while an
     edge is still serving the old value 403s that edge's traffic. Skipping step 3 leaves the
     previous secret valid: not urgent, but not optional either.
  Steps 1 and 2 can be combined in one apply. The `security` module declares
  `depends_on = [module.compute]` in both workload roots precisely so that is safe: the listener
  rule is always modified before the distribution, so the ALB has been told about the new value
  before CloudFront is told to send it. Without that edge the two are siblings in the graph and
  the ordering would be luck.
  **Never bump the *active* slot's rotation id.** That regenerates the value CloudFront is
  currently sending, and no ordering helps: every edge still on the old value is refused until it
  picks up the new one. Rotate the idle slot and flip — that is what the two slots are for.
- Deploy-role IAM for the prefix list. `data "aws_ec2_managed_prefix_list"` resolves at **plan**
  time, so the deploy role needs **both** `ec2:DescribeManagedPrefixLists` and
  `ec2:GetManagedPrefixListEntries` in the deployment account and Region. Missing either fails the
  plan hard — `210`'s plan and its apply job's re-plan, the `350`/`360` drift plans, and `330`'s
  destroy, which would leave an environment that cannot be torn down.
  `100 · Validate Prerequisites` probes both read-only and reports them before a prod plan.
- Security-group rule headroom on the ALB. A rule referencing a managed prefix list consumes that
  list's weight against the rules-per-security-group quota. The CloudFront origin-facing list weighs
  55 against a default quota of 60, so after this one rule you may add **up to five more** rules
  before needing an increase. The 60-rule quota is enforced separately for IPv4 and IPv6, and
  separately for inbound and outbound, so this rule's 55 is charged only against *inbound IPv4*.
  A Service Quotas increase for "Inbound or outbound rules per security group" (`L-0EA8095F`)
  applies to both directions at once, and is capped by the relationship
  rules-per-security-group x security-groups-per-network-interface <= 1000. Request it in the
  deployment account and Region before the deploy that needs it. See the [AWS-managed prefix list
  documentation](https://docs.aws.amazon.com/vpc/latest/userguide/working-with-aws-managed-prefix-lists.html).
- The escape hatch is a repository variable, not a Terraform edit. Set `ALLOW_DIRECT_ALB_INGRESS` to
  the literal `true` (repository or environment variable) only for a deployment that intentionally
  runs without CloudFront, or for direct origin access while debugging. Every workflow that plans or
  destroys the platform root resolves it to `-var="restrict_alb_ingress_to_cloudfront=false"`;
  unset, empty, or any other value means restricted. That setting restores the open 80 and 443 rules
  from `0.0.0.0/0` and removes the narrowing entirely — the WAF web ACL then covers no path to the
  app. Unset it and re-run the deploy to restore the restriction.
  It does **not** disable the origin-verify header: the ALB still answers `403` to anything that
  does not carry it, whatever address the request came from. A debugging session that needs the
  origin directly must read the active slot's secret from Secrets Manager and send the header.
  That is deliberate — the two controls are independent, and only one of them has an escape hatch.

The exact order and commands are in [First deploy of an environment](#first-deploy-of-an-environment).
What the initializer does, so its output can be reviewed:

- It verifies the active AWS identity equals `-ExpectedAccountId` and refuses a shared dev/prod
  account or lock table. A `-WhatIf` pass still reads the caller identity and may query
  GitHub/AWS; it applies no resource writes.
- It records both accounts and both lock-table names as repository variables
  (`CNA_AWS_TARGET_ACCOUNT_ID_DEV`, `CNA_AWS_TARGET_ACCOUNT_ID_PROD`,
  `CNA_TFSTATE_LOCK_TABLE_DEV`, `CNA_TFSTATE_LOCK_TABLE_PROD`) and writes that environment's
  target and backend settings only to the matching GitHub environment (`dev`, or `hub` for prod).
- Unless supplied explicitly, it derives the state bucket and lock-table names as
  `<project>-<env>-tfstate-<account>-<region-short>-<hash>`, where `<hash>` is the first eight hex
  characters of the SHA-256 of the lower-cased `<owner>/<repo>`. The preflight prints both
  environments' names, which is how the first (dev) run knows prod's lock table before prod
  exists. For an existing installation, pass its current bucket/table names explicitly so a
  default change can never silently point Terraform at new state. With `-SkipGitHub`, supply both
  other-environment values and register all four repository variables through the customer's
  approved process before running any workflow.
- It creates the OIDC provider and the `<project>-<env>-<region-short>-github-deploy` role. The
  workload roots' `imports.tf` adopts both on the first `210` apply, inside the normal reviewed
  plan, so there is no local `terraform import` step and no administrator access to remote state.
  The `terraform plan` output in the job log counts them under "to import", followed by any
  in-place reconciliation; the provider's audience list is reconciled to `sts.amazonaws.com`
  only, so another tool's audience on the same provider would be removed. If the plan reports
  `Cannot import non-existent remote object`, the bootstrap was run with a different
  `-RegionShort` than the workflow uses; fix the inputs, do not edit the import blocks. Only the
  default project name `cna` is supported: `210` does not pass `project_name` to Terraform, so
  the preflight refuses any other `-ProjectName`.

Before any production run, a repository administrator must configure required reviewers and
deployment-branch restrictions on GitHub's `hub` environment. The workflow's `hub` OIDC subject
is a technical boundary, not a substitute for those GitHub protections. The deploy role trust is
restricted to this deployment repository and its `dev` or `hub` environment, but the live
least-privilege policy still needs account-backed verification; its remaining broad service
actions are listed in board issue AWS R-011 ([#64](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/64)). Do not treat the initializer's bootstrap policy as a
production approval.

#### Bedrock model access and the task role's grant

AWS #58 (REVIEW.md R-005). The task role can call `bedrock:InvokeModel` and
`bedrock:InvokeModelWithResponseStream` (what Converse and ConverseStream need). It can call
them on the configured source and on the application inference profile by its real ARN. For a
cross-Region source it can also call the underlying foundation model in the destination
Regions, but only with a `bedrock:InferenceProfileArn` condition naming this deployment's
profiles, so the model can't be called directly in another Region
([inference-profile prerequisites](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html)).

**Processing scope (AWS #177, parity with Azure #138).** Where a SaaS request can be processed
follows from `CNA_BEDROCK_MODEL_ID` (the workload variable `bedrock_model_id`). The workload
roots report it as the `bedrock_processing_scope` output (`null` in `byo-api`):

| Source | Scope | Processed in | Extra grant through the profile |
|---|---|---|---|
| Foundation-model ID or ARN | `regional` | the deployment Region only | none |
| System-defined profile with a geographic prefix: `us.`, `us-gov.`, `eu.`, `apac.`, `jp.`, `au.`, `ca.`, `in.` | `geography` | Regions inside that geography | the model in any Region (`bedrock:*::foundation-model/<id>`) |
| `global.` profile, or any profile prefix not listed above | `global` | any commercial Region | that, plus the Region-less `bedrock:::foundation-model/<id>` |

A `global` source is refused at plan unless the workload variable
`bedrock_allow_global_inference` is `true` (default `false`, identical in both workload
roots); an unknown prefix is treated as global, so it fails closed. The application inference
profile copies its source, so it inherits the source's scope: one made from a foundation model
stays in the deployment Region, one made from a geographic or global profile keeps that
profile's destinations. AWS says the prefix alone is not proof of data residency: the
authority is the destination list `GetInferenceProfile` returns for the profile in the source
Region, which this offline classification cannot read. Geographic destinations stay within the
geography; global destinations include every commercial Region, and a global request reaches
the model through a Region-less ARN that an SCP restricting `aws:RequestedRegion` must allow as
`unspecified`
([cross-Region inference](https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html),
[geographic](https://docs.aws.amazon.com/bedrock/latest/userguide/geographic-cross-region-inference.html),
[global](https://docs.aws.amazon.com/bedrock/latest/userguide/global-cross-region-inference.html),
[supported Regions and models](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html),
all read 2026-12-26). `210` does not yet pass `bedrock_allow_global_inference`, so a deploy
through it always refuses a global source and cannot opt in; wiring it as a repository variable
is a follow-up recorded on #177. `modules/ai/tests/processing_scope.tftest.hcl` (mock provider,
`terraform test` in that module) covers the four cases; `scripts/ci/test_bedrock_invoke_policy.py`
pins the wiring.
Provisioned throughput is refused at plan time for a profile source, because AWS does not
support it through an inference profile.

[Serverless models are available without a console opt-in](https://docs.aws.amazon.com/bedrock/latest/userguide/model-access.html)
in commercial Regions, but two first-use steps remain an owner task. A Marketplace-sold model
starts its subscription on the first call, which needs `aws-marketplace:Subscribe`. Anthropic
models older than Claude Opus 4.7 also need the one-time First Time Use form. The task role is
deliberately not given `aws-marketplace:*`. A customer administrator makes the first call once
in the Bedrock console playground for the chosen model in the deployment Region, and `210`'s
probe then confirms the deployed path. A geographic profile (`us.`, `eu.`, `apac.`, …) keeps
processing inside that geography. A `global.` profile can route to any commercial Region, needs
`bedrock_allow_global_inference = true` (see the scope table above), and needs any SCP that
restricts `aws:RequestedRegion` to allow it
([cross-Region inference](https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html)).

#### The deploy role's permissions boundary (AWS ARCH-10)

The initializer creates one extra IAM object before the deploy role: a
customer-managed policy named `<project>-<env>-<region_short>-deploy-boundary`.
It is a **permissions boundary**, not a grant — a ceiling that caps whatever an
identity policy allows. Three things depend on it, so an operator should know it
is there:

1. **The deploy role's `iam:` grant is conditioned on it.** `iam:CreateRole`,
   `iam:PutRolePolicy`, `iam:AttachRolePolicy` and the rest of the role-mutating
   set are allowed only when the request carries
   `iam:PermissionsBoundary = <that policy's ARN>`. The deploy role therefore
   cannot create a role that outranks the boundary — which is what made the old
   `iam:*` on `Resource: "*"` a self-elevation path: create a role, attach
   `AdministratorAccess`, assume it.
2. **Every `aws_iam_role` in this repository's Terraform sets
   `permissions_boundary` to it.** That is not optional: with the condition in
   place, creating a role without the boundary is denied and the apply fails.
3. **The boundary must exist before the first `terraform apply`.** Run the
   initializer first. It is re-run safe: because `aws iam create-policy` fails
   when a policy of that name already exists, the script detects the existing
   policy, publishes a **new default version** and prunes the oldest versions, so
   re-running on an installed client actually replaces an older, wider boundary
   instead of silently keeping it. It likewise re-attaches the boundary to a
   deploy role created before this change.

The deploy role is explicitly denied editing or deleting that policy, and denied
`iam:DeleteRolePermissionsBoundary`, so it cannot lift its own ceiling.
`scripts/ci/test_deploy_role_least_privilege.py` fails the build if the
condition, the denies, the `iam:PassRole` service condition or the Terraform
`permissions_boundary` arguments go missing, if an action is hidden behind a
variable, if a managed policy grows past AWS's 6144-character limit, or if the
script's inline copy and the Terraform-managed policy drift apart.

#### The two copies of the deploy-write policy (AWS #129)

The deploy-write permissions exist in **two** places that must agree: the inline
bootstrap policy in `scripts/Initialize-CnaAwsGitHubSecrets.ps1`, which is the
role's only grant until the first `210` apply, and `aws_iam_policy.deploy_write`
/ `.deploy_iam` in `infra/terraform/modules/identity/main.tf`, which replaces it.
Two copies of one security policy that can silently diverge is a defect in its
own right, and it bit once: the Terraform copy granted twelve
`servicediscovery:*` actions the PowerShell copy did not, so a fresh-account
first apply would have failed with `AccessDenied` on the Cloud Map namespace
`modules/compute/main.tf` creates. The drift check added with ARCH-10 compared
the IAM statements only, and `InfraManagement` names no `iam:` action, so it
passed.

The guard now compares the whole document: every statement's name, effect,
actions, resources (after canonicalising the two copies' different spellings of
the same ARN) and condition keys, operators and values. Because it reads the two
files statically, it imposes three rules on how they may be written, and fails
rather than guess when one is broken:

- **Every statement carries a `Sid` on a line of its own.** An unnamed statement
  cannot be paired with its counterpart; it used to be skipped entirely, which
  made an unnamed `iam:*` on `Resource: "*"` invisible to the whole file.
- **`Action` and `Resource` are a single literal list.** `@(...) + @(...)`,
  `concat(...)` and a bare variable are rejected: the reader captures one
  balanced bracket, so anything beyond it would be unchecked.
- **The deploy role carries only `deploy_write` and `deploy_iam`.** A third
  attached policy, or an inline one, is unreviewed permission; the guard
  enumerates the attachments and the bootstrap's `put-role-policy` calls.

No comparison gap is left: every condition value in both copies is compared.
The one exception there used to be — the `aws:PrincipalTag/Environment` values
of `DeleteEnvironmentStateBackend` — went with that statement in
[#200](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/200).
The steady-state deploy role now holds **no right to purge the Terraform state
backend**: no `s3:DeleteObjectVersion`, `s3:DeleteBucket`,
`s3:PutLifecycleConfiguration`, `s3:PutBucketPolicy`/`DeleteBucketPolicy` or
`dynamodb:DeleteTable` on the state bucket, its objects or the lock table
(`test_no_allow_statement_can_purge_the_state_backend`, the AWS twin of Azure
#162). Because the role may publish new versions of its own managed policies, an
Allow guard alone is not enough: the bootstrap-owned permissions boundary, which
the role cannot edit, also carries an explicit **Deny** of `s3:DeleteObjectVersion`,
`s3:DeleteBucket`, `s3:PutLifecycleConfiguration`, `s3:PutBucketPolicy` and
`s3:DeleteBucketPolicy` on exactly the state bucket and `<bucket>/*` — no trailing
wildcard, so no neighbouring bucket is caught
(`test_the_boundary_denies_purging_state_versions`). Denying the bucket-policy
writes stops the role from handing version deletion to a principal outside the
boundary; an explicit Deny also beats any bucket-policy grant. To stay inside
IAM's 6144-character limit with the longest inputs (63-character bucket name,
vendor-hosted discovery, the certificate grant), the boundary carries no
statement `Sid`s; the size regression counts the worst case. The guard reads every configurable ARN
part as a wildcard and treats any S3 resource outside the `<prefix>-artifacts-` /
`-logs-` / `-static-` application families, and any DynamoDB table, as the backend.
Both the bootstrap and the identity module refuse a backend name that starts
with one of those families, or is a prefix of one, because they carry `s3:*` or
are swept by `330`
(`test_the_backend_cannot_be_named_into_an_application_bucket_pattern`); `330`
also refuses to run against an older backend already named inside one, until the
owner migrates it. The role keeps `s3:DeleteObject` (a delete
marker on the versioned bucket — the prior versions survive) and
`s3:PutBucketVersioning`, which `000` uses to turn versioning **on** on every
run. That leaves one residual right: the role *could* suspend versioning, after
which a delete would remove the null version for good. Suspending removes no
existing version, `330` refuses to clear state from a bucket whose versioning is
not `Enabled`, and the next `000` re-enables it. For an existing install, re-run `scripts/Initialize-CnaAwsGitHubSecrets.ps1`
(it rewrites the inline bootstrap policy) **and** run `210` so the managed
policy drops the grant too — either copy left wide keeps the right effective.

`servicediscovery:UpdateService` was added to **both** copies at the same time,
and is the one action here not derived from a resource this repository declares.
AWS's own `AmazonECS_FullAccess` — the policy the Service Connect "create a
service" prerequisite points the *caller* at — lists `servicediscovery`
`CreateService`, `DeleteService` and `UpdateService`, and every `210` redeploy
calls `ecs:UpdateService` on a Service Connect service. No AWS page states which
of these the caller needs and which `AWSServiceRoleForECS` performs, so this
follows AWS's documented caller policy rather than a guess. If a first apply
fails with `AccessDenied` on a `servicediscovery:` action, compare against
[AmazonECS_FullAccess](https://docs.aws.amazon.com/aws-managed-policy/latest/reference/AmazonECS_FullAccess.html)
and add it to both copies.

**What this caps, and what it does not close.** The boundary ends the
escalation to *account administrator*: a role the deploy role creates is capped
by the boundary, and the boundary grants no `iam:` beyond the same scoped set
and no `sts:`, so neither "attach `AdministratorAccess` and assume it" nor
"rewrite a trust policy and assume it" reaches further. It does **not** make the
ARN scopes and tag conditions inside `deploy_write` a hard boundary. Terraform
manages the deploy role's own policies, so the role necessarily keeps
`iam:AttachRolePolicy` and `iam:CreatePolicyVersion` over
`policy/<name_prefix>-*` — and anything that can version its own managed policy
can raise itself to its ceiling. The deploy role's true maximum privilege is
therefore the boundary's own service list (all non-IAM services this stack uses,
on `Resource: "*"`), scoped to the one AWS account that environment uses, which
the bootstrap already forces to differ between dev and prod. `iam:PutRolePolicy`
on the role's own ARN is denied as a cheap extra step, but closing this properly
means taking the deploy role out of the Terraform it runs — a larger change, not
attempted here.

None of this has been exercised against a live AWS account — see the status note
at the top of this file. The first `210` run is where an over-narrow action list
would surface, as `AccessDenied`.

Repository-level release protections are a separate owner gate. A read-only settings check found
secret scanning and push protection disabled, no repository rulesets, and no branch-protection
record for `main`; organization rulesets and effective organization permissions were not visible
to that query. Do not assume secret scanning, push protection, or direct-push restrictions are
active from these observations. The repository/security admin must confirm inherited policy,
configure the required controls, and verify the effective settings (see board issue AWS R-015 ([#67](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/67))).

### Deploy, verify, rollback and cleanup

1. Run `000 · Bootstrap Backend` for the target environment, then `100 · Validate Prerequisites`
   for dev. `AWS_TARGET_ACCOUNT_ID`, `AWS_REGION`, `AWS_REGION_SHORT`, backend variables and
   required secret placeholders must be populated in that GitHub environment. Every AWS workflow
   also requires the repository-level dev/prod account registrations and rejects a missing,
   malformed, mismatched, or shared account configuration before AWS credentials or Terraform
   operations are reached.
2. Run `210 · Deploy` with pinned images. Before each Terraform plan or re-plan, it verifies the
   account/Region and cosign signature plus provenance against `IMAGE_SIGNING_IDENTITY`. The
   signature producer is the core's `200-build-images` workflow, not this client deployment repo.
   Prod applies currently wait on `hub` reviewers, but that approval precedes the post-platform
   workload re-plan; it is not bound to the exact workload plan applied. Production readiness
   remains blocked until this is redesigned and verified (board issue AWS R-017 ([#68](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/68))).
3. Confirm the successful run's health/evidence checks and release catalog under
   `.deployment-catalog/<env>/latest.json`; this local evidence is not proof of client live
   readiness until the customer executes it in the target account. After deploying, perform the
   customer's DNS, TLS, authentication and application acceptance checks.
4. Roll back images through `210` with `deploy_mode: rollback`. Leave **both** `previous_api_image`
   and `previous_web_image` empty to target the newest approved, healthy, promotion-ready release
   in the environment's catalog that is **older than the one deployed now**, or paste **both**
   pinned references to target a specific release; one without the other is refused. Either way
   the three references are printed in the run summary in the policy-gates job, in time for the
   apply gate. This is an application-image rollback, not a general infrastructure rollback;
   review the plan before applying. **No deploy can cross an irreversible migration**: in either
   mode, an image built before one is refused (see *Migration floor* under "Everything else").
5. To tear down an environment, run `330 · Teardown`, type `DESTROY`, review the target and use
   `hub` approval for prod. Keep `destroy_tfstate_backend=false` unless the owner explicitly
   intends to irreversibly remove that environment's versioned backend after preserving any
   required state history. Before backend deletion, the workflow rejects a lock table shared with
   the other environment or one that does not match the repository registration, and then hands
   the deletion itself to the owner (below). Teardown is recoverable by default (issue
   [#200](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/200), the AWS
   half of Azure #139 / decision #37), with no new dispatch input — safe defaults instead of an
   opt-out, and dev automation stays ungated:
   - **State is cleared, not purged.** Ordinary teardown deletes only the *current* object of the
     two state keys, which on the versioned bucket writes a delete marker; every earlier version
     stays recoverable (`aws s3api list-object-versions`, then copy the chosen `VersionId` back).
     That holds only while the bucket is versioned and nothing expires versions: `000` enables
     versioning and adds no lifecycle rule, but reuses an existing bucket as found, so `330`
     checks first and refuses a state bucket whose versioning is not `Enabled` or that has an
     enabled rule with `Expiration` or `NoncurrentVersionExpiration` (rules are counted, so a
     rule without an ID still counts). It also refuses a state bucket named inside the
     `<prefix>-static-`/`-artifacts-`/`-logs-` families its bucket sweep empties, and the sweep
     itself skips nothing silently: it fails if handed the state bucket.
   - **Deletion protection is refused, never lifted.** If any RDS instance named
     `cna-<env>-*` has deletion protection on (prod does), `330` stops before any destroy and
     names the command an owner would run deliberately. It scans by environment prefix, so a
     `region_short` override cannot hide the database, and it fails closed when it cannot read
     the flag. It no longer turns the protection off itself. Prod also keeps a final snapshot
     (`skip_final_snapshot = false`) and the KMS key's 30-day deletion window.
   - **The KMS key must be kept for anything to be restored.** The destroy schedules deletion of
     the customer-managed key that encrypts the kept secrets and the final snapshot; a redeploy
     creates a *new* key that cannot read them. For prod, `330` lists a pending `<prefix>-key`
     with its deletion date. The prefix and key ARN come from workload state, read before the
     destroy, so a wrong `region_short` override does not hide them (it falls back to the
     dispatched prefix only when state cannot be read). To recover, run `aws kms cancel-key-deletion --key-id <arn>` and
     then `aws kms enable-key --key-id <arn>` before that date, and import the key, the restored
     secrets (as below) and the database restored from the snapshot before the next `210`.
   - **Prod secrets stay in their 30-day recovery window.** The force-delete-without-recovery
     backstop runs for dev only (dev already uses a 0-day window); for prod the job lists the
     pending names and how to restore or deliberately purge them. The prod report also runs when
     the destroy failed part-way. Restoring is more than `aws secretsmanager restore-secret`:
     before the next `210`, import each `aws_secretsmanager_secret` **and** its current
     `aws_secretsmanager_secret_version` (`<arn>|<version-id>`), and pin the generated values by
     setting `CNA_POSTGRES_ADMIN_PASSWORD`, `CNA_NEXTAUTH_SECRET` and
     `CNA_CREDENTIAL_ENCRYPTION_KEY` to the restored values (or importing the `random_password` /
     `random_bytes` resources by value). Otherwise `210` mints a fresh credential key, and the
     credentials the restored database holds can no longer be decrypted. If the environment was
     ever in `byo-api`, the snapshot can hold BYO AI credentials: **recreate the BYO marker first**
     (`aws ssm put-parameter --name /<name prefix>/byo-api-active --type String --value byo-api --overwrite`)
     before restoring or importing the snapshot, so the next `saas` `210` still needs
     `CNA_BYO_EXIT_CONFIRMED=true` (see "Leaving `byo-api`").
   - **Backend deletion is an owner action, with the owner's own credentials.** The deploy role
     cannot purge state, and its permissions boundary explicitly denies it (see the
     least-privilege section above), so no temporary grant to that role can work either.
     `destroy_tfstate_backend=true` still runs its isolation checks and counts the state
     versions, then deletes nothing: it fails with an `::error::` and a step summary holding the
     exact commands for the owner — delete every version and delete marker under
     `<bucket>/<env>/` only (`s3:DeleteObjectVersion`, up to 1000 versions and markers per
     call), confirm that the **whole** bucket now lists zero versions and markers, then
     `delete-bucket && delete-table`, so the lock table goes only once the bucket is gone —
     and to re-run `000` afterwards. The input is unchanged.
   - **Azure's AI tombstone/purge does not apply.** Bedrock creates no soft-deleted,
     name-reserving resource, so there is nothing to purge before a redeploy.
   - **No break-glass local admin is seeded.** Azure made its local-admin seeding opt-in; this
     appliance's bootstrap provisions no application admin credential at all. The only
     administrator is the RDS master user (a Terraform `random_password` unless
     `CNA_POSTGRES_ADMIN_PASSWORD` is set), so there is nothing to make opt-in.
     `LOCAL_ADMIN_PASSWORD` is never injected, so since core #345 (CORE #322) every `210`
     migrator run is the core's "off" case: it clears any local admin's password and sessions,
     and there are none (AWS #213). `220-fast-redeploy` runs no migrator and revokes nothing.
     Adding break-glass later is an owner decision and a code change: an optional Secrets
     Manager secret injected into the **migrator** task (where the seed and the revocation
     run) as well as web; `BreakGlassLocalAdminTests` fails until that change is deliberate.

   Before backend deletion, stop writers and have the backend owner preserve required versions,
   encrypted and access-restricted. Identify the correct account, bucket, stack key and
   version, and record the state lineage/serial without exposing contents. Recover both the
   platform and workload against the corresponding infrastructure; restoring an S3 object alone
   does not undo an AWS change or reconcile the DynamoDB digest. Backend recovery is a separate
   owner-approved operation. The deploy role's lock-item access is limited to the two default
   state keys and their `-md5` items; alternate CLI workspaces or keys are not supported by that
   role. For an existing install, update both the managed policy and any bootstrap inline policy
   still attached; the wider inline grant otherwise remains effective.
6. `220 · Fast Redeploy` is emergency-only: it swaps ECS images and bypasses Terraform and the
   release catalog. Every run that is not cancelled — including one whose health check failed
   after the swap, or that failed before any service was updated — ends with a `::warning::` and
   a *Follow-up required* summary naming the dispatcher as owner of a follow-up `210-deploy`
   with the *intended* digests (mirroring Azure #139). The summary lists the *requested* images
   and the commands that read the `cna-api`/`cna-web` image in each service's **RUNNING** tasks
   (not its desired revision, which a stalled rollout never starts), flagging a mixed rollout, a
   service with no running task, tasks still starting, and a failed `list-tasks`/`describe-tasks`
   call (never read as "no tasks"). Its names are shell-quoted, since `cluster` is free text. Check
   those first, then pass the single running `image` — the full pinned reference `210` takes, not
   a bare `sha256:` digest — to keep the swap, or the previous ones from the release catalog to
   roll it back. `210` needs all three: the api is chosen on its own, and the migrator must come from
   the same build as the intended **web** image (`210` refuses any other), taken from the core's
   `.deployment-catalog/latest-build.json` or the release catalog; plus the `ai_mode` recorded in
   the release catalog, never the dialog default.

### Where runtime secrets live

Decision for board issue AWS R-008
([#61](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/61)): a secret
that AWS or Terraform can mint is generated inside the deployment and no person ever handles it;
only secrets issued by an outside system are entered, once, as GitHub environment secrets.

| Secret | Source | Stored in |
|---|---|---|
| Database master password | `random_password.db_admin` (32 alphanumeric characters) in each workload root's `secrets.tf` | Secrets Manager, customer-managed KMS key; also set on the RDS instance |
| `NEXTAUTH_SECRET` | `random_bytes.nextauth_secret` (32 bytes, base64) | Secrets Manager |
| `CNA_CREDENTIAL_ENCRYPTION_KEY` | `random_bytes.credential_encryption_key` (32 bytes, base64, the core's key format) | Secrets Manager |
| `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` | Optional GitHub environment secret, only during a [key rotation](#credential-encryption-key-rotation); unset, the list is empty | Secrets Manager (`<prefix>/credential-encryption-keys-previous`, holding `none` while empty) |
| `CNA_BYO_KEY_ENCRYPTION_KEY` (injected in `byo-api` only) | `random_bytes.byo_key_encryption_key` (32 bytes, base64), independent of the credential key; see [BYO key encryption keyring](#byo-key-encryption-keyring) | Secrets Manager (`<prefix>/byo-key-encryption-key`) |
| `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` (injected in `byo-api` only) | Optional GitHub environment secret, only during a BYO key rotation; unset, the list is empty | Secrets Manager (`<prefix>/byo-key-encryption-keys-previous`, holding `none` while empty) |
| Origin-verify header values | `random_password` in the runtime module | Secrets Manager |
| Entra client secret | Issued by Entra; GitHub `CNA_ENTRA_CLIENT_SECRET` → `TF_VAR_entra_client_secret` | Secrets Manager |
| Docker Hub token | Issued by Docker Hub; GitHub `DOCKERHUB_TOKEN` → `TF_VAR_*` | Secrets Manager |

Why, with sources read 2026-12-21: the Well-Architected security pillar's
[SEC02-BP03](https://docs.aws.amazon.com/wellarchitected/latest/security-pillar/sec_identities_secrets.html)
says "the most secure credential is one that you do not have to store, manage, or handle" and
lists storing long-term credentials in configuration as an anti-pattern; the
[Secrets Manager best practices](https://docs.aws.amazon.com/secretsmanager/latest/userguide/best-practices.html)
put credentials in Secrets Manager, encrypted at rest with AWS KMS; this repository uses the
platform customer-managed key so the key policy limits who can decrypt. The ECS tasks already
read every value from Secrets Manager; nothing here changes that path.

- **The GitHub secrets `CNA_POSTGRES_ADMIN_PASSWORD`, `CNA_NEXTAUTH_SECRET` and
  `CNA_CREDENTIAL_ENCRYPTION_KEY` are optional overrides.** Leave them unset on a new install.
  An existing install that already set them keeps its values, because a non-empty override wins,
  so this change replaces nothing on an existing environment. A supplied override must not be a
  placeholder; `100`, `210` and the Terraform variable validation reject one, along with a
  database password under 8 characters, an Auth.js secret under 32 characters, or a key that is
  not Base64 of exactly 32 bytes.
- **Decide once, per environment, whether each override is set, and keep that decision for the
  environment's lifetime.** The RDS password and these Secrets Manager versions ignore later
  input changes, so toggling an override does not change the deployed value: it only makes the
  value Terraform holds differ from the live one. Removing an override leaves the old value live
  while Terraform switches to its generated value; adding one later is silently ignored. Either
  way, anything that later recreates the resource (an RDS replacement or restore, a recreated
  secret version) uses Terraform's value, not the live one.
  **The credential-encryption key is the exception (AWS #181):** its Secrets Manager version
  follows Terraform's value, so setting, changing or unsetting `CNA_CREDENTIAL_ENCRYPTION_KEY`
  is a key rotation. `210` refuses such a plan unless the outgoing key stays in
  `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`; rotate only by the
  [procedure below](#credential-encryption-key-rotation). A key changed directly in Secrets
  Manager is unsupported: the next `210` plan shows the drift and the guard refuses it.
- **Generated values are in Terraform state.** The state bucket is versioned, SSE-KMS encrypted
  and reachable only by the deploy role and administrators; treat read access to it as read
  access to these secrets, exactly as for the existing origin-verify secret.
- **Not adopted yet: RDS-managed master password.** AWS's own pattern,
  [Password management with Amazon RDS and AWS Secrets Manager](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html),
  has RDS generate the password and rotate it every seven days by default. The core builds a
  static `DATABASE_URL` from the password at task start, so a rotation would break running tasks
  until they restart, and switching an existing instance changes its live password. Adopting it
  needs a core change to read credentials per connection first; it is deliberately not made here.

### Credential rotation and BYO-AI

Rotate customer credentials at their issuing system, then update the corresponding GitHub secret
or AWS Secrets Manager value using the customer's approved secret-management process; do not
retrieve or print existing secret values. Coordinate a Terraform apply/task restart where a changed
runtime secret must reach ECS, and verify the resulting application health. Historical uploaded
Terraform plan artifacts may contain secret values: deletion and rotation are still explicit
owner actions in board issue AWS R-010 ([#63](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/63)); this repository change does not claim either was completed.
For Secrets Manager versions that Terraform seeds and then ignores, changing the GitHub secret
alone does not rotate the deployed value. The ECS execution role can read the Docker Hub secret;
the application task role has no direct Secrets Manager grant for it. That does not remove the
credential from the web container: when Docker Hub is configured, ECS still injects its password
as `CNA_IMAGE_REGISTRY_TOKEN`. Before rotating, make sure you can test both paths. Update the
runtime secret as well as the GitHub secret, then verify a fresh ECS task can pull the image
and exercise the web registry feature from the new task before revoking the old credential.
Neither ECS role has a grant for the CloudFront-to-ALB origin verification secrets.
`CNA_CREDENTIAL_ENCRYPTION_KEY` is not an ordinary independent rotation: changing it can make
previously encrypted database credentials and BYO-AI keys unreadable. Follow
[Credential encryption key rotation](#credential-encryption-key-rotation); do not rotate it as a
routine response to another secret's rotation.

`byo-api` waits on the owner's confirmation of the egress decision in board issue AWS R-006 ([#59](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/59)); the
default that decision proposes is the DNS allowlist below. When confirmed, configure
`CNA_BYO_AI_PROVIDERS` as a non-empty JSON allowlist such as `["anthropic"]` or
`["anthropic","openai"]`, and set `CNA_AI_ENGINE_DEFAULT` to one of the listed providers. Missing,
malformed, unsupported, duplicate, or inconsistent settings fail Terraform/workflow preflight;
the Terraform default is the empty placeholder `[]`. In `saas` mode the variable is not used, but
if it is set it must still be one well-formed JSON array of unique `anthropic`/`openai` entries
(unset or `[]` is fine); a malformed value fails preflight instead of being ignored (AWS #52, as
the Azure appliance does). Existing AWS BYO deployments fail closed in
the app until this variable is configured and the deployment applies it to both `web` and `api`.
This application allowlist does **not** constrain SDK network egress by itself; that is the job of
the DNS allowlist below, which limits names, not IP addresses. Enter API keys only on the
application's AI Engine page, never GitHub or Terraform; no workflow input or Terraform variable
accepts one.

`byo-api` also needs the R-021 deploy gate `CNA_ENABLE_BYO_API=true` (AWS #217, the mirror of the
Azure appliance's #173; [Core #179](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/179)).
Unset means `false`; any value other than exactly `true` or `false` (`True`, `yes`, `1`) fails the
run. Without it `210` stops in its policy gates and the `enable_byo_api` validation in the
workload roots refuses the plan; the platform roots then create no provider egress. Set it only
after the owner approves BYO for this appliance, and only after `dns_firewall_mode` is `block` in
both platform roots: the platform roots refuse BYO egress in `alert` or `off` (Core #179 owner
decision: alert is acceptable only in `saas`). Drift (`350`/`360`) and teardown (`330`) take the
gate from the mode recorded in the release catalog (a recorded `byo-api` release reads as `true`),
so a deployed BYO release still plans. Web and api always receive the same `CNA_AI_MODE` and
`CNA_BYO_AI_PROVIDERS` (pinned by `scripts/ci/test_ai_mode_contract_parity.py`), and the provider
order is passed through as configured, only de-duplicated: it is the core's tie-break.
After the first `byo-api` deploy of `sha-8b990c2` or later, an admin must re-acknowledge data
egress once on **Admin → AI Engine** before BYO engines run again: the core binds that
acknowledgement to the mode contract (Core #305).
The ALB can open outbound connections only to the app security group on TCP 3000, including its
health checks. Interface endpoint security groups allow replies to app traffic but initiate no
connections. The ECS task group's NAT egress is unchanged: Docker Hub, public ECR, external
identity and configured integrations still require outbound access. Changing the web target port
requires a coordinated platform/workload change; verify target health after updating the rules.

**Diagram editing is self-hosted (#154, core #183).** The web image serves the draw.io editor
itself at `/drawio`. Editing a diagram needs no outbound access to `*.diagrams.net` or any other
third-party editor, and diagram content is not sent to one. Do not add a network or
content-security allow-list entry for it. `CNA_DRAWIO_MCP_URL` is a separate, optional MCP
endpoint, not the editor. The web image is about 45 MiB larger uncompressed (about 18.6 MiB
compressed). Nothing here is sized close to that:
- The web task sets no `ephemeralStorage`, so Fargate gives it at least 20 GiB, which also holds
  the pulled image
  ([Fargate task storage](https://docs.aws.amazon.com/AmazonECS/latest/developerguide/fargate-task-storage.html),
  read 2026-12-21).
- The container health check's 60-second `startPeriod` starts after the pull, so a slower pull
  does not count against it.
- The service sets no health-check grace period.

`scripts/ci/test_no_third_party_diagram_egress.py` fails the build if any Terraform, workflow or
script in this repository names a `diagrams.net` host (`*.diagrams.net` included), a `draw.io` URL
(`https://*.draw.io` included), a draw.io subdomain host as a CSP source lists it
(`embed.draw.io`), the bare `draw.io` or `diagrams.net` in a CSP source list
(`frame-src 'self' draw.io;`) or `"draw.io"` as a quoted allow-list entry. The product name
"draw.io" in prose is not flagged.

#### Credential encryption key rotation

The app encrypts stored credentials with `CREDENTIAL_ENCRYPTION_KEY` and decrypts with that key or
any key in `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`, a comma-separated list of standard Base64 32-byte
keys (Core saulpatino-cbts/Work-Cloud_Network_Core#165, AWS #181). Both come from Secrets Manager
and are injected as ECS container secrets into the **web container only**, in every mode: since
AWS #231 (Core saulpatino-cbts/Work-Cloud_Network_Core#346) the api container never receives
either variable, and the api task execution role and task role cannot read either secret. The
BYO AI keys have their own [keyring](#byo-key-encryption-keyring). The previous list is injected
only when it is non-empty.
It reaches Terraform only from the optional GitHub secret
`CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` (`TF_VAR_credential_encryption_keys_previous`); never a
dispatch input, a variable or a command line. `210`, the workload variable validation and
`modules/runtime` reject a list with a non-canonical entry (spaces, a trailing comma, non-zero
padding bits), a repeated key, or the current key.

`210` runs `scripts/ci/refuse_credential_keyring_plan.py` on the final workload plan in
`apply_platform` and again in `apply`. It refuses a plan that:

- changes the current key without the outgoing key in the planned previous list;
- makes a key current that was not already in the previous list before this deploy (not staged);
- drops any other previous key, unless the environment variable
  `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION` equals the keyring version before the deploy:
  `<current key version id>+<previous list version id>`, the Secrets Manager version IDs, also the
  workload output `credential_keyring_version` and printed by the refusal. Any change to either
  secret makes an old confirmation stale.
- would create a key version over a secret that already exists outside the plan, delete one, or
  cannot show the values (unknown until apply);
- changes `ai_mode` from `byo-api` to `saas` while the previous-keys list before the deploy is
  non-empty or the api task definition still names `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`, or
  changes `ai_mode` in the same deploy as the current key.

It prints counts and version IDs only, never a key.

**AI mode changes wait for the rotation.** Before AWS #231 the api container got the cloud
keyring in `byo-api` mode only, so flipping a `byo-api` environment to `saas` mid-rotation would
have hidden the previous keys from the api before its credentials were re-encrypted. Since #231
the cloud keyring reaches web only, in both modes, and the rule is kept as a conservative
"never change the mode mid-rotation" gate; an environment deployed before #231 passes it once a
same-mode deploy has dropped the reference from its api task definition and the previous list is
empty. Before the platform apply, `apply_platform` therefore
also runs `scripts/ci/refuse_credential_keyring_mode_change.py` on the committed workload state
(`terraform state pull`), so a refused flip changes nothing; an empty state (greenfield), an
unchanged mode and a flip to `byo-api` pass, and an unreadable state fails the run. A mode
change whose current key differs from the deployed one (the secret, or the generated key when the
secret is empty) is refused too: rotate and change the mode in separate deploys. Finish the
rotation through step 8 and deploy once more before changing the mode. The speculative `plan`
job previews the keyring guard on its workload plan, non-fatally like that plan itself; the
binding checks are the ones in `apply_platform` and `apply`. `100-validate-prereqs` lists
`CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` as optional, and `330-teardown`'s destroy plan passes
it like every other workload plan.

**Use environment secrets.** For the duration of a rotation, set `CNA_CREDENTIAL_ENCRYPTION_KEY`
and `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` (and the confirmation variable) on the GitHub
environment, `dev` or `hub` for prod, never at repository level, where they would reach the other
environment. Rotate one environment at a time.

**Image floor.** The running web image must contain the Core #165 keyring support
before step 2. **Never revert an environment that has used a previous key to an image digest
from before the keyring:** that image ignores `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` and cannot
read anything the old key encrypted. An image rollback during a rotation is unsupported. If the
new key is suspect but the old one is not compromised, the only safe revert is forward: withdraw
published portal links, swap the two keys (old current, new previous), deploy web, and run the re-encryption with `--apply` until clean.

Steps, per environment (`ENV` is `dev` or `hub`):

1. Generate the new key outside any log: `openssl rand -base64 32`.
2. **Stage it decrypt-only.** Set `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` to the new key,
   keeping any key already listed, and run `210`. Wait until every web replica runs the
   new task definition (confirm with
   `aws ecs wait services-stable --cluster <ecs_cluster_name> --services <web_service_name>`).
3. **Make it current.** If `CNA_CREDENTIAL_ENCRYPTION_KEY` was never set, the outgoing key is the
   generated one: pipe it straight into the list without printing it, e.g.
   `OLD=$(aws secretsmanager get-secret-value --secret-id <credential_encryption_key_secret_name> --query SecretString --output text)`.
   Set `CNA_CREDENTIAL_ENCRYPTION_KEY` to the new key and `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`
   to the outgoing key plus any other retired key still listed (`printf '%s' "$OLD,..." | gh
   secret set CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS --env ENV`), then run `210`. This step
   invalidates published portal links: republish them with `320-publish-portal` (the portal's
   "live" label can stay misleading until Core #308).
4. **Drain.** Wait for the services to be stable on the new task definition and stop any one-off
   task still running an older revision (`aws ecs list-tasks --cluster <ecs_cluster_name>`).
5. **Dry run** the re-encryption as a one-off task on the web task definition, which carries the
   same environment and secrets as the web service:

   ```bash
   CLUSTER=<ecs_cluster_name>; SERVICE=<web_service_name>
   TASKDEF=$(aws ecs describe-services --cluster "$CLUSTER" --services "$SERVICE" \
     --query 'services[0].taskDefinition' --output text)
   NETWORK=$(aws ecs describe-services --cluster "$CLUSTER" --services "$SERVICE" \
     --query 'services[0].networkConfiguration' --output json)
   TASK=$(aws ecs run-task --cluster "$CLUSTER" --task-definition "$TASKDEF" \
     --launch-type FARGATE --network-configuration "$NETWORK" --started-by cna-reencrypt \
     --overrides '{"containerOverrides":[{"name":"cna-web","command":["node","credential-tools/scripts/reencrypt-credentials.mjs"]}]}' \
     --query 'tasks[0].taskArn' --output text)
   aws ecs wait tasks-stopped --cluster "$CLUSTER" --tasks "$TASK"
   aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$TASK" \
     --query "tasks[0].containers[?name=='cna-web'].exitCode" --output text
   ```

   The task runs in the app subnets with no public IP, like the service. Its counts are in the
   web log group. Exit `0` is clean, `1` means failures or conflicts (re-run), `2` means refused
   or aborted (fix the cause first).
6. **Re-encrypt:** the same command with
   `"command":["node","credential-tools/scripts/reencrypt-credentials.mjs","--apply"]`, repeated
   until it exits `0`.
7. **Prove it:** a later dry run must exit `0` and report `stale=0 failed=0`.
8. **Only then retire the old key.** Read the keyring version, from the `credential_keyring_version`
   output or as
   `aws secretsmanager list-secret-version-ids --secret-id <name> --query "Versions[?contains(VersionStages,'AWSCURRENT')].VersionId" --output text`
   for `<credential_encryption_key_secret_name>` and then
   `<credential_encryption_keys_previous_secret_name>`, joined by `+`. Set
   `gh variable set CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION --env ENV --body '<current>+<previous>'`,
   remove the old key from `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` (delete the secret once the
   list is empty) and run `210`. Keep the old key in the customer's recovery vault, not here, and
   delete the confirmation variable afterwards.

Re-run steps 5 to 7 if anything wrote with the old key in between (a replica that had not
drained, a restored backup).

**What the 1.0 control does not cover** (owner decisions on #181). The staging rule, the retire
confirmation and the dry-run evidence the operator records in steps 5 to 7 are the control:
nothing binds the staging to a recorded rollout or the clean dry run to a task execution, and
there are no two-stage detach markers; those wait for a live rehearsal in dev. The image floor
is the Core #165 row that #229 adds to `scripts/ci/check_rollback_schema_floor.py`; until #229
merges, only the older migration floor is enforced, so do not stage previous keys on an image
older than the Core #165 reader (`9aab3d5`). Once merged, every `210` and `220` deploy enforces
it. A key changed in Secrets Manager outside Terraform is not drift that
`350`/`360` report: a new `AWSCURRENT` version leaves the version Terraform tracks in place
(hashicorp/terraform-provider-aws#35042), so rotate only through the GitHub secrets and `210`.

#### BYO key encryption keyring

AWS #231 (Core saulpatino-cbts/Work-Cloud_Network_Core#346, implemented in
saulpatino-cbts/Work-Cloud_Network_Core#357). In `byo-api` mode the BYO AI API keys entered on
the AI Engine page are encrypted under a keyring of their own, `CNA_BYO_KEY_ENCRYPTION_KEY` plus
the optional decrypt-only `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` (same format as the credential
list: comma-separated canonical Base64 32-byte keys, unique, never the current key). Terraform
generates the current key (`random_bytes`, AWS R-008) unless the optional GitHub environment
secret `CNA_BYO_KEY_ENCRYPTION_KEY` overrides it; the previous list reaches Terraform only from
the GitHub environment secret `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS`. Both live in Secrets
Manager under the platform KMS key and are injected as container secrets into **both** web and
api, and only in `byo-api`. Both secrets exist in every AI mode, so moving an environment from
`byo-api` to `saas` and back never deletes the BYO key. The web execution role may read them in
every mode (the two gates below run on it); the api roles only in `byo-api`. The api never holds the cloud
credential keyring, so a compromised api cannot decrypt stored cloud credentials.

**The two rings must be disjoint.** `210`'s override check, the workload variable validation and
`modules/runtime` refuse a BYO key or previous key that is also the credential key or in the
credential previous list; none of them prints a key. `enable_byo_api` (#217, `CNA_ENABLE_BYO_API`)
stays `false` by default and `byo-api` requires it; in `saas` no container receives the BYO
keyring, but a BYO key change is still checked (below).

**Two automatic gates, in every AI mode.** The apply runs two one-off ECS tasks on the web image
(the web execution role, no task role) through `scripts/ci/run_ecs_keyring_check.sh`, and either
one failing fails the `210` apply with both services still on their previous task definitions.
They run in `saas` too (owner decision on
[#231](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/231#issuecomment-8115288072)):
the BYO secrets exist in every mode and a `saas` environment can still hold BYO rows from an
earlier `byo-api` period, so a BYO key change made while in `saas` must never go unchecked:

- **`--check-keyrings`** (`<prefix>-keyring-check`, both keyrings, no database): after the
  secrets and task definitions exist and **before** the schema migration. Any exit other than `0`
  (the image exits `2` when a ring is malformed or the rings overlap) fails. Log stream prefix
  `keyring-check/`.
- **BYO readiness** (`<prefix>-byo-readiness`, `DATABASE_URL` and the BYO keyring only, never the
  cloud keyring): after the migration and **before** either service rolls, it runs
  `reencrypt-credentials.mjs --byo` as a dry run, which reads and writes nothing but exits `1`
  when a stored BYO value cannot be decrypted with the BYO ring alone. On an existing environment
  whose BYO keys are still under the cloud key it therefore fails until the quiesced cutover
  below has run; a new environment with no stored BYO key passes. Log stream prefix
  `byo-readiness/`.

In `byo-api` both run again on every fresh `210` run, image change, registry credential change
or keyring version change. In `saas` they run only when a keyring version changes, and once when
the gates are first created; that first `saas` run fails if the web image predates Core #357
(it has no `--check-keyrings`) or if stored BYO rows are still under the cloud key. The cutover
below cannot run in `saas`: the `saas` web task definition carries no BYO ring, so `run_web` has
no current BYO key, and this appliance ships no every-mode maintenance task with `DATABASE_URL`
and both rings. `210` therefore keeps BYO credentials from reaching `saas` at all: it refuses
a `byo-api` → `saas` release until `CNA_BYO_EXIT_CONFIRMED` records that they were removed
(AWS #243, see **Leaving `byo-api`** below). An environment that reached `saas` with BYO rows
before that guard is still a board issue and a human decision (for example, a deliberate
return to `byo-api` to run the cutover). Every task definition pins each keyring secret to the Secrets Manager
**version** the gate checked (`arn:::version_id`), so a scale-out or task replacement never loads
an unchecked key. `byo-api` also requires the api and web images from the **same Core build**
(a plan-time precondition), because only an api built with Core #357 reads the BYO ring; and
with `VENDOR_ECR_REPOSITORY` set, the vendor repository policy must authorize the api's
execution role (`<prefix>-ecs-api-execution`) as well as the web one, since the api now
resolves its own secrets.

To run the keyring check by hand, for example before staging a proposed BYO key, use the gate's
task definition (it has no database access and needs none):

```bash
CLUSTER=<ecs_cluster_name>; SERVICE=<web_service_name>
NETWORK=$(aws ecs describe-services --cluster "$CLUSTER" --services "$SERVICE" \
  --query 'services[0].networkConfiguration' --output json)
TASK=$(aws ecs run-task --cluster "$CLUSTER" --task-definition <prefix>-keyring-check \
  --launch-type FARGATE --network-configuration "$NETWORK" --started-by cna-keyring-check \
  --query 'tasks[0].taskArn' --output text)
aws ecs wait tasks-stopped --cluster "$CLUSTER" --tasks "$TASK"
aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$TASK" \
  --query "tasks[0].containers[0].exitCode" --output text   # expect 0
```

**Running a keyring command on the web task definition.** The cutover and `--verify` use the
**latest registered** web task definition (family `<web_service_name>`), which a refused `210`
leaves registered but not yet deployed; it carries `DATABASE_URL` and both rings, pinned to the
secret versions that `210` last applied. `run_web` resolves it on **every** call, so after a
further `210` (a rotation step, say) it uses the new revision and its keys, never a stale one:

```bash
run_web() {  # $1 = JSON command array; prints the container's exit code
  local task taskdef
  taskdef=$(aws ecs describe-task-definition --task-definition "$SERVICE" \
    --query 'taskDefinition.taskDefinitionArn' --output text)
  task=$(aws ecs run-task --cluster "$CLUSTER" --task-definition "$taskdef" \
    --launch-type FARGATE --network-configuration "$NETWORK" --started-by cna-byo-cutover \
    --overrides "{\"containerOverrides\":[{\"name\":\"cna-web\",\"command\":$1}]}" \
    --query 'tasks[0].taskArn' --output text)
  aws ecs wait tasks-stopped --cluster "$CLUSTER" --tasks "$task"
  aws ecs describe-tasks --cluster "$CLUSTER" --tasks "$task" \
    --query "tasks[0].containers[?name=='cna-web'].exitCode" --output text
}
TOOL='"node","credential-tools/scripts/reencrypt-credentials.mjs"'
```

**`--verify` (BYO ring only)** removes the cloud ring from the process, so only the BYO ring can
decrypt (the web image is Alpine, so `env -u` is available):

```bash
run_web "[\"env\",\"-u\",\"CREDENTIAL_ENCRYPTION_KEY\",\"-u\",\"CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS\",$TOOL,\"--verify\"]"   # expect 0
```

Exit `0` means every BYO value decrypts with the BYO ring and none is stale; `1` means stale or
unreadable rows (counts only, in the web log group).

**Cutover of an existing `byo-api` environment** (BYO keys stored before this change are under
the cloud key). The first `byo-api` `210` with images carrying Core #357 registers the new task
definitions, passes `--check-keyrings` and the migration, and is then refused by the BYO
readiness gate: neither service has rolled, so the old images keep serving. If no BYO key is
stored yet, the gate passes instead, but the old web image keeps serving until it is replaced and
could store a new BYO key under the cloud key in that window. So for the **first** upgrade of an
existing `byo-api` environment to Core #357, quiesce first whatever the gate would say: do steps
1–3 below, then run `210`; if the readiness gate refuses, continue with step 4; otherwise, once both
services have rolled, run step 5 and resume scaling as in step 6. Owner steps, per environment, with the variables above
set:

1. **Stop anything that could start a task.** Run no other workflow against the environment.
   With autoscaling enabled, suspend it on both services:
   `aws application-autoscaling register-scalable-target --service-namespace ecs --scalable-dimension ecs:service:DesiredCount --resource-id service/$CLUSTER/<service> --suspended-state DynamicScalingInSuspended=true,DynamicScalingOutSuspended=true,ScheduledScalingSuspended=true`
   for `<web_service_name>` and `<api_service_name>`.
2. **Drain readers and writers.** First record every task of both services:
   `aws ecs list-tasks --cluster "$CLUSTER" --service-name <service> --desired-status RUNNING` and the
   same with `--desired-status STOPPED` (a task asked to stop that is still `STOPPING` is listed
   only there). Then `aws ecs update-service --cluster "$CLUSTER" --service <service> --desired-count 0`
   for both services, and repeat both `list-tasks` calls plus `aws ecs describe-tasks` on every
   ARN recorded or listed until the `RUNNING` lists are empty and every task reports
   `lastStatus` `STOPPED` (a `STOPPING` task can still write), as `scripts/ci/run_ecs_migrator.sh`
   checks before a migration.
3. **Protected recovery point.**
   `aws rds create-db-snapshot --db-instance-identifier <db instance> --db-snapshot-identifier <prefix>-byo-cutover-<date>`,
   then `aws rds wait db-snapshot-available` on it.
4. **One quiesced migration job**, each step to exit `0` before the next, one task at a time:
   `run_web "[$TOOL,\"--check-keyrings\"]"`, then `run_web "[$TOOL,\"--migrate-byo\"]"` (dry run),
   then `run_web "[$TOOL,\"--migrate-byo\",\"--apply\",\"--quiesced\"]"`. Stop on any refusal,
   conflict or decryption failure.
5. **BYO-only `--verify`** as above; it must exit `0`.
6. **Resume.** Run a fresh `210` (same images): the BYO readiness gate passes and both services
   roll to the new task definitions. Then resume scaling with the same
   `register-scalable-target` command and every `--suspended-state` value `false` (the `210`
   apply has already restored the desired counts its plan manages), and check health.

**Leaving `byo-api`.** A `byo-api` → `saas` release is itself a board issue and a human decision,
and `210` refuses it before the platform apply (AWS #243, #245) whenever any of these says
`byo-api` and the run asks for `saas`, unless the variable `CNA_BYO_EXIT_CONFIRMED` is exactly
`true`:

- **the live services, first**: the `CNA_AI_MODE` of the task definition behind every web and
  api ECS deployment that still has running or pending tasks, and behind every web and api task
  that is not yet `STOPPED` (draining ones included). A task definition that names no mode
  counts as not `saas`, and one that supplies `CNA_AI_MODE` through `secrets` (a `valueFrom`
  reference) fails the run, because the mode it runs cannot be read. A read that finds one of
  the two services and not the other also fails the run: no live evidence means a greenfield only
  when both are absent (an `INACTIVE`, deleted, service counts as absent, but its stopping tasks
  are still read). If a failed first apply left only one service, and the environment holds no
  data to keep, fix the original failure and reset it with `330-teardown`. Teardown may seed a
  precautionary BYO marker for the split read: if it does, set `CNA_BYO_EXIT_CONFIRMED=true`
  for the one-time `210` recovery, then remove the variable after the successful release and marker
  clearance. An environment with data needs an owner-approved recovery plan;
- **the lasting BYO marker**, the SSM parameter `/<name prefix>/byo-api-active`, for when ECS has
  no tasks. Terraform does not manage it, so no apply or destroy removes it. The guard step writes
  it on every `byo-api` run **before** any apply, so a failed `byo-api` apply still leaves it, and
  on every `saas` run that finds `byo-api` in any source, before it decides;
- the workload state's `ai_mode` output and the release catalog's `latest.json`. A state counts
  as greenfield only when it has no resources **and** no `ai_mode` output; an output that is
  present must be `saas` or `byo-api`, and anything else (`unknown`, `null`, `""`) fails the run
  (AWS #248).

Any ECS or SSM read error other than a missing cluster, service or parameter fails the run,
confirmed or not. The deploy role reads and writes only that one parameter (`ByoApiMarker` in
both deploy-policy copies, and the `ByoApiMarkerCeiling` statement of the bootstrap boundary,
scoped to the same parameter), so
an environment bootstrapped before AWS #245 must **re-run the bootstrap** before its next `210`,
passing every option its first run used (`-VendorHostedDiscovery`, `-Route53ZoneId`, …), because
the script rewrites the inline policy and the boundary; run it again with
`-RemoveBootstrapPolicy` only after that `210` has applied the identity root, as in the bootstrap
section below. Until then the guard fails with `AccessDenied` and says so. Empty or `false`
refuses; any other value (`True`, `yes`, `1`) fails every `210` run. `230` replays the recorded
mode, so it never asks for the exit. The `apply` job runs the same check again after its own
approval, with no condition, ahead of every step that changes the live environment: on AWS the
database migration is the one-off migrator task that the workload apply itself runs, so no
change precedes the recheck (AWS #248). To revoke a confirmation during prod's approval
wait, set the environment variable to `false` (`gh variable set CNA_BYO_EXIT_CONFIRMED --env
GH_ENV --body false`): deleting it would expose a repository-scoped `true`, if one exists, and
the recheck would still allow the exit. The recheck then stops the workload apply only: the
platform has already been applied with `saas` inputs, which removes the BYO provider hosts from
the DNS Firewall allowlist, so the `byo-api` workload loses provider access until you either
finish the exit or rerun `210` in `byo-api` to restore the egress. To leave:

`GH_ENV` below is the GitHub environment `210`'s `apply_platform` job runs in: `dev` for a dev
release and **`hub`** for prod (never `prod`; a variable set on `prod` is invisible to the guard
and the exit stays refused).

1. **Show every provider.** Core's AI Engine page lists only the providers in
   `CNA_BYO_AI_PROVIDERS`, so a key saved for a provider since removed from it is hidden. If the
   allowlist ever named a provider it no longer names, put every such provider back in the
   `CNA_BYO_AI_PROVIDERS` variable of the `GH_ENV` GitHub environment (the one `210` reads).
   Then run `210` with `ai_mode: byo-api` (same images), so the AI Engine page shows the stored
   credentials before step 3 removes them (AWS #248). Expected evidence: the run succeeds and the
   page shows every provider the environment ever allowed.
2. **Freeze BYO credential saves.** Tell every admin of the environment that no BYO credential
   may be saved from step 3 until the `saas` release in step 5 has finished and the old web tasks
   are gone, including prod's wait for the `apply` approval. A key saved inside that window makes
   the confirmation stale and is stranded. Expected evidence: the freeze is recorded on the board
   issue for the exit.
3. While the environment is still in `byo-api`, an admin removes every stored BYO AI credential
   on **Admin → AI Engine** (or the owner records on the board issue that losing them is
   accepted). Expected evidence: the AI Engine page, with every provider shown, lists no BYO
   credential.
4. `gh variable set CNA_BYO_EXIT_CONFIRMED --env GH_ENV --body true`. Prefer the environment
   variable; a repository variable (`gh variable set CNA_BYO_EXIT_CONFIRMED --body true`) also
   satisfies the guard but confirms the exit for **every** environment.
5. Run `210` with `ai_mode: saas`. Expected evidence: the step *Refuse leaving byo-api before
   the BYO credentials are confirmed removed* logs `ai_mode changes byo-api -> saas`; the
   `verify` step *Wait until no web or api task runs byo-api* waits (up to eight minutes, before
   the release is recorded in the catalog) until every web and api deployment and every task not
   yet `STOPPED` runs a `saas` task definition; and the job's last step, *Clear the BYO marker
   once no web or api task runs byo-api*, reads live ECS once more and deletes the marker. If a
   `byo-api` task is still live at the deadline, the drain step fails the run before the catalog
   records it, and the marker stays: stop or wait out that task, then rerun `210` in `saas` with
   the confirmation still `true`. Both steps derive the cluster and service names from
   `AWS_REGION_SHORT`; after the apply, a missing cluster or web or api service means those names
   are wrong, so they fail closed rather than reading an empty cluster as drained. The clear step is the post-drain check; to
   confirm it by hand before lifting the freeze, compare
   `aws ecs describe-services --cluster "$CLUSTER" --services <web_service_name> --query 'services[0].[taskDefinition,length(deployments)]'`
   (expect one deployment) with the `taskDefinitionArn` and `lastStatus` of every ARN from
   `aws ecs list-tasks --cluster "$CLUSTER" --service-name <web_service_name> --desired-status RUNNING`
   **and** `--desired-status STOPPED` (a task asked to stop can still serve while `STOPPING`),
   passed to `aws ecs describe-tasks`, and the same for the api service. Then lift the freeze.
6. Delete the confirmation at the scope you set it, once the release has succeeded and the
   marker is gone (`aws ssm get-parameter --name /<name prefix>/byo-api-active` returns
   `ParameterNotFound`):
   `gh variable delete CNA_BYO_EXIT_CONFIRMED --env GH_ENV`, or for a repository variable
   `gh variable delete CNA_BYO_EXIT_CONFIRMED`. A leftover `true` makes every later `210` log a
   warning and would approve a later exit unasked. Expected evidence:
   `gh variable list --env GH_ENV` and `gh variable list` no longer show it.

**Teardown keeps the marker.** `330` first seeds the marker when the workload state, the
catalog or live ECS still says `byo-api` or cannot be read (an environment whose `byo-api` release predates the
marker gets one; a failure there is only a warning), reports it after the workload destroy, and
does not delete it: a final RDS snapshot (`db_skip_final_snapshot` false) can still hold BYO credentials,
and a database restored from it would bring them back. The next `saas` `210` for that environment
therefore needs `CNA_BYO_EXIT_CONFIRMED=true` once, and its clear step removes the marker. If no
snapshot is kept and that is recorded on the board issue,
`aws ssm delete-parameter --name /<name prefix>/byo-api-active` removes it at once.
When the deployed prefix cannot be established from workload state, teardown stops before clearing
the state. For recovery, the owner should:

1. In the initialized workload root, run `umask 077; terraform state pull > workload-state.json`.
   State contains secrets: keep the file in a restricted location and never attach it to issues or logs.
2. Inspect that state, the remaining ECS names, and the versions of `<environment>/workload.tfstate`
   listed by `aws s3api list-object-versions --bucket "$TFSTATE_BUCKET" --prefix "<environment>/workload.tfstate"`
   to establish the deployed prefix and whether BYO credentials may remain.
3. If evidence is incomplete or conflicting, agree an owner-approved recovery plan before restoring
   state or rerunning teardown. Delete the local state file securely after the investigation.

If the deployed prefix differs from the current `AWS_REGION_SHORT` deploy prefix, teardown preserves
BYO evidence at the latter as needed and stops if a required marker write fails.

**Recreate the marker before any snapshot restore.** Once a confirmed `saas` release has cleared
the marker, a retained RDS snapshot (a final snapshot or a manual one) taken while the
environment was in `byo-api` can still hold BYO credentials, and live ECS, state and catalog all
say `saas`. Before restoring or importing such a snapshot, run
`aws ssm put-parameter --name /<name prefix>/byo-api-active --type String --value byo-api --overwrite`;
the next `saas` `210` then refuses until the restored credentials are removed and
`CNA_BYO_EXIT_CONFIRMED=true` is set again.

The `saas` apply removes the BYO secrets from both containers and revokes the **api** roles' read grant on them in
the same apply that rolls the services to revisions that no longer name them; the web execution
role keeps read access in every mode, because the gates run on it. If that apply fails part-way,
an old `byo-api` api task that ECS replaces cannot fetch its BYO key and stays down (an old web
task can still start): finish with a fresh `210` in the new mode rather than restoring the old
one.

**Do not roll back the images alone after the migration.** An older image reads BYO keys under
the cloud key and cannot read the migrated rows. Recover only by restoring the step 3 snapshot
together with the matching images, or roll forward.

**Rotation.** Like the [credential rotation](#credential-encryption-key-rotation), but for both
tiers: stage the new key in `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS`, run `210` and wait for web
and api to be stable; make it `CNA_BYO_KEY_ENCRYPTION_KEY` with the old key in the previous list,
run `210`; re-encrypt with `run_web "[$TOOL,\"--byo\",\"--apply\"]"` until a `--byo` dry run is
clean; and remove the old key only after a BYO-only `--verify` exits `0`. The BYO key's
Secrets Manager version follows Terraform's value, so setting, changing or unsetting
`CNA_BYO_KEY_ENCRYPTION_KEY` is a rotation; `refuse_credential_keyring_plan.py` does not guard
the BYO ring, so a change without the outgoing key in the previous list makes stored BYO keys
unreadable until they are entered again. Use GitHub environment secrets (`dev` or `hub`), never
repository-level ones.

#### Egress DNS allowlist (AWS R-006)

Each platform root (`environments/{dev,prod}/platform/dns_firewall.tf`, identical in both)
attaches a Route 53 Resolver DNS Firewall rule group to the VPC: an ALLOW rule for an allowlist,
then a catch-all `*` rule. Every lookup is written to the CloudWatch log group
`/vpc/resolver-query-logs/<name prefix>`, kept for `flow_log_retention_days`. That group is
encrypted with the CloudWatch Logs service key, not a customer managed key, and every query the
tasks make is ingested at the CloudWatch Logs rate, so a chatty task shows up on the bill as log
ingestion rather than as DNS Firewall queries
([CloudWatch pricing](https://aws.amazon.com/cloudwatch/pricing/),
[query logging](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-query-logs.html)).
DNS Firewall was
chosen over AWS Network Firewall because it needs no routing change and is billed per query and
per domain rather than per endpoint-hour, which is proportionate for a non-production clone
([Route 53 pricing](https://aws.amazon.com/route53/pricing/),
[Network Firewall pricing](https://aws.amazon.com/network-firewall/pricing/)).

`dns_firewall_mode` in each platform root's `variables.tf` sets the behaviour:

| Mode | Catch-all rule | If the firewall is unreachable | Use |
|---|---|---|---|
| `alert` (default) | ALERT: resolves and logs | fails open | first deployments, to see what the tasks really resolve |
| `block` | BLOCK, answers NXDOMAIN | fails closed | after the alert logs show nothing legitimate outside the list |
| `off` | no firewall, no query log | n/a | only with a recorded reason |

AWS recommends testing new rules with ALERT before blocking
([rule actions](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-rule-actions.html),
[fail-open setting](https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/resolver-dns-firewall-vpc-configuration.html)).
The allowlist was derived from this repository and the core: AWS service APIs
(`amazonaws.com`), Docker Hub (`docker.io` plus the three exact layer-blob hosts Docker documents:
`production.cloudfront.docker.com`, `production.cloudflare.docker.com` and the
`docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com` bucket used for
Personal and anonymous pulls,
[Docker allowlist](https://docs.docker.com/desktop/setup/allow-list/), read 2026-12-21; no
`*.cloudfront.net` or `*.r2.cloudflarestorage.com` wildcard), `public.ecr.aws`, Entra ID and Azure
discovery hosts and VPC-private `*.internal` names. The BYO hosts are **not** in that list
(AWS #217): only when `CNA_ENABLE_BYO_API` is `true` and the deployment is `byo-api` does each
configured `CNA_BYO_AI_PROVIDERS` entry add its endpoint (`api.anthropic.com` for `anthropic`,
`api.openai.com` for `openai`), together with `learn.microsoft.com` for the core's Microsoft Learn
citations (Core #305), and that combination is refused unless `dns_firewall_mode` is `block`. In
`saas` none of the three is allowed, and `dns_firewall_additional_domains` refuses any entry that
names one of them or wildcard-covers it (`*.openai.com`, `*.microsoft.com`), so that list cannot
re-open BYO egress around the gate. Switching providers removes the old host in the platform apply,
before the workload update (and, in prod, its separate approval) rolls the containers, so stage the
switch: first deploy with both providers in `CNA_BYO_AI_PROVIDERS`, then deploy again with only the
new one. The platform roots' `tests/byo_egress.tftest.hcl` proves
each case, and `300` runs it. To review what alert mode saw, run this in
CloudWatch Logs Insights against the query log group:

```
fields query_name, firewall_rule_action
| filter firewall_rule_action = "ALERT"
| stats count() by query_name
| sort count() desc
```

Before switching to `block`, confirm from these alert-mode logs which host ECR Public redirects
image-layer downloads to (the X-Ray daemon image is pulled from `public.ecr.aws`, and AWS does not
document the layer host), and check that a new Docker blob host has not appeared: either one
missing from the list fails the next task start in block mode. Add each legitimate host (customer
MCP servers, an alternative registry CDN) to
`dns_firewall_additional_domains` in **both** platform roots (exact hosts or a wildcard under a
domain you control, never a public-suffix wildcard such as `*.co.uk`, which the validation does not
catch and which allows every domain registered under it), then change `dns_firewall_mode` to
`block` in both by a reviewed change; the workflows do not take either as an input, so dev, prod
and the drift checks always agree with the code. Residual risk: a task can still connect to a raw
IP address, use another resolver, or tunnel DNS over HTTPS; the security groups, not this rule
group, are the network boundary. The allowlist also carries `*.amazonaws.com`, so a task can
resolve any account's S3 bucket and every AWS endpoint: the firewall does not stop exfiltration to an
attacker-owned bucket. The complementary control is a policy on the S3 gateway endpoint that each
platform root already creates when `enable_vpc_endpoints` is true: today it carries no policy, so it
allows every bucket. A policy limited to this account's buckets (for example with
`aws:ResourceAccount`) must still allow the AWS-owned bucket ECR serves image layers from, so it is a
follow-up with its own live test, not part of this change
([gateway endpoint policies](https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html#vpc-endpoints-policies-s3)).

The deploy role may create DNS Firewall, Resolver query-log and ACM resources anywhere in the
account, but two Deny statements keep it to its own. It may only delete, disassociate, untag, or
change the rules, domains and associations of resources tagged `Project` with this deployment's
`project_name`; an untagged resource is refused too. It may not tag a resource that already carries a
different `Project` value. Tagging a resource with no `Project` tag stays allowed, because every
create call also authorizes the tagging action on the new, still untagged resource. That is the
residual risk: the role can tag an untagged resource it did not create and then act on it. The
bootstrap script carries both statements in its inline policy, so re-run it on an existing
environment. Because the Deny keys on the tag value, `project_name` cannot change while the stack
exists: the Deny would refuse the re-tag itself, because each resolver and ACM resource still
carries the old value, and so every later update or delete of them. The
script's `-ProjectName` default, every root's `project_name` default and the `Project=cna` filter
in `330` agree, and `test_dns_firewall_egress.py` checks it.

#### Egress posture compared with the Azure appliance (AWS #177)

Azure #138 made the Azure appliance choose between Azure Firewall Standard and Premium. AWS has
no equivalent tier decision here, so nothing in this repository mirrors that choice. The AWS
egress boundary is the security groups (the database group has no egress at all, the ALB
reaches only the app group, and only the ECS task group has outbound access, through the NAT
gateway), narrowed by name by the DNS Firewall allowlist above (`alert` until the owner switches
to `block`). The nearest AWS service to Azure Firewall, AWS Network Firewall, is not sold in
Standard and Premium tiers: it has one firewall endpoint price, with TLS inspection (Advanced
Inspection) and active threat defense billed as add-ons
([Network Firewall pricing](https://aws.amazon.com/network-firewall/pricing/), read 2026-12-26),
and it is not deployed here for the reasons given above. #177 changed none of these controls:
the processing-scope work adds a variable, an output and a narrower IAM document, and no
security group, route or DNS Firewall resource. No AWS environment has been deployed yet (no
account exists, #54), so there is no installation to replace or migrate.

### First deploy of an environment

This is the whole path from a fresh clone to a verified first `dev` deploy, in order. Every step
names its exact command; replace each `<placeholder>` with a value you own. Nothing in this
repository supplies a default account, Region, domain or credential. Board issues AWS R-001
([#54](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/54)), R-002
([#55](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/55)), R-003
([#56](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/56)), T-105
([#48](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/48)), T-106
([#49](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/49)) and T-108
([#50](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/50)) track the
live run of these steps, and the owner runbook
([#222](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/222)) sequences
it. The workload roots carry no `removed` blocks: the three that forgot retired resources were
deleted under [#49](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/49) before any environment had been applied. A clone that applied an older revision
gets a first plan that `refuse_destructive_plan.py` refuses (it would delete a protected log group
or bucket); re-add the matching block from git history for one apply, then drop it.

**Inputs you must have before step 1.** Values go where the table says, never into a file, a
workflow input or a `-var`.

| Input | Where it goes | Notes |
|---|---|---|
| `<owner>/<deployment-repo>` | `-Repo` | This repository, as cloned into your organization |
| Dev and prod AWS account IDs | `-DevAccountId`, `-ProdAccountId` | 12 digits each; they must differ |
| AWS Region and its short code | `-Region`, `-RegionShort` | e.g. a Region code and 2-8 lowercase letters/digits; the same for both environments unless you deliberately split them |
| An AWS CLI profile per account | `-AwsProfile` | An administrator of that account, for the bootstrap only |
| `CORE_OWNER`, `CORE_REPO`, `IMAGE_SIGNING_IDENTITY`, `DOCKERHUB_NAMESPACE` | Repository variables | From the core owner |
| `GH_APP_ID`, `GH_APP_PRIVATE_KEY` | Repository secrets | GitHub App installed on the core and this repository |
| `DOCKERHUB_TOKEN` | `dev` and `hub` environment secrets | Read-only pull token for the private `cna` images |
| `CNA_ENTRA_TENANT_ID`, `CNA_ENTRA_CLIENT_ID` | `dev` and `hub` environment variables | The Entra application's tenant and client IDs |
| `CNA_ENTRA_CLIENT_SECRET` | `dev` and `hub` environment secrets | Issued by Entra |
| `CNA_ALB_CERTIFICATE_ARN` | `dev` and `hub` environment variables | An `ISSUED` ACM certificate in that account and Region; you own its domain and DNS |
| `CNA_ALB_ORIGIN_DOMAIN_NAME` | `dev` and `hub` environment variables | The origin hostname, e.g. `origin-dev.<your-domain>`; the ALB certificate must cover it. You create its DNS record in step 8 |
| `CNA_BEDROCK_MODEL_ID` | `dev` and `hub` environment variables | `ai_mode: saas` only (see step 7) |
| `CNA_CUSTOM_DOMAIN_NAME`, `CNA_CLOUDFRONT_CERTIFICATE_ARN` | Environment variables, optional, together | Certificate in `us-east-1`; DNS is yours |
| `CNA_ROUTE53_ZONE_ID` | Environment variable, optional, replaces `CNA_CLOUDFRONT_CERTIFICATE_ARN` | Hosted zone for `CNA_CUSTOM_DOMAIN_NAME` in the target account; re-run the bootstrap script with `-Route53ZoneId` first |
| `CNA_ALARM_NOTIFICATION_EMAIL` | Environment variable, optional | Confirm the subscription email AWS sends |

You do **not** supply the database master password, `CNA_NEXTAUTH_SECRET` or
`CNA_CREDENTIAL_ENCRYPTION_KEY`: Terraform generates them (see
[Where runtime secrets live](#where-runtime-secrets-live)). `AWS_DEPLOY_ROLE_ARN`, the account,
Region and backend variables are written by the initializer in step 3.

1. **Create the GitHub environments and enter the hand inputs.** As a repository administrator:

   ```powershell
   gh api -X PUT repos/<owner>/<deployment-repo>/environments/dev
   gh api -X PUT repos/<owner>/<deployment-repo>/environments/hub
   ```

   Then in **Settings → Environments → hub** add required reviewers and restrict deployment
   branches to `main`. Enter each secret with `gh secret set <NAME> -R <owner>/<deployment-repo>`
   (add `--env dev` or `--env hub` for environment secrets). `gh` prompts for the value, so it
   never appears on a command line or in shell history. Enter each variable with
   `gh variable set <NAME> -R <owner>/<deployment-repo> [--env dev|hub] --body "<value>"`.
2. **Run the read-only preflight, once per account.** It makes no AWS or GitHub writes, lists
   every missing or wrong input, and exits non-zero until all of them are fixed:

   ```powershell
   .\scripts\Test-CnaAwsClonePreflight.ps1 -Repo "<owner>/<deployment-repo>" -Environment dev `
     -DevAccountId "<dev-account-id>" -ProdAccountId "<prod-account-id>" `
     -Region "<aws-region>" -RegionShort "<region-short>" -AwsProfile "<dev-profile>"
   .\scripts\Test-CnaAwsClonePreflight.ps1 -Repo "<owner>/<deployment-repo>" -Environment prod `
     -DevAccountId "<dev-account-id>" -ProdAccountId "<prod-account-id>" `
     -Region "<aws-region>" -RegionShort "<region-short>" -AwsProfile "<prod-profile>"
   ```

   It checks PowerShell 7, AWS CLI v2, `gh`, and Terraform at exactly the version pinned in
   `.github/actions/setup-terraform/action.yml`; that the profile's account is the expected one
   and the accounts differ; that the Region is enabled for the account; that the ALB certificate
   is `ISSUED`; that you are a repository administrator; that `dev` and `hub` exist and `hub` has
   required reviewers; and that every secret and variable in the table is present (by name; it
   never reads a value). Pass `-AiMode byo-api` to skip the Bedrock model check. Do not pass
   `-ProjectName`: only the default `cna` is supported, because `210` does not pass
   `project_name` to Terraform. `-SkipGitHub` also skips the certificate check, because the
   certificate ARN is read from the GitHub variable. When it passes it prints the two bootstrap
   commands for step 3, with each environment's lock-table name already computed.
3. **Bootstrap dev, then prod.** Run the two commands the preflight printed, dev first, each with
   that account's profile. Add `-WhatIf` first to review. In outline:

   ```powershell
   .\scripts\Initialize-CnaAwsGitHubSecrets.ps1 -Repo "<owner>/<deployment-repo>" -Environment dev `
     -ExpectedAccountId "<dev-account-id>" -OtherEnvironmentAccountId "<prod-account-id>" `
     -OtherEnvironmentLockTable "<prod-lock-table-from-preflight>" `
     -Region "<aws-region>" -RegionShort "<region-short>" -AwsProfile "<dev-profile>"
   ```

   Each run creates that account's OIDC provider, the environment-scoped deploy role with its
   permissions boundary, a versioned SSE-KMS state bucket and a DynamoDB lock table, and writes
   `AWS_DEPLOY_ROLE_ARN` and the target/backend variables to `dev` or `hub`. Every workflow,
   including `000`, assumes that role, which does not exist on a cold account; without this step
   `000` fails on "could not assume role". A re-run that would point `dev` or `hub` at a
   different state bucket or lock table than the one already recorded there stops before
   creating anything, because that backend starts empty (AWS #52); keep the recorded names, or
   move the state first and pass `-ReplaceTfstateBackend`.
4. **`000 · Bootstrap Backend`** — an idempotent confirm-and-converge pass over the backend the
   script made. Use the bucket and table the initializer printed:

   ```powershell
   gh workflow run 000-bootstrap-backend.yml -R <owner>/<deployment-repo> -f environment=dev `
     -f region=<aws-region> -f region_short=<region-short> `
     -f tfstate_bucket=<dev-state-bucket> -f tfstate_lock_table=<dev-lock-table>
   ```

   Repeat with `environment=prod` and prod's bucket and table; it runs under `hub` and waits for
   its reviewers.
5. **`100 · Validate Prerequisites`** — the in-GitHub, read-only counterpart of step 2, run with
   the deploy role: `gh workflow run 100-validate-prereqs.yml -R <owner>/<deployment-repo>`. It
   fails closed, naming every missing secret or variable and any deploy-role permission the
   plan needs. Fix what it reports before going on.
6. **Pick the images.** The three image inputs (`api_image`, `web_image`, `migrator_image`) are
   pinned references — `docker.io/<ns>/cna:<role>-sha-<7>@sha256:<digest>` — from the core's
   `.deployment-catalog/latest-build.json` (`images.<role>` + `digests.<role>`), from an
   `update-available` issue, or supplied by `230 · Image Update`. Floating tags (`*-latest`) and
   tag-only references are refused.
7. **`210 · Deploy` dev** — one run applies the platform root, then the workload root:

   ```powershell
   gh workflow run 210-deploy.yml -R <owner>/<deployment-repo> -f environment=dev `
     -f deploy_mode=release -f ai_mode=saas `
     -f api_image=<api-ref> -f web_image=<web-ref> -f migrator_image=<migrator-ref>
   ```

   Review the plan before the apply job runs. On the first workload plan, the `terraform plan`
   output in the job log counts the OIDC provider and the deploy role under "to import" (adopted
   from step 3), and the generated runtime secrets as creates. The value-free approval summary
   lists only resources that change, so an import with no other change does not appear there.
   `210` fails closed if the OIDC provider is missing or cannot be read. Choose **`ai_mode`**:
   - **`saas`** — also set the environment variable `CNA_BEDROCK_MODEL_ID` to a customer-selected
     Bedrock model ID that supports on-demand inference in the target Region, or to a
     system-defined inference profile (ARN or bare profile ID) if the model is profile-only. A
     foundation model keeps processing in the deployment Region and a geographic profile inside
     its geography; a `global.` profile is refused unless `bedrock_allow_global_inference` is
     true (see [Bedrock model access and the task role's grant](#bedrock-model-access-and-the-task-roles-grant)). Terraform creates an
     application inference profile from that source by default and passes its ARN to the app as
     `CNA_BEDROCK_MODEL_ID`. The source ARN is used only when profile creation is disabled. No
     model is assumed by this repository. Review current [model and inference-profile Region support](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-support.html)
     and [inference-profile invocation requirements](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-use.html)
     before configuring. First-use model access (Marketplace subscription, Anthropic First Time
     Use form) is still an owner step; see [Bedrock model access and the task role's grant](#bedrock-model-access-and-the-task-roles-grant).
   - **`byo-api`** — only after the owner confirms board issue AWS R-006 ([#59](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/59)) and the required non-empty
     `CNA_BYO_AI_PROVIDERS` allowlist includes `CNA_AI_ENGINE_DEFAULT`, `CNA_ENABLE_BYO_API` is
     `true` and `dns_firewall_mode` is `block` (AWS #217). **No cloud AI resources
     are provisioned.** After the deploy, an admin opens **AI Engine** in the app and enters keys
     only for the allowlisted Anthropic/OpenAI providers; the core stores them encrypted in the
     database. Existing AWS BYO deployments fail closed until the allowlist is configured and
     applied to both web and api. Outbound lookups are limited by the
     [egress DNS allowlist](#egress-dns-allowlist-aws-r-006), not by this setting. After the
     first `byo-api` deploy of `sha-8b990c2` or later, re-acknowledge data egress once on
     **Admin → AI Engine**.

   `prod` applies run under the `hub` environment and wait for its required reviewers.

   Before the plan, `210` verifies every image's cosign signature and SLSA provenance against
   `IMAGE_SIGNING_IDENTITY` (the core's `200-build-images` identity); `220` does the same for each
   image it rolls. The verifier accepts cosign's direct statement and DSSE-envelope output while
   enforcing the same image-digest and trusted-builder checks. An image the core did not build and
   sign is refused, whatever its tag says.
8. **Point the origin hostname at the ALB, then finish the sign-in wiring.** The apply job's
   *Report NextAuth redirect URI* step prints the origin record to create in your zone,
   `<CNA_ALB_ORIGIN_DOMAIN_NAME> -> <alb-dns-name>` (a CNAME, or a Route 53 alias A/AAAA record to
   the ALB). Create it as soon as it is printed; until it resolves CloudFront cannot reach the
   origin, and the first run's `verify` job fails on a persistent 502. Confirm with
   `Resolve-DnsName <CNA_ALB_ORIGIN_DOMAIN_NAME>` (or `dig +short`). The apply job also prints the NextAuth redirect URI,
   `https://<cloudfront-domain>/api/auth/callback/microsoft-entra-id`. Add it to the Entra
   application (the deploy identity has no Microsoft Graph rights, so this is yours), set
   `gh variable set CNA_NEXTAUTH_URL -R <owner>/<deployment-repo> --env dev --body "https://<cloudfront-domain>"`,
   and re-run step 7 with the same images so the tasks pick it up.
9. **Verify the deployment (T-108).** Confirm the `210` run's health and evidence checks passed
   and `.deployment-catalog/dev/latest.json` was updated, sign in through the CloudFront domain,
   and walk the parity matrix in board issue AWS T-108
   ([#50](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/50))
   capability by capability: compute, database, edge and WAF, identity and KMS, secrets, storage,
   AI, tracing, observability, private networking, autoscaling, networking. Record each result
   on that issue; a capability that does not hold is demoted there, not claimed. Also run the
   three Service Connect TLS checks under [Prerequisites and bootstrap](#prerequisites-and-bootstrap).
10. **Remove the bootstrap policy.** Once the first `210` apply has attached the
    Terraform-managed `<prefix>-deploy-write` policy, drop the wider inline bootstrap copy:

    ```powershell
    .\scripts\Initialize-CnaAwsGitHubSecrets.ps1 -Repo "<owner>/<deployment-repo>" -Environment dev `
      -ExpectedAccountId "<dev-account-id>" -Region "<aws-region>" `
      -RegionShort "<region-short>" -AwsProfile "<dev-profile>" -RemoveBootstrapPolicy
    ```

    It refuses to run before the managed policy is attached, so CI never loses write access.
    Repeat steps 7-10 for `prod` (`environment=prod`, `hub` approval, the prod profile).

On a cold apply, Terraform waits for the API ECS service to reach steady state before creating
the web ECS service that uses its Service Connect name. This reduces the startup race, but does
not prove live DNS propagation or first-request behavior; confirm the first deployment's web logs
and application health in the customer account. The web and API services always keep at least
one task; `210` rolls both to pick up updated secrets (waking either one to a single task if it was
scaled to zero by hand), then waits for service stability.

The container log groups (`/ecs/<name_prefix>/*`) are encrypted with the platform customer-managed
key, and the awslogs driver writes to them as the ECS **task execution role**. That role therefore
carries the CloudWatch Logs caller grant — `kms:Encrypt`, `kms:ReEncrypt*`, `kms:Decrypt`,
`kms:GenerateDataKey*` and `kms:Describe*` on the platform key ARN only, conditioned on
`kms:ViaService` = `logs.<region>.amazonaws.com` — as documented in
[Encrypt log data in CloudWatch Logs using AWS KMS](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html)
(retrieved 2026-12-21, re-checked 2026-12-26), board issue AWS ARCH-14
([#83](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/83)).
`scripts/ci/test_kms_key_policy.py` pins that shape offline. It has not been exercised against a
live account: **on the first deploy, confirm that a line from each container actually appears in
its `/ecs/<name_prefix>/…` log group** before calling the environment healthy. The grant does not
touch the deploy role; like that role's remaining breadth in AWS R-011
([#64](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/64)), it is IAM
least privilege that still needs account-backed verification, and it sits under the same
`<name_prefix>-deploy-boundary`, whose `ServiceCeiling` allows `kms:*`.

Flipping `ai_mode` on a live environment destroys or creates the cloud AI resources — record the
decision in a board issue first.

### Staying current

**`230 · Image Update`** runs when the core publishes images (`repository_dispatch`) and every six
hours as a safety net. It compares the core's build manifest with `.deployment-catalog/<env>/latest.json`:

- **dev** is redeployed automatically through `210` with the same `ai_mode` it already has
  (`AUTO_UPDATE_DEV` variable, default on).
- **prod** gets an issue labelled `update-available` with the exact image references and a link to
  the `210` dialog. A human runs it; the `hub` approval gate applies.

An environment that has never been deployed is never touched by `230`.

### Everything else

- **Database migration:** `210` verifies the exact web and migrator tags and
  digests were published together in the Core catalog. The approved workload plan
  runs the pinned migrator and waits for exit code `0` before changing either
  ECS service. If it fails, check the reported CloudWatch stream, confirm the task
  stopped, and start a fresh `210` run on current `main` after resolving the
  failure. Don't re-run an old Actions job: a fresh run binds a new migration
  attempt to a new plan. An image rollback does not undo schema changes.
  After the first release with the shared rate-limit migration, exercise one
  rate-limited action such as chat; HTTP health alone does not verify the limiter.
- **Migration drain gate (CORE #341):** the migrator also reconciles the local
  admin on every run (CORE #356), so before it starts, `run_ecs_migrator.sh`
  refuses while an older migrator or older web traffic is still around. No prior
  migrator task in the family may be `RUNNING`, `PENDING` or still stopping (a
  prior task is never killed: stop it yourself). The `<prefix>-web` ECS service
  must hold exactly one deployment whose `rolloutState` is `COMPLETED`, with no
  target `draining` in any web target group: the ones the service names, and
  any other group in the VPC named as a web target group of this environment
  (`<prefix>-web`, `<prefix>-tls`, `<prefix>-<hash>`), so the outgoing group of a
  `web_tls_mode` flip is covered too. Terraform runs the migrator
  before either service or the HTTPS listener rule changes, so the web serving
  then is the previous release; the gate refuses anything older still rolling
  or draining (an unfinished `210` or `220` rollout). The previous release keeps
  serving while the migrator runs (draining it would need downtime); that is
  safe here because AWS seeds no break-glass local admin, so no local-admin
  login can race the revocation. It polls read-only (`ecs:List*`,
  `ecs:Describe*`, `elasticloadbalancing:DescribeTargetGroups` and
  `DescribeTargetHealth`, all already in the deploy role) for
  `migration_drain_timeout_seconds` (a workload-root variable, default 600,
  0–1800 so the wait fits `210`'s 60-minute apply job; it never sleeps past it,
  and a clean answer that arrives after the deadline does not count), then
  fails with an `::error::` naming what is still running and never starts the
  migrator. A service with no target group or a target with no reported state
  is unreadable and refused at once. If a bad image leaves the web rollout
  stuck, every `210` (rollback included) stops here, and `220-fast-redeploy`
  cannot help: it refuses every web image (AWS #240). Settle
  the service in the AWS console or CLI instead — fix the cause and
  `aws ecs update-service --force-new-deployment`, or set `--task-definition` to
  a revision whose image passes the floor — then `aws ecs wait services-stable`
  and run a fresh `210`. A web service that does not exist yet
  passes. Since the core's rollback floor includes CORE #356 (see *Migration
  floor*), rollback to an older web/migrator pair is refused.
- **Rollback:** `210` with `deploy_mode: rollback`. With every `previous_*` reference empty,
  `scripts/ci/resolve_rollback_target.py` picks the newest approved, healthy, promotion-ready
  record in `.deployment-catalog/<env>/` older than the release that is running — the release
  deployed now is never a rollback target, or the rollback would change nothing — and the run
  fails if there is none. **It identifies the running release by the images `latest.json`
  carries, not by that file's own run id**: `210` copies its manifest to `latest.json` after a
  successful rollback too, so the pointer is often a `rollback` record whose run id is newer than
  every release in the catalog, and excluding by run id would then exclude nothing. If the
  pointer is absent, unreadable, not an object, carries no usable `workflow_run_id`, or names
  images no release record in the catalog carries, the running release cannot be identified and
  the run is **refused** rather than resolved: resolving anyway could pick the release you are
  rolling away from and the rollback would finish green having changed nothing. The refusal lists
  the newest candidate references with their commits, in the log and in the run summary, so
  re-running with one pasted is a copy and paste. Paste **both** pinned references from a
  `<run_id>.json` archive to target a specific release instead; the migrator then comes from the
  catalog records matching both image references, which must identify one migrator.
  `workflow_call` callers may instead pass `previous_migrator_image` alongside both images.
  A partial set of references is refused. The three
  references and their origin appear in the run summary in the policy-gates job, in time for the
  apply gate, naming the release that was excluded; on prod that job itself sits behind the `hub`
  reviewer, so it is the apply approval the summary informs.
- **BYO AI consent:** `210` supplies the same `CNA_AI_CONFIG_EPOCH` to web and API in
  both AI modes. Changing mode or the effective BYO provider set rotates it, even when
  reverting to an earlier configuration; reordering the provider list and image-only
  releases do not. An explicit `210` rollback always rotates it. Expect to confirm BYO
  data egress again on the AI Engine page on the first epoch-aware rollout and after a
  rotation. `210` refuses images that predate Core #332 in BYO mode, including on
  rollback. Recovery to older images requires the existing human decision to switch
  to SaaS mode, which disables BYO. `220` copies the live configuration unchanged:
  it requires a valid deployed BYO epoch and an epoch-aware replacement in BYO mode.
  Since `220` refuses every web image, BYO web updates use `210`. Start fresh runs from current `main`; do not re-run
  `220` runs created before these guards. Use `210` for rollback, not direct
  reactivation of an old ECS task definition. If workload state is restored outside
  the workflow, keep traffic off until a fresh `210` rollback using the intended
  pinned images has rolled both services; confirm their running revisions carry
  the same fresh epoch before reopening traffic.
- **Migration floor (AWS #168):** some core migrations cannot be undone, and an image built
  before one runs against a schema it does not understand. The first is core `cf4d389`
  (CORE #166, migration `20261213000017_audit_event_and_drop_oauth_tokens`), which drops three
  `Account` columns: an older image fails **every sign-in** while existing sessions keep
  working, so the outage is quiet. The second is core `9aab3d5` (CORE #304, the CORE #165
  keyring reader from core pull request #306): it adds no migration, but it is the first build
  that can read the v2 credential ciphertext CORE #304 makes the core write, so an older image
  could not decrypt any stored cloud credential or BYO AI key written after that switch. No
  `210` rollback, release or `220` swap can reach an image from before it — including the
  published `sha-cf4d389` release, which satisfied the first floor only. The third is core
  `44003d0` (CORE #341, core pull request #356): no migration either, but its migrator records
  a durable, audited revocation of the break-glass local admin, and an older web/migrator pair
  misses that marker and audit, so it could re-seed or accept a revoked local-admin login.
  Rollback to an older web/migrator pair (including `sha-9aab3d5`) is therefore refused; the
  *Migration drain gate* above keeps older web traffic and migrators out of the way when the
  reconciler runs.
  `scripts/ci/check_rollback_schema_floor.py` holds the list
  of such floors. `210` (both release and rollback mode, so a pasted old reference, a stale
  update-available issue or a new `230` run that names old images is caught too; in the
  policy-gates job,
  after both the Docker Hub and the ECR signature verification and before any Terraform
  backend) and `220` (every image given, after both verifications and before either service
  rolls) read each image's core commit from its `<role>-sha-<7>` tag — or, with
  `REQUIRE_SIGNED_IMAGE_COMMIT` `true`, the full commit the verified signature names
  (AWS #238) — ask the core
  repository through the GitHub App (read-only, the core repository only) to compare it with the
  floor, and **refuse** the deploy unless the answer is `ahead` or `identical` with the floor
  commit as the merge base — `behind`, `diverged`, a missing token, an API failure, an
  unresolvable commit or a response whose merge base is not the floor is a refusal, not a pass. The `::error::` names the migration, the floor commit and the
  consequence. There is no override; roll forward to an image built from the floor commit or
  later. **Start a fresh run; never re-run an old one.** A GitHub Actions re-run executes the
  workflow file as it was at the original run's commit, so re-running a `210`, `220` or
  `230`→`210` run that started before this check existed (PR #187) never runs it. "Re-run
  failed jobs" also keeps an earlier successful `policy-gates` result instead of checking again,
  against whatever floors existed at the time. To roll back or redeploy, dispatch a new `210` or
  `220` run from current `main`. When the core adds another irreversible migration, add a row to `MIGRATION_FLOORS` in
  both appliances (the file is meant to be the same bytes as the Azure appliance's copy).
- **Emergency image swap:** `220` bypasses Terraform, migrations and the release catalog;
  follow it with a real `210` release. **It is api-only (AWS #240):** a run with a
  `web_image` is refused by its first step, before checkout or any credential, and changes
  nothing. The migration floor is core `44003d0` (CORE #356) and `220` runs no migrator, so
  no web image can both pass the floor and predate the shared rate-limit migration. Replace
  web with `210`, which runs the matching migrator; to settle a stuck web rollout, use
  `aws ecs update-service --force-new-deployment` (or `--task-definition` with a revision
  whose image passes the floor), `aws ecs wait services-stable` and a fresh `210`. The
  signature and irreversible-migration floor checks still apply to the api image.
- **Drift:** `350` (dev, daily) and `360` (prod, manual) plan against the deployed images and
  `ai_mode` from the catalog and warn on differences. A check that *fails* — or finds that the
  environment no longer exists — opens (or updates) one issue assigned to the repository owner.
- **Teardown:** `330` — type `DESTROY`; optionally also destroy the state backend.
- **Client portal:** `320` publishes an engagement's deliverables to Amazon S3 as a direct-S3
  portal. Its content comes only from an engagement bundle (AWS #225, the mirror of AZURE #167;
  core #351): first run `310 · Build Engagement Bundle` from the default branch with the
  engagement ID, environment, pinned CLI image and the run ID and name of an artifact in this
  repository holding the `<engagement_id>/` tree. `310` refuses a public repository, runs `cna
  bundle create` with no network and no AWS session, uploads
  `engagement-bundle-<engagement_id>-<environment>` for seven days and attests it with
  `actions/attest-build-provenance`. Then dispatch `320` with that `310` run's ID as
  `bundle_run_id`. Before any AWS login `320` refuses anything but a successful `310` run on the
  default branch, verifies the attestation with `gh attestation verify --signer-workflow …
  --source-ref refs/heads/main --deny-self-hosted-runners`, and lists the archive offline,
  refusing an absolute path, a `..` component, a link or a device. Only then does it open the
  ECR read session (ECR mode; bound to the target account), verify the CLI image signature,
  log out of the registry, and extract the bundle with `cna bundle extract --expected-sha256`
  (no network); any refusal publishes nothing. The attestation proves what `310` packed and how, not where the source
  artifact's files were first produced. Artifact attestations in a private repository need
  GitHub Enterprise Cloud. The AWS session reaches only the publish container, and only as
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN` passed by name: no host
  credential cache or file is mounted, so a failed run leaves nothing of it behind. It issues no `/api/portal/` token, so a `320` run produces no 30-day link. The 30-day
  link a client receives comes from the appliance UI's own publishing flow: it is the web tier's
  `/api/portal/<token>` route (core #260), which answers with a 302 to a 300-second presigned URL
  and marks it `no-store`. **This workflow does not produce the UI's 30-day link.** The direct
  link `320` creates is
  **short-lived** (#165): it is signed with the run's OIDC role session, and "the presigned URL
  expires when the role session expires, even if you specify a longer expiration time"
  ([Amazon S3: using presigned URLs](https://docs.aws.amazon.com/AmazonS3/latest/userguide/using-presigned-url.html),
  read 2026-12-21). Its lifetime is `CNA_PORTAL_LINK_TTL_HOURS` (1–12 hours, default 1). `320`
  requests a role session of the same length. A value
  above the publishing role's `MaxSessionDuration` (1 hour unless the client raised it; STS
  never allows more than 12,
  [AssumeRoleWithWebIdentity](https://docs.aws.amazon.com/STS/latest/APIReference/API_AssumeRoleWithWebIdentity.html))
  fails the run before anything is published. Since #211 (the mirror of Azure #169) `320`
  passes the session's real STS expiry to `cna publish run --expires-at`, and the expiry its
  notice and step summary report is the one the CLI writes to its URL-free `--record-file`
  access record, not an estimate. Both options come from core #333; `320` asks the verified
  image for them first and refuses an older CLI. The CLI's output is captured, never logged; the
  one link in it is masked and delivered only as the run's private `cna-portal-link-<attempt>`
  artifact, kept one day, and `320` refuses to run from a public repository. Use that link to
  check a publish. Give clients the `/api/portal/<token>` link
  from the appliance UI. Because each `/api/portal/` 302 is per client, CloudFront must send that
  route to the ALB origin under CachingDisabled, and the ALB to the web service; a cached 302 would
  hand one client another client's URL and outlive revocation.
  `scripts/ci/test_cloudfront_portal_route.py` reads the Terraform in this repository and fails
  the build if a cache behaviour, response headers policy or edge function that can match any
  portal path (`*.png` included) would cache or reroute it, or if an ALB listener rule that can
  match one does anything but forward to the web service (#167). It cannot see the deployed
  distribution or model listener rule priority. The token is in the URL path, so every
  access log that records the path can hold it (#167). What this repository does about it:
  - **WAF logs:** a priority-0 `Count` rule labels every request whose path has an `api`
    segment followed later by a `portal` segment, separated by `/` or `\`, after URL-decoding
    and lower-casing and with no path normalisation (a regex match). It also labels every
    request whose path contains `/api/portal/` after decoding, `NORMALIZE_PATH_WIN` and
    lower-casing (a string match). Path normalisation removes dot-segment back-references, so
    `/api//portal/<token>/%2e%2e/%2e%2e/health` normalises to `/api/health`. Matching the
    unnormalised path on segments instead of the literal `/api/portal/` catches that too: any
    path that resolves to `/api/portal/...` contains those segments in that order. AWS WAF has
    no transformation that only collapses slashes, and its regexes support no back-references
    or capturing groups. `NORMALIZE_PATH_WIN` turns `\` into `/` before normalising. The rule
    costs 63 WCU. A path such as `/api/x/portal/y` is also labelled; it carries no token, and
    losing its log record is the accepted cost. Sources (read 2026-12-21):
    [regex match](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-regex-match.html),
    [regex support](https://docs.aws.amazon.com/waf/latest/developerguide/waf-regex-pattern-support.html),
    [string match](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html),
    [text transformations](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html).

    The web ACL's logging filter **drops** every record with that label, whatever the
    request's final action. It has one filter and one condition, so it drops nothing else.
    Blocked portal requests are dropped too: WAF can redact a field only in all records, not
    in one, and a blocked request can still carry a valid token. The rule changes no
    allow/block decision. Its CloudWatch metric still counts portal requests, and other
    requests are logged as before. Sources (read 2026-12-21):
    [logging filters](https://docs.aws.amazon.com/waf/latest/developerguide/logging-management-configure.html),
    [Count and labels](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-action.html),
    [LoggingFilter](https://docs.aws.amazon.com/waf/latest/APIReference/API_LoggingFilter.html).
  - **CloudFront access logs: standard logging v2 (#167).** Legacy standard logging
    (`logging_config`) has no field selection, so it wrote the path, and the token, for every
    portal request. The distribution no longer has `logging_config`. Its access logs go through
    CloudWatch Logs vended log delivery instead: a delivery source (`ACCESS_LOGS` on the
    distribution), an S3 delivery destination (the same edge log bucket, prefix
    `cloudfront_log_prefix`, default `cloudfront-v2`, `w3c` format) and a delivery. All three
    are in us-east-1 through the edge provider alias, because CloudFront accepts the v2 API
    calls only there. The delivery's `record_fields` is a literal allow-list that **leaves out
    `cs-uri-stem` (the path), `cs-uri-query`, `cs(Referer)` and `cs(Cookie)`**, for every
    request, not only portal ones. The edge logs keep the time, edge location, client IP, method,
    host, status, user agent, bytes, timings, TLS details, country and the matched cache
    behaviour's path pattern. They no longer show which path was requested; the WAF log still
    does for non-portal requests.
    - The bucket gets a bucket policy with AWS's `AWSLogDeliveryWrite` statement:
      `delivery.logs.amazonaws.com` may `s3:PutObject` with `bucket-owner-full-control`, only
      for this account (`aws:SourceAccount`) and this delivery source (`aws:SourceArn`).
    - v2 needs no bucket ACL, so the bucket's object ownership is now `BucketOwnerEnforced`
      (ACLs disabled). S3 still accepts the `bucket-owner-full-control` ACL the delivery sends.
    - The bucket stays SSE-S3, so no KMS key policy is needed.
    - The deploy role already holds the actions this needs (`logs:*` and `cloudfront:*` on
      `*`, `s3:*` on `<prefix>-logs-*`). `scripts/ci/test_deploy_role_least_privilege.py` now
      checks each one by name, including `cloudfront:AllowVendedLogDeliveryForResource`, in
      the bootstrap copy, the Terraform copy and the boundary.
    - Settings can take up to 12 hours to take effect. The output format cannot be changed
      after the destination exists.
    - **Before applying this to an environment that already ran legacy logging:** CloudFront
      added an `awslogsdelivery` grant to the bucket's ACL, and S3 refuses
      `BucketOwnerEnforced` while the bucket ACL grants access outside the account. Reset the
      bucket ACL to private first (`aws s3api put-bucket-acl --bucket <logs bucket> --acl
      private`). Legacy objects stay under `cloudfront/` until the lifecycle expires them.

    Sources (read 2026-12-26):
    [standard logging v2](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/standard-logging.html),
    [vended logs to S3](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/AWS-logs-infrastructure-V2-S3.html),
    [object ownership](https://docs.aws.amazon.com/AmazonS3/latest/userguide/about-object-ownership.html),
    [CloudFront actions](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudfront.html),
    and the `aws_cloudwatch_log_delivery*` resources of hashicorp/aws v5.100.0, the version in
    every `.terraform.lock.hcl`.

    The edge log bucket expires objects after `edge_access_log_retention_days` (default
    **7**, 1–30, separate from `log_retention_days`). The objects hold client IPs, and any
    legacy log written before v2 holds portal tokens.

    `edge_access_log_retention_days` is the earliest a log can go, not a deletion deadline:
    - The bucket is versioned, so expiration only adds a delete marker. The log becomes a
      noncurrent version that noncurrent-version expiration removes 1 day later
      (`noncurrent_days = 1`, pinned by the guard).
    - S3 rounds both dates up to the next midnight UTC, so a log can outlive the retention
      period by up to **about 2 days**.
    - Lifecycle also runs asynchronously: Amazon S3 "might not actually delete these objects
      until days or even weeks later" and "doesn't guarantee a completion time".

    Until then any principal with `s3:GetObject` on the logs bucket can read a current log,
    and any with `s3:GetObjectVersion` can read a noncurrent one by version ID. Sources (read
    2026-12-21):
    [lifecycle rules](https://docs.aws.amazon.com/AmazonS3/latest/userguide/intro-lifecycle-rules.html),
    [expiring objects](https://docs.aws.amazon.com/AmazonS3/latest/userguide/lifecycle-expire-general-considerations.html),
    [lifecycle delays](https://docs.aws.amazon.com/AmazonS3/latest/userguide/how-to-set-lifecycle-configuration-intro.html#lifecycle-action-delay).
  - **ALB:** no access or connection logs are configured. The web container's own request
    logging belongs to the core.
  - **What is left:**
    - **Live checks (owner, not done here):** the web ACL accepts the 63-WCU portal rule; a
      sentinel portal request leaves no WAF record and an edge log line without its path; the
      v2 delivery writes objects under `cloudfront-v2/`; and CloudWatch Logs does not rewrite
      the Terraform-managed bucket policy (it may add its own statement when the caller can
      `s3:PutBucketPolicy`, which would show as drift on the next plan).
    - Legacy edge logs written before v2 hold portal tokens for the retention period plus up
      to about 2 days, and possibly longer while S3 lifecycle catches up.
    - The core's log sinks are tracked in
      [Core #320](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/320).
    - The web ACL's request samples can show a portal path for up to 3 hours to anyone with
      `wafv2:GetSampledRequests`. Redaction and logging filters do not apply to samples.
    - **X-Ray (unverified):** `enable_xray` defaults to `true`, and the sampling rule matches
      every path (`url_path = "*"`). If the core instruments its HTTP requests, a sampled
      trace's `http.request.url` holds the full URL, token included. X-Ray keeps trace data for
      30 days. Whether the core records that field is not verified here
      ([X-Ray concepts](https://docs.aws.amazon.com/xray/latest/devguide/xray-concepts.html),
      [segment documents](https://docs.aws.amazon.com/xray/latest/devguide/xray-api-segmentdocuments.html),
      read 2026-12-21).
    - **Container logs (core-owned, unverified):** if the web container logs request paths,
      `awslogs` sends them to CloudWatch Logs with that log group's retention.
    - **Referer (unverified):** a browser may send the portal page's URL, token included, in
      the `Referer` header of the requests that page makes for its own resources. Those
      requests carry no portal path, so they are not labelled: WAF logs record their headers.
      CloudFront's edge logs no longer record `cs(Referer)` (standard logging v2). Preventing
      it at the source needs `Referrer-Policy: no-referrer` from the core; whether the core
      sets it is not verified here.
    If a token may have leaked, **revoke it** in the application. The web tier checks
    revocation on every exchange, so a logged token stops working at once.
    `scripts/ci/test_portal_token_log_protection.py` fails the build if any of these
    protections is removed. It cannot see the deployed web ACL.
- **Client-portal retention (DD-019, core #350, AWS #225):** the CLI writes a write-once
  `.cna-first-delivery.json` marker under `<bucket>/<engagement_id>/` after the first successful
  portal upload and never rewrites it; republishing does not restart the 90-day window. When `320`
  fails with **exit 3** ("Retention window closed or first-delivery backfill needed"), the window
  has closed or the marker is missing, malformed, names another engagement, is future-dated or
  could not be read. Do not retry and do not delete the marker. For an engagement delivered
  before this change, run `cna publish backfill-first-delivery --cloud aws --bucket <bucket>
  --evidence <RFC3339>` (a dry run) from the pinned CLI image, record the evidence and the
  decision on a board issue, then repeat it with `--apply --board-decision <issue>`; it never
  overwrites an existing marker. Retention cleanup keeps the marker and deletes nothing for an
  engagement without one. S3 answers a read of a missing key with 403, not 404, unless the caller
  may list the bucket, so `320`'s session policy adds `s3:ListBucket` on the bucket bound by an
  `s3:prefix` condition to `<engagement_id>/` and `<engagement_id>/*` — never the whole bucket.
  The session policy only narrows: **the client's publishing role must itself allow
  `s3:ListBucket` on the bucket** (a prefix condition there is fine). Needs a CLI image built from
  core d7d8b6e (exit 3) and 1a8024f (bundles) or later.
- **Artifact storage (AWS #65, REVIEW.md R-012):** the 1.0 release ships object storage, so this
  is not a findings-and-dashboards-only release. Core #70 is closed: with
  `CNA_APPLIANCE_CLOUD=aws` the web tier reads and writes S3 through `CNA_STORAGE_BUCKET`, and
  the api's portal publisher writes `portal-<engagement>/` to the same bucket. Both tiers
  therefore get `CNA_STORAGE_BUCKET` and `AWS_REGION`. The task role gets exactly
  `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` and `s3:ListBucket` on
  `<name_prefix>-artifacts-*`, and `kms:Decrypt` and `kms:GenerateDataKey` on the CMK that
  encrypts it. It gets no bucket-configuration action. The bucket is SSE-KMS and blocks every
  public path. `scripts/ci/test_artifact_storage_scope.py` pins all of this. An end-to-end
  upload and portal publish against a deployed bucket has not been run.

---

## Giving CNA read-only access to an AWS account

`scripts/New-CnaAwsAssessmentRole.ps1` is the script **the customer runs in their
own AWS account**. Use **Appliance identity** on an AWS appliance with images
that include the [Core keyless release](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/pull/307).
It uses the API's ECS task role and stores no scanner access key. **Access key**
remains an explicit fallback. Never put customer credentials in this repository.

### Appliance identity (keyless)

1. For an existing appliance, the bootstrap owner must refresh each environment's
   permissions boundary using `Initialize-CnaAwsGitHubSecrets.ps1` with the
   original environment/account settings **before** the workload upgrade.
   Terraform reads the boundary's default policy version and refuses to plan
   the API role if the discovery rules are missing or the hosting modes differ.
   Preserve any existing Route 53 arguments. This is a regular bootstrap rerun,
   not `-RemoveBootstrapPolicy`; if the Terraform-managed deploy policy is
   already attached, re-run `-RemoveBootstrapPolicy` afterward to remove the
   temporary inline copy. The deploy role cannot edit its own boundary. The web
   and database migrator keep the original task role; the API-image Bedrock
   verifier intentionally exercises the new API identity.
2. Leave `aws_discovery_vendor_hosted` at its default (`false`) for
   client-hosted or standalone appliances; omit `-VendorHostedDiscovery` on
   bootstrap. For a vendor-hosted appliance in a separate AWS organization,
   pass `-VendorHostedDiscovery` to the bootstrap owner script and set
   `aws_discovery_vendor_hosted` to `true` in that workload root (for
   the GitHub deployment, add `discovery.auto.tfvars.json` with
   `{"aws_discovery_vendor_hosted":true}` under the environment's `workload`
   directory on its deploy ref). The bootstrap-owned boundary denies
   assumptions into the vendor organization, so the deploy role cannot remove
   that protection. Never enable it inside the assessed client's organization.
   The hosting **account** is always excluded. For an organization assessment,
   do not host the appliance in the management account the scanner needs to
   assume for account enumeration.
3. Give the customer the workload's `terraform output -raw api_task_role_arn`.
   Do not delete or recreate that IAM role (including by renaming the stack).
   [IAM saves the role's unique principal ID](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html#principal-roles)
   in customer trust, so even restoring the same ARN requires updating the
   trust policy in every target account and running **Test and save** again.
4. In *Add Cloud Connection*, select **Appliance identity** and copy the
   generated, read-only ExternalId. In a standalone account or the customer's
   Organizations management account, run the script with that exact value and
   the API role ARN. The setup operator needs `organizations:DescribeOrganization`.
   An ordinary member account is not a supported entry point: use the
   management role for enumeration, then scope the assessment to the target
   accounts.

   ```powershell
   ./scripts/New-CnaAwsAssessmentRole.ps1 -ApplianceIdentity -ScannerPrincipalArn $apiTaskRoleArn -ExternalId $externalId
   ```

   Add `-OrganizationWide` to provision the member roles through StackSets.
   The exact role is `/CNA-Assessment-Scanner` in every target account. The
   standalone/management role gets `organizations:ListAccounts`; member
   roles do not. Trust the API role ARN and use `StringEquals` with exactly
   one `sts:ExternalId` value, never `StringLike`, wildcards, or a list.
   Do not add ExternalId conditions to the appliance role's permissions
   policy, boundary, or SCP: they would mask the customer-side check.
5. Enter the scanner role ARN in the form and use **Test and save**. A
   connection test does not verify account enumeration or member-role deployment.

**What the customer will see.** Tell the customer before the first test:

- The appliance's hosting account is never assessed in this mode. Assess it
  with a separate connection, if at all.
- Before every assumption and every credential refresh (roughly hourly during
  discovery) the API probes the scanner role without the ExternalId and with a
  wrong one. Their CloudTrail therefore shows two **expected** `AssumeRole`
  calls denied with `AccessDenied`, followed by the successful one. The probes
  use the same `RoleSessionName` as the real call (`CNA-TestConnection` or
  `CNA-Discovery`).
- If either probe succeeds, the trust policy is too loose. The appliance refuses
  the role, and a running job fails at once without further STS calls. Fix the
  trust to one exact `StringEquals` ExternalId and run **Test and save** again.

### Access-key fallback

Select **Access key** only when needed. Use an existing scanner IAM user as
`-ScannerPrincipalArn` or explicitly create one and its key:

```powershell
./scripts/New-CnaAwsAssessmentRole.ps1 -CreateScannerUser -OrganizationWide
```

`-WhatIf` previews AWS writes. Reuse the saved ExternalId on an existing
connection and use `-SkipAccessKey` with `-CreateScannerUser` when not rotating
the key. Before switching an existing role or StackSet to keyless, save the
original role trust and StackSet template/parameters securely. Use
`-ReplaceExistingTrust` only after planning for the old connection to stop
working. For an organization, the script changes the management entry role
only after the member operation succeeds and the StackSet has instances that
are all `CURRENT` without scanner parameter overrides. The setup operator
needs `cloudformation:DescribeStackInstance` for this check. If overrides
remain, reset them to the StackSet defaults before retrying. A failed rollout
can still have changed some member roles.
To roll back, restore the original StackSet template and parameters (including
the old principal and ExternalId) and verify every intended instance is
`CURRENT`; restore the management role's saved trust and script-owned inline
policy if they were changed. Keep
the existing access key and re-test the old connection. Core validates the
ARN and ExternalId of existing access-key credentials more strictly; correct
and re-save nonconforming connections if discovery refuses them.

### What the customer is being asked to grant

**Read-only, and narrower than "read-only" usually means in AWS.** The role
carries one policy, written by this script, listing the individual API actions
CNA's network discovery calls and no others:

| Group | Actions | Why |
|---|---|---|
| Regions | `ec2:DescribeRegions` | Discovery asks which regions are enabled before it scans |
| Network topology | `ec2:Describe*` for VPCs, subnets, route tables, internet and NAT gateways, VPC peering, security groups, network ACLs, transit gateways and their attachments, VPN gateways | The topology the assessment is about |
| Hybrid connectivity | `directconnect:DescribeConnections` | Direct Connect circuits |
| Inspection appliances | `network-firewall:ListFirewalls`, `DescribeFirewall`, `DescribeLoggingConfiguration`; `wafv2:ListWebACLs`, `GetWebACL`, `ListResourcesForWebACL` | Whether traffic is inspected, and where |
| Telemetry configuration | `ec2:SearchTransitGatewayRoutes`, `ec2:DescribeFlowLogs`, `cloudwatch:GetMetricStatistics` | Transit gateway routes, whether flow logs exist, NAT and transit gateway throughput |

By default the role reads **configuration only**. It cannot create, change or
delete any resource, and it reads the contents of nothing — no S3 object, no
DynamoDB item, no secret, no parameter value, no database record, **and no log
event**: the default grant contains no `logs:*` action at all.

Two collectors are **off unless asked for**, and their permissions are not
granted unless you pass the switch:

- `-IncludeFlowLogSummary` (with `-FlowLogGroupNamePrefix`) adds
  `logs:StartQuery` and `logs:GetQueryResults` for one bounded CloudWatch Logs
  Insights query that counts source/destination pairs in VPC flow logs.
- `-IncludeCostCollection` adds `ce:GetCostAndUsage` for network-attributable spend.

The role grants **no read of your security findings**. An earlier version had
an `-IncludeSecurityCollection` switch that added Security Hub, GuardDuty and
AWS Config finding reads (`securityhub:GetFindings`, `guardduty:ListDetectors`,
`guardduty:ListFindings`, `guardduty:GetFindings`,
`config:DescribeComplianceByConfigRule`) on `Resource "*"`, and with
`-OrganizationWide` the StackSet pushed them to every member account. No CNA
collector ever called those APIs, so the switch was withdrawn (AWS #151).
Passing it now stops the script with an explanation before any AWS call. A role
created with it keeps that statement until the script is re-run without the
switch, which rewrites the role's inline policy `cna-assessment-discovery` and,
organisation-wide, the StackSet `cna-assessment-scanner-role`'s tracked stack
instances. A stack the StackSet no longer tracks (retained by `--retain-stacks`
or when an account left the organisation) keeps the role and its grant; no
re-run reaches it, so check such accounts directly (step 3). In the commands
below, `<Region>` is the script's `-Region` (default `us-east-1`), add
`--profile <AwsProfile>` only if you passed `-AwsProfile`, and `<RoleName>` is
`-RoleName` (default `CNA-Assessment-Scanner`).

1. **Re-run with every original argument, minus the switch.**
   - All the others, unchanged: `-RoleName` (if custom), `-ScannerPrincipalArn`
     or `-CreateScannerUser`/`-ScannerUserName`, `-AssumeRoleAccountIds`,
     `-IncludeFlowLogSummary`/`-FlowLogGroupNamePrefix`, `-IncludeCostCollection`.
     A missing one rewrites the role differently (another role name, a
     different trust list, a dropped optional grant).
   - The original `-ExternalId` (the one saved in the app's AWS connection).
     Without it the script generates a new ID and rewrites the role's trust
     condition, and existing CNA connections can no longer assume the role.
   - `-SkipAccessKey` when reusing the scanner user, so no new key is minted.
   - With `-CreateScannerUser`, `-AssumeRoleAccountIds` set to the accounts the
     user can already assume the role in. Without it an organisation-wide
     re-run grants every account that is ACTIVE now, including ones added
     since. Read them from the user's inline policy; this prints them quoted and
     comma-separated, e.g. `'111111111111','222222222222'`, ready to paste after
     `-AssumeRoleAccountIds` (add `--profile` as above). Keep the quotes: unquoted,
     PowerShell reads an ID as a number and drops a leading zero.

     ```bash
     aws iam get-user-policy --user-name cna-assessment-scanner --policy-name cna-assessment-scanner \
       --query "PolicyDocument.Statement[?Sid=='AssumeScannerRoleInScopedAccounts'].Resource" \
       --output text | tr -s '\t' '\n' | cut -d: -f5 | sed "s/.*/'&'/" | paste -sd, -
     ```

     Use your `-ScannerUserName` if it was not the default.
   - The same `-Region` and `-AwsProfile`.
   - `-OrganizationWide` (with its `-OrganizationalUnitIds`) **only** if the role
     was deployed that way; a local-only role stays local-only. On an existing
     StackSet the update reaches every instance in every OU and Region, because
     the script names no targets: AWS updates all instances when
     `DeploymentTargets` and `Regions` are omitted, and rejects them alongside
     `AutoDeployment`
     ([UpdateStackSet](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_UpdateStackSet.html),
     checked 2026-12-21). The update passes no `AutoDeployment` either, so the
     StackSet keeps whatever automatic-deployment setting it has now.
2. **Verify the local role (every mode; it is the one in this account).** This
   must print nothing:

   ```bash
   aws iam get-role-policy --role-name <RoleName> --policy-name cna-assessment-discovery \
     --query "PolicyDocument.Statement[].Action" --output text \
     | grep -Ei '(securityhub|guardduty|config):'
   ```

3. **Organisation-wide only: verify the StackSet, in this order.** `CURRENT`
   means "matches the StackSet's template", so it proves removal only after
   3.1 and 3.2. A `-WhatIf` run submits nothing.
   1. The update succeeded: the script ends with "StackSet operation
      succeeded", or `aws cloudformation describe-stack-set-operation
      --stack-set-name cna-assessment-scanner-role --operation-id <id> --region
      <Region> --query StackSetOperation.Status` is `SUCCEEDED`.
   2. The template is clean; this must print nothing:

      ```bash
      aws cloudformation describe-stack-set --stack-set-name cna-assessment-scanner-role \
        --region <Region> --query StackSet.TemplateBody --output text \
        | grep -Ei '(securityhub|guardduty|config):'
      ```

   3. Every instance is `CURRENT`; this must print nothing:

      ```bash
      aws cloudformation list-stack-instances --stack-set-name cna-assessment-scanner-role \
        --region <Region> \
        --query "Summaries[?Status!='CURRENT'].[Account,Region,Status,StatusReason]" --output text
      ```

   An `OUTDATED` instance failed or was not reached; `aws cloudformation
   list-stack-set-operation-results --stack-set-name cna-assessment-scanner-role
   --operation-id <id> --region <Region>` says why. Fix that and repeat step 1.

   An empty list proves nothing if the StackSet has no stack instances tracked
   (an earlier run created it but failed before `create-stack-instances`; an
   update adds none, and the script warns). `aws cloudformation
   list-stack-instances --stack-set-name cna-assessment-scanner-role --region
   <Region> --query "length(Summaries)"` must be above 0. Zero tracked does not
   mean no member account has the role: a retained stack keeps it and the
   grant. Before creating replacements, run this with each suspect account's
   credentials; any `securityhub`, `guardduty` or `config` action needs the
   `delete-role-policy` fix in step 4:

   ```bash
   aws iam get-role-policy --role-name <RoleName> --policy-name cna-assessment-discovery \
     --query "PolicyDocument.Statement[].Action" --output text
   ```

   Then, only after 3.1 and 3.2, run the `create-stack-instances` command the
   script printed, with your intended OUs.
4. **An `INOPERABLE` instance needs manual recovery.** AWS excludes it from
   further `UpdateStackSet` operations, so a re-run cannot repair it
   ([StackInstanceSummary](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_StackInstanceSummary.html),
   checked 2026-12-21). Read the instance's own OU and Region first (add
   `--profile` as above):

   ```bash
   aws cloudformation list-stack-instances --stack-set-name cna-assessment-scanner-role \
     --region <Region> --query "Summaries[?Status=='INOPERABLE'].[Account,Region,OrganizationalUnitId]" --output text
   ```

   `<InstanceRegion>` and `<InstanceOU>` below are that row's Region and
   `OrganizationalUnitId` (the OU the instance was deployed through,
   [StackInstanceSummary](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_StackInstanceSummary.html));
   `--region <Region>` stays the StackSet's administration Region. Then either:
   - **Remove the grant in that account directly (the default).** Assume a role
     there or use its console and run
     `aws iam delete-role-policy --role-name <RoleName> --policy-name cna-assessment-discovery`
     (step 2's check must then print nothing). This also drops the scanner's
     discovery read in that account; the instance stays `INOPERABLE`. Or
   - **Re-create the instance, only through `<InstanceOU>`**, an OU the StackSet
     already targets, and only if the account is still in it. This works
     whether or not you removed the policy first, because deleting the retained
     stack deletes the whole scanner role there. Run each step to completion
     before the next. `<Region>` is the StackSet's administration Region, and
     steps a and d need management-account credentials:

     a. Record the instance's stack, then delete the instance with the stack
        retained:

        ```bash
        aws cloudformation describe-stack-instance --stack-set-name cna-assessment-scanner-role \
          --stack-instance-account <account> --stack-instance-region <InstanceRegion> \
          --region <Region> --query StackInstance.StackId --output text   # <StackId>
        aws cloudformation delete-stack-instances --stack-set-name cna-assessment-scanner-role \
          --deployment-targets OrganizationalUnitIds=<InstanceOU>,Accounts=<account>,AccountFilterType=INTERSECTION \
          --regions <InstanceRegion> --retain-stacks --region <Region> \
          --query OperationId --output text                               # <OperationId>
        ```

     b. Wait until that operation is `SUCCEEDED`. StackSet operations are
        asynchronous and the CLI has no waiter for them; repeat this until it
        stops printing `RUNNING`/`QUEUED`, and stop if it ends anything other
        than `SUCCEEDED`:

        ```bash
        aws cloudformation describe-stack-set-operation --stack-set-name cna-assessment-scanner-role \
          --operation-id <OperationId> --region <Region> --query StackSetOperation.Status --output text
        ```

     c. With that member account's credentials, delete the retained stack and
        wait for it, so the fixed-name role `<RoleName>` is gone before it is
        created again. A `DELETE_FAILED` stack (see `describe-stack-events`)
        must be fixed before step d:

        ```bash
        aws cloudformation delete-stack --stack-name <StackId> --region <InstanceRegion>
        aws cloudformation wait stack-delete-complete --stack-name <StackId> --region <InstanceRegion>
        ```

     d. Re-create the instance, then wait for its operation as in step b:

        ```bash
        aws cloudformation create-stack-instances --stack-set-name cna-assessment-scanner-role \
          --deployment-targets OrganizationalUnitIds=<InstanceOU>,Accounts=<account>,AccountFilterType=INTERSECTION \
          --regions <InstanceRegion> --region <Region> --query OperationId --output text
        ```

        Then step 3.3 must print nothing.

     `INTERSECTION` limits the requests in steps a and d to that one account
     ([DeploymentTargets](https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_DeploymentTargets.html)),
     but not automatic deployment, which "do[es] not consider account level
     targeting filters"
     ([automatic deployments](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-orgs-manage-auto-deployment.html)),
     both checked 2026-12-21. Creating through any other OU makes it a target,
     and every account later added to it gets the role. Do that only with
     approval to widen coverage.

`scripts/ci/test_assessment_role_least_privilege.py` fails if any of those
actions, or any other Security Hub, GuardDuty or Config action, comes back.

> **`-IncludeFlowLogSummary` is the one switch that grants a read of log
> *content*.** Both actions take a log-group resource
> ([CloudWatch Logs actions and resources](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html),
> checked 2026-12-10), so the grant is written against
> `arn:<partition>:logs:*:<account>:log-group:<prefix>*` and never against `*`.
> You must supply `-FlowLogGroupNamePrefix`; there is no default, because a
> guessed prefix would silently widen the grant. Choose a prefix that matches
> **only** flow-log groups: a Logs Insights query authorised over an
> application, Lambda, API Gateway, RDS or CloudTrail log group can read those
> groups' records, which routinely carry request bodies, tokens and personal
> data. List your flow-log groups with:
>
> ```bash
> aws ec2 describe-flow-logs \
>   --query "FlowLogs[?LogDestinationType=='cloud-watch-logs'].LogGroupName"
> ```

Nothing CNA runs writes to the assessed account. The core's discovery path
reads configuration and nothing else. The one collector that ever wrote — the
Reachability Analyzer collector in the core's `aws_network_depth.py`, which
created a `network-insights-path` and an analysis, tagged them and deleted them
again — was removed from the core in core #234, and the five
`ec2:*NetworkInsights*` actions it used went with it. This role never granted
them. The property is now enforced rather than left to convention: the core's
`tests/unit/test_discovery_is_read_only.py` fails its build if any discovery
module gains a mutating AWS call again.

> Earlier versions of this script attached the AWS managed policies
> `ReadOnlyAccess`, `SecurityAudit` and `AWSBillingReadOnlyAccess`. That was more
> access than the product needs: AWS states that a principal with `ReadOnlyAccess`
> "will also have access to read data in storage services like Amazon S3 buckets
> and Amazon DynamoDB tables"
> ([AWS managed policies for job functions](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_job-functions.html),
> checked 2026-12-10). Re-running the script detaches those three from an
> existing role. It does **not** remove any other policy someone attached to the
> role by hand: it lists what it finds and warns, leaving the decision to the
> role's owner. So a re-run guarantees "none of those three, plus exactly the
> inline policy above" — not "no broader than a fresh role".

### Where the fallback access-key role can be assumed

The scanner principal may assume the role only in accounts named explicitly in
its policy — never "any account with a role of this name". The list is resolved
when the script runs:

- `-AssumeRoleAccountIds '1111…','2222…'` — exactly these accounts (quote each
  ID, so PowerShell keeps a leading zero).
- `-OrganizationWide` with no list — every ACTIVE account in the organization at
  that moment.
- Neither — the account the script ran in, alone.

The account the role was created in is always included, because the app's
*Test connection* assumes that one. An account that **joins the organization
later** gets the role from the StackSet, but it is not added to the scanner
principal's list: re-run the script with `-SkipAccessKey` to refresh the list
without rotating the key.

### After the engagement

Remove the customer scanner role or its CNA trust when it is no longer needed.
If you used the fallback, remove its IAM user and keys too. A fallback key is
long-lived; rotation creates a new key and the previous one stays active until
you delete it.

---

## Configuration

Configuration comes from three places, in this order of authority:

1. **GitHub Secrets and Variables** — the source of truth. Cloud credentials use OIDC; there are
   no long-lived keys. Secrets are never `workflow_dispatch` inputs and never `-var` values.
2. **AWS Secrets Manager** — runtime secrets for a deployed environment, written by Terraform and
   read by the ECS tasks. No workflow exports them; an engineer who needs a value reads it under
   their own IAM identity (`aws secretsmanager get-secret-value`).
3. **The app's AI Engine page** — only the bring-your-own AI API keys, only in `byo-api` mode.

| Kind | Name | Purpose |
|---|---|---|
| Secret | `AWS_DEPLOY_ROLE_ARN` | OIDC deploy role assumed by every workflow |
| Secret | `CNA_AWS_ROLE_ARN`, `CNA_PUBLISH_BUCKET` | Client portal publishing role and bucket identifier (`320`, `dev` environment; separate from the deploy role). The role's own policy is the client's; `320` does not rely on it alone — it assumes the role with an inline session policy that cuts the session down to `s3:PutObject`, `s3:GetObject`, `s3:AbortMultipartUpload` and `s3:ListMultipartUploadParts` under `<bucket>/<engagement_id>/`, plus `s3:PutBucketCORS` on the bucket and `s3:ListBucket` on the bucket only under an `s3:prefix` condition naming `<engagement_id>/` (the first-delivery marker check, AWS #225), and nothing else. The session handed to the publish container can reach no other prefix, bucket or service, whatever the role allows |
| Secret | `GH_APP_ID`, `GH_APP_PRIVATE_KEY` | GitHub App used to read the core's build manifest (`230` and `320`) and to manage repository variables; installed on the core **and** on this repository (its tokens are scoped to one repository). `320` fails with a message naming both if either is missing |
| Secret | `DOCKERHUB_TOKEN` | Pull access for the private `cna` images |
| Secret | `CNA_ENTRA_CLIENT_SECRET` | Entra client secret, issued outside AWS; Terraform writes it to Secrets Manager (`100` requires it) |
| Secret | `CNA_POSTGRES_ADMIN_PASSWORD`, `CNA_NEXTAUTH_SECRET`, `CNA_CREDENTIAL_ENCRYPTION_KEY` | Optional overrides only; unset, Terraform generates each value and writes it to Secrets Manager. See [Where runtime secrets live](#where-runtime-secrets-live) |
| Secret | `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` | Optional, environment-scoped, only during a [credential key rotation](#credential-encryption-key-rotation): comma-separated decrypt-only keys |
| Secret | `CNA_BYO_KEY_ENCRYPTION_KEY` | Optional, environment-scoped override, `byo-api` only; unset, Terraform generates the BYO key. Must not be in the credential keyring. See [BYO key encryption keyring](#byo-key-encryption-keyring) |
| Secret | `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` | Optional, environment-scoped, `byo-api` only, during a BYO key rotation: comma-separated decrypt-only keys, disjoint from the credential keyring |
| Variable | `CNA_BYO_EXIT_CONFIRMED` | Optional, normally unset (AWS #243); set it on the `dev` environment for dev or `hub` for prod (not `prod`), since a repository variable confirms every environment. Only the literal `true` lets `210` change `ai_mode` from `byo-api` to `saas`, after an admin removed the stored BYO credentials on Admin → AI Engine while still in `byo-api`; empty or `false` refuses that exit, and any other value fails every `210` run. Delete it at the scope it was set after the exit. See [Leaving `byo-api`](#byo-key-encryption-keyring) |
| Variable | `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION` | Optional, environment-scoped: the keyring version a clean re-encryption dry run ran against; required by `210` to drop a previous key |
| Variable | `CORE_OWNER`, `CORE_REPO` | Actual owner and repository of the upstream image publisher; not inferred from the client deployment repository |
| Variable | `IMAGE_SIGNING_IDENTITY` | The upstream core signing identity, `https://github.com/<core-owner>/<core-repo>/.github/workflows/200-build-images.yml@refs/heads/main` — `210` and `220` verify against this trust anchor |
| Variable | `REQUIRE_SIGNED_IMAGE_ROLE` | Optional, default `false` (unset). `true` makes `scripts/ci/verify_image_signature.sh` (in `210`, `220` and `320`) also require the core's signed `role=<role>` annotation (`cosign verify -a role=<role>`, core #207, [AWS #125](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/125)); unset, empty or `false` leaves it off and the tag-prefix role check alone applies. **Any other value (`True`, `yes`, `1`) fails every verification** before cosign runs. It is not treated as off. **Do not set it to `true` until the oldest digest this appliance can still roll back to carries the annotation** — every digest signed before core #207 has none, so it would no longer verify, deploy or roll back. Record how that was determined on AWS #125 before flipping. Needs `COSIGN_VERSION` ≥ v3.0.3 |
| Variable | `REQUIRE_SIGNED_IMAGE_COMMIT` | Optional, default `false` (unset), parsed exactly like `REQUIRE_SIGNED_IMAGE_ROLE`. `true` makes `verify_image_signature.sh` in `210` and `220` also read the core's signed `commit=<sha>` annotation (core #361), require it to be one 40-hex commit that starts with the tag's short SHA, re-verify with `cosign verify -a commit=<sha>`, and record `<role>=<sha>` in `$RUNNER_TEMP/verified-commits`; the migration floor (`check_rollback_schema_floor.py`, which runs after both the Docker Hub and the ECR verification) then orders that signed commit instead of resolving the 7-character tag ([AWS #238](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/238)). Off, behaviour and output are unchanged. `320` does not read it. **Owner step:** set it to `true`, together with `REQUIRE_SIGNED_IMAGE_ROLE`, after the first core `200` publish that follows Core #363; every digest signed before that carries no commit annotation and would no longer verify, deploy or roll back. Any other value fails every verification |
| Variable | `DOCKERHUB_NAMESPACE` | Docker Hub namespace of the `cna` images |
| Variable | `VENDOR_ECR_REPOSITORY` | Optional. The vendor ECR repository the core mirrors every digest into (catalog v2 `registries.ecr`, core #355, [AWS #174](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/174)), `<12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>`. Set, `210` and `220` pull from it by digest and verify the copy there, and `320` runs the CLI from it; unset, they keep pulling from Docker Hub. Also feeds the deploy role's ECR read (Terraform `vendor_image_repository`). See [Image registry](#image-registry-catalog-v2) |
| Variable | `IMAGE_REGISTRY_FALLBACK` | Optional. Only the literal `dockerhub` makes `210`, `220` and `320` use Docker Hub while `VENDOR_ECR_REPOSITORY` is set — the contract's bounded, explicit fallback, for every run until it is removed. Unset is off; any other value fails the run. Prefer the per-run input `registry_fallback`, which wins when it is `dockerhub` |
| Variable | `AUTO_UPDATE_DEV` | `false` freezes dev; anything else lets `230` redeploy it |
| Variable | `ALLOW_DIRECT_ALB_INGRESS` | Optional escape hatch. The literal `true` reopens 80 and 443 to `0.0.0.0/0` on the ALB; unset, empty or anything else keeps the CloudFront-only restriction. Resolved to `-var="restrict_alb_ingress_to_cloudfront=..."` on every platform plan and destroy (`210`, `330`, `350`, `360`) |
| Repository variables | `CNA_AWS_TARGET_ACCOUNT_ID_DEV`, `CNA_AWS_TARGET_ACCOUNT_ID_PROD` | Required exact account IDs; all AWS workflows fail before credentials if either is missing, malformed, mismatched, or shared |
| Repository variables | `CNA_TFSTATE_LOCK_TABLE_DEV`, `CNA_TFSTATE_LOCK_TABLE_PROD` | Required distinct lock-table registrations; teardown refuses backend deletion unless the selected table matches its environment and differs from the other |
| Environment variables | `AWS_TARGET_ACCOUNT_ID`, `TFSTATE_BUCKET`, `TFSTATE_LOCK_TABLE`, `AWS_REGION`, `AWS_REGION_SHORT` | Required per `dev` and `hub` environment; `hub` carries prod's separate account, region and isolated backend |
| Variable | `CNA_ENTRA_TENANT_ID`, `CNA_ENTRA_CLIENT_ID`, `CNA_NEXTAUTH_URL` | Environment wiring (the tenant is a variable here because AWS has no Azure OIDC secret to read it from) |
| Variable | `CNA_ALB_CERTIFICATE_ARN` | Required ACM certificate in the target account and deployment region; without it the HTTPS-only origin cannot serve requests |
| Variable | `CNA_ALB_ORIGIN_DOMAIN_NAME` | Required origin hostname in your DNS zone (for example `origin.<your-domain>`) that resolves to the ALB and that `CNA_ALB_CERTIFICATE_ARN` covers, exactly or by a one-label wildcard. CloudFront connects to the origin by this name. `100`, `210` and the drift workflows refuse to plan unless the certificate is `ISSUED` and covers it; it reaches Terraform as `TF_VAR_alb_origin_domain_name` (AWS R-004, #57) |
| Variable | `CNA_CUSTOM_DOMAIN_NAME`, `CNA_CLOUDFRONT_CERTIFICATE_ARN` | Optional together; certificate must be in the same target account and `us-east-1` |
| Variable | `CNA_ROUTE53_ZONE_ID` | Optional, in place of `CNA_CLOUDFRONT_CERTIFICATE_ARN`: the Route 53 public hosted zone for `CNA_CUSTOM_DOMAIN_NAME` in the target account. Terraform then issues and DNS-validates the us-east-1 certificate itself |
| Variable | `CNA_ALARM_NOTIFICATION_EMAIL` | Optional: the address CloudWatch alarms are emailed to. Unset, the alarm SNS topic is still created and every alarm still points at it — the alarms fire and are visible in CloudWatch, nobody is emailed. Set, `210` and the drift workflows pass it as `-var="alarm_notification_email=..."` and Terraform subscribes it; AWS then emails the address a confirmation link that a human must accept before the first alarm is delivered. Prefer a monitored distribution list over an individual |
| Variable | `CNA_PORTAL_LINK_TTL_HOURS` | Optional: lifetime of the direct link `320` delivers as a private one-day artifact, in whole hours from 1 to 12; unset means 1. `320` requests a role session of the same length, so the client's publishing role needs a `MaxSessionDuration` at least that long, or the run fails before publishing. `320` issues no `/api/portal/` token; the 30-day client link comes from the appliance UI's own publishing flow |
| Variable | `CNA_AZURE_MCP_ENDPOINT`, `CNA_AZURE_MCP_TRANSPORT`, `CNA_AWS_MCP_ENDPOINT`, `CNA_AWS_MCP_TRANSPORT`, `CNA_DRAWIO_MCP_URL` | Optional MCP integrations (transports default to `streamable-http`) |
| Environment variables | `CNA_AI_ENGINE_DEFAULT`, `CNA_BYO_AI_PROVIDERS` | Set in `dev` and `hub` when using BYO; the default engine must be in the non-empty JSON allowlist (e.g. `["anthropic"]`). Empty `[]` is the fail-closed placeholder and is rejected for a BYO plan |
| Variable | `CNA_ENABLE_BYO_API` | R-021 BYO deploy gate (AWS #217, [Core #179](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/179)). Unset means `false`; `210` and Terraform refuse `byo-api` unless it is exactly `true`, and any other value (`True`, `yes`, `1`) fails. Set it only after the owner approves BYO for this appliance and `dns_firewall_mode` is `block`; it reaches Terraform as `TF_VAR_enable_byo_api`. Drift and teardown derive it from the recorded catalog mode |
| Environment variable | `CNA_BEDROCK_MODEL_ID` | Required for `ai_mode: saas` in each environment; choose a current Region-supported on-demand model ID, or a system-defined inference profile as its ARN or bare ID. No product/model default is assumed; Terraform validates the input shape and the deployment probe checks live invocation |
| Secret | `PROJECT_BOARD_TOKEN` | Optional: token `380` adds issues and PRs to the shared project board with — board issue CORE R-012 ([#162](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/162)) decides which kind; until then `380` is inert |
| Variable | `PROJECT_BOARD_URL` | Optional: the shared GitHub Project, `https://github.com/users/<owner>/projects/<n>`; unset skips `380` entirely |
| Environments | `dev`, `hub` (the script also creates `prod`) | Prod workflows use the protected `hub` environment for its variables, OIDC subject, and required-reviewer gate |

The core's `.env.example` is the complete inventory of every runtime variable the images read.

---

### Image registry (catalog v2)

The core's build catalog v2 (core #355) keeps every v1 field and adds
`schema_version: 2`, `registries{}` (`dockerhub` always; `ecr` once the vendor
mirror has copied a build) and `evidence{}`. A digest is the image's identity in
every registry, so the appliance keeps the canonical Docker Hub reference
(`docker.io/<ns>/cna:<role>-sha-<7>@sha256:<64>`) in its inputs, catalog and
Terraform, and pulls `<VENDOR_ECR_REPOSITORY>:<role>-sha-<7>@sha256:<64>` when the
variable is set ([AWS #174](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/174)).

- **Verification, per role, on the ECR copy** (`scripts/ci/image_registry.sh`):
  the manifest bytes ECR returns must hash to the pinned digest (compared, never
  assumed); every runnable platform in the image index must carry its own
  BuildKit SBOM attestation, and the payload must read back as an SPDX
  document for each of those platforms; and
  `verify_image_signature.sh` checks the signer, the SLSA provenance and — when
  `REQUIRE_SIGNED_IMAGE_ROLE` is `true` — the role annotation against the ECR
  reference itself, because the signatures are stored as registry-scoped OCI
  referrers. Any failure stops the run; nothing falls back to Docker Hub on its own.
- **Pull identity.** With a repository set, Terraform drops the task
  definitions' Docker Hub `repositoryCredentials` and the ECS task execution role
  gets `ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer` and
  `ecr:BatchCheckLayerAvailability` on that one repository ARN (derived from the
  variable, never hardcoded) plus `ecr:GetAuthorizationToken`; the AWS managed
  execution policy is replaced by this inline one.
- **Rollback.** A release records the repository it deployed from
  (`image_repository` in its manifest). A rollback reads the record of the release
  it restores: a release from before AWS #174 has none and is restored from
  Docker Hub, with the signatures it was released with (including ones without a
  role annotation, under `REQUIRE_SIGNED_IMAGE_ROLE` unset). The deploy and
  execution roles are granted read on the **current** repository only, so after
  `VENDOR_ECR_REPOSITORY` moves from one repository to another, a rollback to a
  release recorded in the old one fails closed at pull. Restore it with
  `registry_fallback=dockerhub` (the fallback is decided before the recorded
  repository is read, so that run uses Docker Hub and verifies it in full), or
  grant read on the old repository for the run.
- **`220`** swaps an image only within the registry the live task already pulls
  from; changing registries is a `210` release.
- **`320`** runs the CLI from the vendor repository when it is set: it maps the
  CLI digest from the core manifest to the ECR reference, mints a separate
  15-minute ECR-read session from `AWS_DEPLOY_ROLE_ARN` (narrowed by an inline
  session policy to `ecr:GetAuthorizationToken` and read on that one repository;
  its credentials are step outputs only and never reach a container), verifies
  the copy (digest, SBOM, signer, provenance) and runs exactly that reference. The
  publishing S3 session is still minted last. Without a repository, or with the
  fallback chosen, it logs in to Docker Hub as before.
- **Per-run fallback.** `210`, `220` and `320` take the dispatch input
  `registry_fallback` (choice `none` | `dockerhub`, default `none`; the same
  input as the Azure sibling). `dockerhub` forces Docker Hub for this run;
  `none` defers to the standing repository variable
  `IMAGE_REGISTRY_FALLBACK=dockerhub`. Both are validated before either is
  used: any other input value fails the run even with the variable set, and an
  invalid variable fails it even when the input is `dockerhub`. Either one
  selecting `dockerhub` skips the repository check, so a forced fallback of
  `220` or `320` still works while `VENDOR_ECR_REPOSITORY` is malformed. `210`
  does not: it also passes the variable to Terraform as the deploy role's ECR
  grant, whose validation refuses a malformed value, so correct or unset the
  variable first. The input is preferred because it lasts one run. `210`'s
  `workflow_call` declares it too (string, default `none`). Under
  `workflow_call` (`230` → `210`) the input is absent, which is `none`, so `230`
  is unchanged. A fallback run still verifies the Docker Hub image in full, and
  is named in the step summary.
- **SBOM in Docker Hub mode.** For a catalog-v2 image, a Docker Hub run also
  requires the BuildKit SPDX SBOM in the signed index
  (`image_registry.sh verify-sbom`). A v1 entry or a rollback target released
  before v2 carries no SBOM promise and stays deployable.
- **Teardown.** `330` passes the `image_repository` recorded in the catalog to
  the workload destroy plan, as `350` and `360` pass it to their plans.

**Owner actions before setting `VENDOR_ECR_REPOSITORY`** (none of them is made
by this repository): the vendor repository policy must allow pull
(`ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`,
`ecr:BatchCheckLayerAvailability`) to this account's deploy role and to each
environment's ECS task execution role (cross-account pulls need both sides); the
deploy role needs ECR read for verification (`ecr:GetAuthorizationToken`,
`ecr:BatchGetImage`, `ecr:GetDownloadUrlForLayer`, `ecr:DescribeImages`), which
is granted by `scripts/Initialize-CnaAwsGitHubSecrets.ps1 -VendorEcrRepository <repo>`
and by the identity module's `vendor_image_repository` (fed from the variable),
together with `ecr:ListImages` and `ecr:BatchCheckLayerAvailability`, scoped to
that repository ARN and absent when none is configured — so re-run the bootstrap
with the parameter, or run `210` once with `registry_fallback=dockerhub`
after setting the variable so the identity apply adds it; `320` uses the same
role, so `AWS_DEPLOY_ROLE_ARN` must be visible to its environment; and a
repository encrypted with a customer-managed KMS key needs a grant for both
roles. Until then the ECR path fails closed at login.

When re-running the bootstrap with `-VendorEcrRepository`, pass every option
the first run used as well (`-VendorHostedDiscovery`, `-Route53ZoneId`, and the
rest): the script rewrites the inline policy and the boundary from the options
it is given, so an option left out drops its grant. Once `210` has applied the
identity root and the Terraform-managed policy carries the same ECR read, run
the script again with `-RemoveBootstrapPolicy` to delete the inline copy.

## Repository conventions
- **Three documents, one wiki, one board.** `README.md`, `CHANGELOG.md` and `CLAUDE.md`;
  `scripts/validate_documentation_model.py` enforces it in `300`. Long-form documentation lives in
  the core's Wiki; the backlog lives on the CNA Total Workboard.
- **Mirror the sibling.** Any change outside the cloud-specific table above is made in
  [`Work-Cloud_Network_Azure_Appliance`](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance) in the same change set.
  Never introduce Azure content here.
- **Numbered workflows in bands** (`000` bootstrap, `100` validation, `200` deploy/update, `300`
  validate and operations). Numbers are stable across the core and both appliances — never renumber.
- **`.deployment-catalog/` is written by workflows only** (`210` records releases, `230` reads
  them). Never hand-edit it.
- **Never hardcode a value at a call site.** Regions, endpoints and account identifiers are
  declared as Terraform variables and resolved at runtime; variables a human must supply take no
  default.
- **Every GitHub Action is pinned to a SHA digest.** `detect-secrets` fails `300` on any finding not
  in `.secrets.baseline`.
- **No credential on a command line.** A secret reaches a workflow step through `env:` and is read
  as a variable; it is never interpolated into a `run:` body and never passed as a flag value.
  `${{ }}` is substituted before the shell runs, so an interpolated secret lands in the runner's
  script file and in `argv`, where world-readable `/proc/<pid>/cmdline` exposes it to every uid on
  the host for the life of the process — and that is what a `ps` snapshot or a process-auditing
  agent captures. `scripts/ci/test_no_secrets_on_command_lines.py` fails `300` on either shape;
  `--password-stdin` and the AWS CLI's `file://` / `fileb://` indirection are the accepted forms.
  The guard is **preventive**: this repository had no instance of the pattern when it was added
  (board [#127](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/127),
  a port of the Azure appliance's AZURE ARCH-19). Binding to `env:` does not hide the value from a
  process running as the same uid, which can read the environment too.

---

*Maintained by CBTS.*
