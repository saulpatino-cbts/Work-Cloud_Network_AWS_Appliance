# Changelog

All notable changes to the Cloud Network Assessment AWS Appliance are documented in
this file. Application changes are recorded in the core repository's `CHANGELOG.md`; this file
covers deployment, operations and this repository itself.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [Unreleased]

### Added
- **The byo-api exit guard reads the live services and a lasting BYO marker
  ([AWS #245](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/245)).**
  Workload state and the release catalog can both say `saas` while BYO credentials remain (a
  failed `byo-api` apply, a lost catalog entry). `scripts/ci/refuse_byo_api_exit.py` now first
  reads the `CNA_AI_MODE` of the task definition behind every web and api ECS deployment with
  running or pending tasks and every task not yet `STOPPED`, then the SSM parameter
  `/<name prefix>/byo-api-active`, which Terraform does not manage and which the guard step
  writes on every `byo-api` run before any apply and on every `saas` run that finds `byo-api` in
  any source. Either one saying `byo-api` refuses a `saas`
  release unless `CNA_BYO_EXIT_CONFIRMED` is `true`; any ECS or SSM read error other than not
  found fails the run. On a `saas` release a new `verify` step waits, before the catalog is
  recorded, until no web or api task runs a `byo-api` task definition, and fails the run (keeping
  the marker) if one is still live after eight minutes; the job's last step, after the catalog
  commit and the provenance upload, rereads live ECS and clears the marker only when the exit is
  confirmed; both fail closed when the cluster or a web or api service is missing or not
  `ACTIVE` after the apply, since that means the derived names are wrong or the workload is not
  fully deployed. A `saas` check that sees a live `byo-api` task writes the marker before it
  reads SSM, so a failing read cannot lose that evidence; the read error still fails the run. Mirroring
  [Azure #204](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/204),
  a read that finds only one of the web and api services fails the run (a greenfield needs both
  absent), and so does a task definition that supplies `CNA_AI_MODE` through `secrets`.
  Before restoring or importing an RDS snapshot that can hold BYO credentials, the README has the
  owner recreate the marker with `aws ssm put-parameter`. The `verify` timeout rises from 20 to 45
  minutes. `330` seeds the marker before the destroy, even when no destroy is planned, when any
  source (state, catalog or live ECS, each read on its own) still says `byo-api` or cannot be read, then
  reports it and keeps it, because a
  final RDS snapshot can still hold BYO credentials. A data-free split-service reset can therefore
  require a one-time `CNA_BYO_EXIT_CONFIRMED=true` on the next `210`. The deploy role gains `ByoApiMarker`
  (`ssm:GetParameter`, `PutParameter`, `DeleteParameter` on that one parameter) in both
  deploy-policy copies, and the bootstrap boundary allows those three actions only on that
  parameter (`ByoApiMarkerCeiling`): re-run the bootstrap with every option its first run used
  before the next `210`, and `-RemoveBootstrapPolicy` only after that `210` applied the identity
  root.
- **`210` refuses leaving `byo-api` until the BYO credentials are confirmed removed
  ([AWS #243](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/243)).**
  A `saas` environment cannot run the BYO cutover or `--verify` (AWS #231), so stored BYO
  credentials must be removed on Admin → AI Engine while still in `byo-api`. The new
  `scripts/ci/refuse_byo_api_exit.py` runs in `apply_platform` before the platform apply and
  refuses a release whose requested `ai_mode` is `saas` while the workload state's `ai_mode`
  output or the release catalog's `latest.json` records `byo-api`, unless the new variable
  `CNA_BYO_EXIT_CONFIRMED` is exactly `true` (the owner decision on #243, the #181
  confirm-then-proceed pattern). Empty or `false` refuses with the recovery steps; any other
  value fails every run; an unused `true` logs a warning to delete it. The `apply` job reruns the
  check right before the workload apply, so a confirmation revoked (set to `false`) during prod's
  approval wait still stops the workload switch; the platform is already applied with `saas`
  inputs by then, so BYO provider egress is gone until the exit finishes or `210` reruns in
  `byo-api`. `230` replays the
  recorded mode and is unchanged. Tests: `test_refuse_byo_api_exit.py` (run by `300`) and
  `ByoExitGuardWiringTests`.
- **The migration floor can order the signed build commit (Core #361,
  [AWS #238](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/238)).**
  A new repository variable, `REQUIRE_SIGNED_IMAGE_COMMIT`, parsed like
  `REQUIRE_SIGNED_IMAGE_ROLE` (`true` on; unset, empty or `false` off; anything
  else fails), makes `scripts/ci/verify_image_signature.sh` extract the core's
  signed `commit=<sha>` annotation, require one 40-hex value whose prefix is the
  tag's short SHA, re-verify it with `cosign verify -a commit=<sha>` under both
  timestamp policies, and append `<role>=<sha>` to `$VERIFIED_COMMIT_FILE`.
  `scripts/ci/check_rollback_schema_floor.py` then reads that file
  (`SIGNED_COMMITS_FILE`) and compares the signed full commit against each
  floor, refusing when a role has no signed commit or the tag disagrees with
  it, instead of trusting the tag's 7-character prefix. In `210` (`policy-gates`)
  and `220` (`refresh`) the floor step now runs after both the Docker Hub and the
  ECR verification so it can read what they recorded. Off by default; with it
  off, behaviour and output are unchanged. `320` is unchanged. **Owner step:**
  set `REQUIRE_SIGNED_IMAGE_COMMIT=true`, together with
  `REQUIRE_SIGNED_IMAGE_ROLE`, after the first core `200` publish that follows
  Core #363. The verifier and the floor checker are shared byte-for-byte with the Azure appliance, which mirrors this change (Azure #193).
- **Migration drain gate before every migrator run (CORE #341, CORE #356).**
  `scripts/ci/run_ecs_migrator.sh` now refuses to start the migrator unless no
  prior migrator task is `RUNNING`, `PENDING` or stopping, and the web ECS
  service holds exactly one `COMPLETED` deployment with no `draining` target in
  any web target group (those the live service names, plus any other group in
  the VPC named as one of this environment's web target groups, so the
  outgoing group of a `web_tls_mode` flip is covered; the HTTPS listener rule
  now also `depends_on` the migration, so traffic cannot move to a new group
  while the gate runs). It polls for `migration_drain_timeout_seconds` (a
  variable of both workload roots, forwarded to the compute module; default
  600, 0–1800 so it fits `210`'s 60-minute apply job; the sleep is capped so it
  never waits past it, and a clean probe that returns after the deadline does
  not count), then fails closed with an `::error::` naming what is still
  running and the recovery path (settle the web service with
  `aws ecs update-service`, `aws ecs wait services-stable`, then a fresh `210`;
  `220-fast-redeploy` cannot replace web: it refuses every web image, AWS #240);
  an unreadable state —
  including a service with no target group, a target with no reported state or
  a target-group list that cannot be read — fails at
  once, and a web service that does not exist yet passes. All calls are
  read-only and already granted to the deploy role, so no deploy-policy change
  is needed. The Azure appliance must mirror the gate structurally (its
  migrator runner is cloud-specific).
- **Migration floor raised to the CORE #341 break-glass revocation (core
  `44003d0`, core pull request #356).** `MIGRATION_FLOORS` in the byte-shared
  `scripts/ci/check_rollback_schema_floor.py` gains a third row after
  `9aab3d5`. Core #356 adds no schema migration, but its migrator records a
  durable, audited break-glass revocation that an older web/migrator pair
  neither honours nor keeps, so `210` (release and rollback) and `220` now
  refuse any image whose core commit does not contain `44003d0` — including
  `sha-9aab3d5`. New tests prove a `9aab3d5` image is refused by the new floor,
  a `44003d0` image passes all three, and the CLI (`main()`) exits 1/0 against
  the real floor order. The test file and both recorded digests in
  `sibling_shared_files.py` change with it; the Azure appliance takes the same
  bytes.
- **Registry catalog v2 follow-ups ([#174](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/174)).**
  `320-publish-portal` runs the CLI from `VENDOR_ECR_REPOSITORY` when it is set:
  the CLI digest from the core manifest is mapped to the ECR reference, read
  through a separate 15-minute `AWS_DEPLOY_ROLE_ARN` session narrowed by an
  inline session policy to that one repository (credentials kept in step
  outputs), verified there (digest, SBOM, signer, provenance) and run by that
  reference; the S3 publishing session is still minted last. `210`, `220` and
  `320` gain the optional dispatch input `registry_fallback` (choice
  `none` | `dockerhub`, default `none`; named and worded as the Azure
  sibling's): `dockerhub` forces Docker Hub for the run, `none` defers to the
  existing variable `IMAGE_REGISTRY_FALLBACK`, and any other value fails;
  `210`'s `workflow_call` declares it with default `none`, so `230` needs no
  change. Docker Hub runs now require the SBOM for catalog-v2 images
  (`image_registry.sh verify-sbom` / `sbom-check`); v1 and pre-v2 rollback
  targets stay deployable. `330` passes the catalog's `image_repository` to the
  workload destroy plan. The deploy role gains ECR read
  (`ecr:GetAuthorizationToken` on `*`; `BatchGetImage`, `DescribeImages`,
  `ListImages`, `BatchCheckLayerAvailability`, `GetDownloadUrlForLayer` on the
  vendor repository ARN) in both copies of its policy: the identity module's
  new `vendor_image_repository` variable (fed from `VENDOR_ECR_REPOSITORY` by
  `210`, `330`, `350` and `360`) and the bootstrap's `-VendorEcrRepository`
  parameter; absent when no repository is configured. Review follow-ups: the
  input and the variable are both validated before either is used, and either
  choosing `dockerhub` skips the repository check in `220` and `320` (`210`
  still hands the variable to Terraform's grant validation, so a malformed one
  must be corrected or unset); the SBOM check also reads the attestation
  payload and requires a complete SPDX 2.x document (version, document id,
  data licence, name, namespace and creation info); the catalog-v2 floor and
  `320`'s manifest resolver refuse an entry that mixes v1 and v2 shapes or
  carries a non-integer or null `schema_version`. `320` now lists the bundle
  offline and refuses unsafe members before the ECR read session as well as
  the publishing one, binds the ECR session to `AWS_TARGET_ACCOUNT_ID`, and
  logs out of the registry before extracting. The SBOM check now requires an
  SPDX attestation and document for every runnable platform in the verified
  index (one platform missing or empty fails), the catalog-v2 SBOM floor
  searches the whole core catalog history rather than the last 20 pages (and
  refuses a looping cursor), and guards pin the deploy role's
  `TF_VAR_vendor_image_repository` passthrough to the repository variable and
  `320`'s ECR session policy to the exact five repository reads.
- **Independent BYO key encryption keyring; the api loses the cloud keyring (AWS #231,
  core #346 / core PR #357).** Terraform now creates, in every AI mode so a mode change never
  deletes it,
  `CNA_BYO_KEY_ENCRYPTION_KEY` (generated with `random_bytes` unless the new optional GitHub
  environment secret of that name overrides it) and the optional decrypt-only
  `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS` in Secrets Manager, and in `byo-api` only injects both
  into web and api and grants the api read access (the web execution role may read them in
  every mode, for the gates).
  `CREDENTIAL_ENCRYPTION_KEY` and `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` now reach the web
  container only, in every mode: the api gets its own task execution role, and neither it nor
  the api task role can read the cloud keyring secrets. `210`, the workload validations and
  `modules/runtime` refuse a BYO ring that overlaps the cloud ring, without printing a key. A
  `210` apply runs the web image's `--check-keyrings` as a one-off ECS task
  (`terraform_data.keyring_check`, `scripts/ci/run_ecs_keyring_check.sh`) before the schema
  migration and fails closed; after the migration a second one-off task, the BYO readiness check
  (`terraform_data.byo_readiness`, `--byo` dry run with the BYO ring and `DATABASE_URL` only),
  refuses to roll either service while any stored BYO value is unreadable with the BYO ring
  alone. Both gates run in every AI mode (owner decision on #231: a `saas` environment can hold
  BYO rows from an earlier `byo-api` period): every release in `byo-api`, and in `saas` only on a
  keyring version change and once when first created, so a BYO key change is never unchecked.
  Every task definition pins the keyring secrets to the Secrets Manager version the gates
  checked; the keyring check waits for the new web and api task definitions, so a refused apply leaves the cutover's web revision registered; the web listener rule also waits for BYO readiness, so a refusal never moves traffic to an empty target group; `byo-api` requires the api and web images from the same Core build; the 210 BYO
  override must be canonical Base64 and the overlap check compares canonical forms. `--verify` and the quiesced cutover
  migration are owner runbook steps in README "BYO key encryption keyring"; do not roll back
  images alone after the migration. `100`, `210`, `330`, `350` and `360` carry the new secrets, and the #181 mode-change guard is kept as a conservative "no mode change mid-rotation" gate (its api check now only matters for pre-#231 state);
  `enable_byo_api` (#217, #236) is untouched: it stays `false` by default and `byo-api` requires it. Structural mirror for
  the Azure appliance; no sibling-shared file changed.
- **Credential keyring follow-ups: AI mode guard, plan preview, 100/330 wiring
  ([#181](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/181)).**
  `210`'s `apply_platform` runs the new
  `scripts/ci/refuse_credential_keyring_mode_change.py` on the committed workload
  state before the platform apply and refuses a `byo-api` → `saas` flip while
  the previous-keys list is non-empty or the api task definition still names
  `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`; greenfield, an unchanged mode and a flip
  to `byo-api` pass, an unreadable state (including a missing attribute on a
  present resource) fails closed, and no key is printed. It also refuses any mode
  change whose requested current key (the secret, or the generated key in state)
  differs from the deployed one, before the platform apply.
  `refuse_credential_keyring_plan.py` enforces the same rule on the saved
  workload plan (the `ai_mode` output change) and also refuses a mode change in
  the same plan as a current-key change. The speculative `plan` job previews the
  keyring guard, non-fatally like that plan. `100-validate-prereqs` lists
  `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` as optional and `330-teardown`'s
  workload destroy plan passes it. Owner decisions (recommended options) on the
  rest of PR #219's deferred list: staging proof bound to a rollout identity,
  execution-bound dry-run evidence and Azure-style detach markers are deferred
  past 1.0 pending a live dev rehearsal — the 1.0 control is the one-release
  staging rule, `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION` and the
  operator-recorded dry runs; the Core #165 image floor is to be satisfied by
  #229's migration-floor row (still open when this merged; until then only the
  older floor is enforced); legacy Base64 normalization is not done (Core decision
  `keep_blocked`); a live `AWSCURRENT` comparison in `350`/`360` is deferred, and
  the README records that their plans do not detect an out-of-band version
  (hashicorp/terraform-provider-aws#35042).
- **Break-glass revocation on deploy is a no-op here (AWS #213, core #322 / core PR #345).**
  Core #345 makes a migrator run with `LOCAL_ADMIN_PASSWORD` unset or blank clear every local
  admin's password and sessions. This appliance never injects that variable and seeds no
  local admin, so nothing changes: every `210` migrator run is the "off" case and has nothing
  to revoke; `220` runs no migrator. Owner's decision (recommended option): keep AWS without
  a break-glass admin. README records it, and the new `BreakGlassLocalAdminTests` fails if
  any Terraform, workflow or script file starts injecting the variable, so a later opt-in
  has to be deliberate and reach the migrator task, not only web.
- **Migration floor raised to the CORE #165 keyring reader (CORE #304).** `MIGRATION_FLOORS` in
  the byte-shared `scripts/ci/check_rollback_schema_floor.py` gains core `9aab3d5` (core pull
  request #306), after `cf4d389`. Core #304 switches the core to writing the v2 keyring
  credential ciphertext, which no earlier image can decrypt; until now `210` (release and
  rollback) and `220` enforced only `cf4d389`, so the published `sha-cf4d389` release was
  still an admissible rollback target. Every deploy path now refuses an image whose core
  commit does not contain `9aab3d5`, with the same fail-closed ancestry check and no
  override. New tests prove a `cf4d389` image is refused by the reader floor and a `9aab3d5`
  image passes. The test file and the recorded digests in `sibling_shared_files.py` change
  with it; the Azure appliance takes the same bytes.
- **`230-image-update` reads registry catalog v2 (core #355,
  [#174](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/174)).**
  The compare step accepts the core's `latest-build.json` in either form: v1
  (no `schema_version`, read as before) and v2 (`schema_version` the number 2),
  which it validates strictly against the core schema — exactly the nine
  top-level keys, `images{}` and `digests{}` holding exactly `cli`, `api`, `web`
  and `migrator`, a 40-hex `commit`, a UTC `built_at`, a numeric `run_id`, the
  contract's `evidence` object, and `registries` holding only `dockerhub` (this
  namespace), `ecr` and `acr` in their contract forms. Any other
  `schema_version` (3, the string `"2"`, an explicit 1) and a v1 body carrying
  `registries` or `evidence` are refused rather than guessed. Both forms emit
  the same canonical `docker.io/<ns>/cna:<role>-sha-<7>@sha256:<64>`
  references: the digest is the registry-independent identity, and each
  appliance's `210` maps it to its own registry and re-verifies there. Outputs,
  `FORCE`, `ai_mode` pass-through, the dispatch inputs and the three-reference
  behind comparison are unchanged. The file stays byte-identical with the Azure
  appliance; its digest in `scripts/ci/sibling_shared_files.py` is now
  `ea8928fd…b557`, and the Azure appliance must mirror it.
- **Digest-only registry catalog v2 (core #355,
  [#174](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/174), first part).**
  With the new optional variable `VENDOR_ECR_REPOSITORY` set, `210` and `220`
  pull each role from the vendor ECR repository by the same tag and digest, after
  `scripts/ci/image_registry.sh` compares the digest ECR returns with the pinned
  one, requires the BuildKit SPDX SBOM and runs `verify_image_signature.sh`
  (signer, provenance, role annotation) on the ECR reference, since signatures
  are registry-scoped referrers. Terraform drops `repositoryCredentials` in that
  mode and replaces the execution role's AWS managed policy with an inline one:
  log writes, plus ECR pull on that one repository ARN only. A release records
  `image_repository`; a rollback restores from the registry its record names, so
  pre-#174 releases still come from Docker Hub; `350`/`360` pass it to the drift
  plan. Docker Hub stays the default and the only fallback is the explicit
  `IMAGE_REGISTRY_FALLBACK=dockerhub`. `320` validates v2 catalogs and requires
  that fallback while it cannot pull from ECR. Owner actions (vendor repository
  policy, deploy-role ECR read, KMS grant) are in README → Image registry.
  `230`, the deploy-role ECR read and the `320` ECR path are follow-ups. Validated
  statically and by unit tests only; nothing was run against ECR.

### Changed
- **The byo-api exit guard takes Azure's review fixes
  ([AWS #248](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/248),
  mirroring [Azure #200](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/200)).**
  An empty workload state is greenfield only when it also has no `ai_mode` output; a present
  output that is not `saas` or `byo-api` (`unknown`, `null`, `""`) now fails the run instead of
  passing. The refusal's recovery text tells the owner to run `210` in `byo-api` first so the AI
  Engine page shows the stored credentials before they are removed. The `apply` job's recheck
  stays after its approval with no condition; a new regression test asserts that every step
  ahead of it is read-only, because on AWS the database migration runs inside
  `Terraform apply (workload)` (`modules/compute/migrations.tf`), not as a step before it.
- **`220-fast-redeploy` is api-only (AWS #240).** With the migration floor at
  core `44003d0` (CORE #356) no web image can both pass the floor and predate
  the shared rate-limit migration (core `e635c3f`), which is all 220 used to
  accept for web because it runs no migrator. Its first step now refuses any
  run with a `web_image` — before checkout, the core token or any AWS
  credential — with an `::error::` that names the floor and the recovery:
  `210` to replace web; `aws ecs update-service --force-new-deployment` (or
  `--task-definition`), `aws ecs wait services-stable` and a fresh `210` to
  settle a stuck rollout. `scripts/ci/check_fast_web_redeploy.py` and its step
  are removed. The `web_image` input keeps its shape (a shared contract); the
  later web steps stay but cannot run. API-only swaps are unchanged. The Azure
  appliance must mirror the refusal (no shared file changed).
- **The T-118 `removed` blocks are retired ([#49](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/49), AWS T-106).**
  The three `removed { lifecycle { destroy = false } }` blocks in each workload
  root (`module.storage.aws_s3_bucket.static_site`,
  `module.observability.aws_cloudwatch_log_group.worker`,
  `module.observability.aws_cloudwatch_log_group.contributor_insights`) are
  deleted. No environment has ever been applied (`210-deploy` has no runs and
  `.deployment-catalog/{dev,prod}` hold only `.gitkeep`), so they were no-ops
  everywhere. A clone that applied an older revision is protected fail-closed:
  its plan would delete a protected log group or bucket and
  `refuse_destructive_plan.py` refuses it; re-add the block from git history
  for one apply. The guards keep watching: `test_refuse_destructive_plan.py`
  pins the `removed` block count at 0, `test_log_group_consumers.py` still
  requires `destroy = false` on any future log-group `removed` block, and
  `RetiredWorkerTests` now forbids any `worker` in Terraform. `330-teardown`
  keeps its `<prefix>-static-*` bucket emptying for such clones. The live
  first apply is left to the owner runbook
  ([#222](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/222)).
- **`byo-api` needs the R-021 deploy gate `CNA_ENABLE_BYO_API=true`
  ([#217](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/217);
  mirror of Azure #173; core #179 / #305).** `resolve_byo_ai_config.sh` takes the
  gate as a fourth argument (unset or `false` is off, `true` is on, anything else
  fails) and refuses `byo-api` without it; `210` checks it in its policy gates and
  exports `TF_VAR_enable_byo_api` to every platform and workload plan. All four
  roots gain `enable_byo_api` (default `false`); the workload roots refuse
  `ai_mode = "byo-api"` without it. Drift (`350`/`360`) and teardown (`330`)
  derive the gate from the recorded catalog mode, so a deployed `byo-api` release
  still plans. `ByoDeployGateWiringTests` pins the gate ahead of any AWS session
  and on every plan step.
- **BYO egress is no longer allowed unconditionally.** The platform DNS Firewall
  allowlist drops `api.anthropic.com` and `api.openai.com` from its static list.
  The platform roots gain `byo_ai_providers` and add each configured provider's
  host, plus `learn.microsoft.com` for the core's Microsoft Learn citations, only
  when the gate is on and the list is non-empty; that case is refused unless
  `dns_firewall_mode` is `block` (core #179 owner decision). In `saas` none of the
  three hosts resolves through the allowlist, and `dns_firewall_additional_domains`
  refuses an entry that names or wildcard-covers any of them. A provider switch is
  staged (both providers, then the new one; README). New platform `terraform test` suites
  (`tests/byo_egress.tftest.hcl`) prove each case, and `300-validate` runs every
  root's suite (`terraform_roots.py --with-tests`).
- **Web and api share one AI mode contract.** `effective_byo_ai_providers` keeps
  the configured order (only de-duplicated; the order is the core's tie-break, as
  Azure #153 and the #52 audit recommended); the AI config epoch still sorts it, so
  reordering does not rotate the epoch. The new
  `scripts/ci/test_ai_mode_contract_parity.py` pins identical `CNA_AI_MODE` /
  `CNA_BYO_AI_PROVIDERS` on web and api: each tier merges the two contract locals
  once, as bare arguments, and nothing else writes either key. After the first `byo-api` deploy of
  `sha-8b990c2` or later, re-acknowledge data egress once on Admin → AI Engine.
- **`320` publishes only an attested engagement bundle ([#225](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/225),
  mirror of AZURE #167; core #351).** New `310 · Build Engagement Bundle` runs
  `cna bundle create` from the default branch of a private repository with no
  network and no AWS session, uploads
  `engagement-bundle-<engagement_id>-<environment>` and attests it with
  `actions/attest-build-provenance`. `320` replaces the `engagement_artifact`
  input with a required `bundle_run_id` (the input contract shared with the
  Azure sibling); before any AWS login it accepts only a successful `310` run
  on the default branch, verifies the attestation (`--signer-workflow`,
  `--source-ref refs/heads/main`, `--deny-self-hosted-runners`), verifies the
  CLI signature and extracts with `cna bundle extract --expected-sha256` (no
  network). The AWS login moved after those checks. The session reaches only
  the publish container, as three variables passed by name; no credential
  cache or file is mounted (the AWS reading of AZURE #168). Needs a CLI image
  built from core 1a8024f or later.
- **`320` reports the core's retention refusal as one ([#225](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/225),
  mirror of AZURE #166; core #350).** A CLI exit 3 — the DD-019 90-day window
  from the write-once first-delivery marker has closed, or the marker is
  missing, malformed, foreign, future-dated or unreadable — fails the step
  with exit 3 and "Retention window closed or first-delivery backfill needed"
  instead of the generic CLI failure; other CLI exit statuses pass through
  unchanged. The session policy gains `s3:ListBucket` on the bucket, bound by
  an `s3:prefix` condition to the engagement, so a missing marker reads as
  absent rather than forbidden; **the client's publishing role must allow
  `s3:ListBucket` on the bucket too**. The README gains the backfill steps.
  Needs a CLI image built from core d7d8b6e or later.

### Fixed
- **CloudFront origin hostname ([#57](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/57), AWS R-004).**
  CloudFront reached the ALB by its `*.elb.amazonaws.com` name, which no customer
  certificate can cover, so the HTTPS-only origin hop could never validate and every
  edge request would have returned 502. The new required environment variable
  `CNA_ALB_ORIGIN_DOMAIN_NAME` names a hostname in the customer's zone that resolves
  to the ALB; it becomes the CloudFront origin. `100`, `210` and the drift workflows
  refuse to plan unless `CNA_ALB_CERTIFICATE_ARN` is `ISSUED` and covers it
  (`scripts/ci/check_alb_origin_certificate.py`), the clone preflight checks the same,
  and `210` prints the origin DNS record the customer must create.

### Security
- **320 portal link ([#211](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/211)).**
  `320-publish-portal` caps the core CLI at the role session's real STS expiry
  (`--expires-at`) and reports the expiry the CLI writes to its URL-free
  `--record-file`, refusing a CLI without core #333. The CLI's output is
  captured, never logged; the bearer link is masked and delivered only as a
  private one-day run artifact, and the workflow refuses a public repository.
  It still does not issue the UI's 30-day `/api/portal/<token>` link. Mirrors
  Azure #148/#169 (core #317/#333).
- **CloudFront access logs no longer record the request path, query, Referer or cookie
  ([#167](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/167)).**
  The distribution moves from legacy standard logging (`logging_config`, no field selection)
  to standard logging v2: a CloudWatch Logs delivery source, S3 destination and delivery in
  us-east-1, writing `w3c` objects to the existing edge log bucket under the new
  `cloudfront-v2` prefix. `record_fields` is a literal allow-list without `cs-uri-stem`,
  `cs-uri-query`, `cs(Referer)` and `cs(Cookie)`, so the portal token in
  `/api/portal/<token>` no longer reaches the edge logs.
  - The edge log bucket gets a bucket policy for `delivery.logs.amazonaws.com`, scoped by
    `aws:SourceAccount` and the delivery source's ARN, and its object ownership becomes
    `BucketOwnerEnforced` (ACLs disabled). Retention, SSE-S3 and versioning are unchanged.
  - The security module's `log_bucket_domain_name` input becomes `log_bucket_arn` and
    `log_bucket_id`; the storage module's `logs_bucket_domain_name` output is removed.
  - `test_portal_token_log_protection.py` fails if any of those four fields is selected, if
    `record_fields` is not a non-empty literal list, if `logging_config` or a real-time log
    config returns, or if the access-log source is missing or outside us-east-1. Three new
    guard mutation cases. `test_deploy_role_least_privilege.py` checks each v2 action
    (including `cloudfront:AllowVendedLogDeliveryForResource`) in all three policy copies;
    no deploy-role grant changed.
  - **Before applying to an environment that ran legacy logging,** reset the edge log
    bucket's ACL to private (README). Not applied or verified in an account; the live checks
    are listed in the README. Cloud-specific; no sibling file changed.
- **Client inputs and BYO allowlist parity ([#52](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/52)).**
  A malformed `CNA_BYO_AI_PROVIDERS` now fails `saas` runs closed instead of
  being ignored, and more than one JSON document is refused in every mode, as
  the Azure appliance does. `210-deploy` grants only `contents: read` and
  `id-token: write` at workflow level; the `verify` job alone widens to
  `contents: write` for the release-catalog push. `refuse_destructive_plan.py`
  accepts only plan `format_version` 1.2 with a `planned_values.root_module`
  object, tied by test to the Terraform pin. The installer refuses to re-point
  an environment's recorded `TFSTATE_BUCKET`/`TFSTATE_LOCK_TABLE` at another
  (empty) backend unless `-ReplaceTfstateBackend` is given.
- **BYO AI consent ([#205](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/205)).**
  Deploy a shared configuration epoch to web and API, rotating it on AI mode or
  effective provider-set changes and on explicit rollbacks, so reverting a change
  cannot restore stale consent. BYO deploys refuse application images that do not
  enforce the epoch; SaaS recovery remains subject to the existing rollback gates.
- **Recoverable teardown and emergency-redeploy follow-up ([#200](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/200)).**
  AWS parity with Azure #139 (decision #37) and Azure #162. The deploy role
  (Terraform `deploy_write` and the bootstrap inline copy) loses
  `s3:DeleteObjectVersion` and the `DeleteEnvironmentStateBackend` statement,
  so it can no longer purge state; a guard test refuses any purge right on the
  state backend, and the permissions boundary explicitly denies
  `s3:DeleteObjectVersion`, `s3:DeleteBucket`, `s3:PutLifecycleConfiguration`,
  `s3:PutBucketPolicy` and `s3:DeleteBucketPolicy` on exactly the state bucket
  and its objects so the role cannot re-grant them to itself or to an outside
  principal. The boundary drops its statement `Sid`s to stay under IAM's 6144
  characters with the longest inputs, which the size regression now counts. A backend
  name that starts with, or is a prefix of, `<prefix>-artifacts-`, `-logs-` or
  `-static-` is refused by the bootstrap and the identity module, and the guard
  treats any non-application bucket and any resource DynamoDB could own
  (wildcard partition, service or resource included) as the backend. `330` clears
  only the current state objects (versions kept) and first refuses a state
  bucket that is not versioned, has any enabled expiring lifecycle rule
  (counted, so ID-less rules are caught), or is named inside a family its
  sweep empties; refuses any
  deletion-protected `cna-<env>-*` RDS instance instead of lifting the
  protection; force-deletes scheduled secrets in dev only and, for prod, also
  reports the pending KMS key with `cancel-key-deletion` guidance, even after a
  failed destroy, using the prefix and key ARN read from workload state before
  the destroy rather than a `region_short` override, and how to restore secrets without losing their values
  (import the versions and pin the generated values before `210`). Backend
  deletion is now owner-only: `destroy_tfstate_backend=true` deletes nothing and
  prints the owner's commands (this environment's prefix only, a whole-bucket
  emptiness check, then bucket and lock table chained). `220` ends every
  non-cancelled run with a warning naming the dispatcher as owner of the
  follow-up `210` with the intended digests: it lists the requested images and
  shell-quoted commands that read the full pinned `image` of each RUNNING
  task (telling failed calls and starting tasks from an empty service), and takes the migrator from the
  intended web image's build (plus the release catalog's `ai_mode`).
  No dispatch input changed. Existing installs: re-run the bootstrap script and
  `210` to drop the old grant from both policy copies.

### Added
- **Bedrock processing scope ([#177](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/177)).**
  Parity with Azure #138. The workload roots classify `bedrock_model_id` as
  `regional` (a foundation model), `geography` (a geographic inference profile,
  now including `in.`) or `global` (a `global.` or unknown-prefix profile), report
  it as the `bedrock_processing_scope` output, and refuse a global source unless
  the new `bedrock_allow_global_inference` variable is `true` (default `false`).
  The task role's cross-Region grant is narrowed to match: none for a regional
  source, and the Region-less model ARN only for a global one. No resource is
  replaced; no AWS environment exists yet (#54).
- **Credential encryption key rotation ([#181](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/181)).**
  An optional `CNA_CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` environment secret becomes
  a Secrets Manager secret injected as `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS`
  wherever the current key goes (Core #165). The current key's secret version now
  follows its configured value, and `210` refuses a workload plan that changes the
  key without keeping the outgoing one, promotes an unstaged key, or drops a
  previous key without `CNA_CREDENTIAL_KEYRING_RETIRE_CONFIRMED_VERSION`. The
  README carries the staged rotation and one-off re-encryption runbook.
- **Keyless AWS discovery ([#182](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/182)).**
  Use the API ECS task role to assume only the customer's root-path
  `CNA-Assessment-Scanner` roles. The appliance account is always denied;
  vendor-hosted deployments can also deny their own organization. Existing
  appliances must refresh the bootstrap-owned boundary before deploying the
  workload; planning rejects outdated boundaries or a hosting-mode mismatch.
  Customer setup retains the explicit access-key fallback and requires
  acknowledgment before replacing existing trust. The setup guide now tells the
  customer what CloudTrail shows: two expected, denied trust probes before each
  assumption and refresh, and an immediate job failure if a probe succeeds.

### Changed
- **`230` compares every pinned image
  ([#207](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/207)).**
  An environment is now behind when any of its recorded API, web or migrator
  references (tag and digest) differs from the published set, not only the API
  build, so a release whose catalog records a web or migrator from another
  build is updated. Only catalog-recorded references are compared: `220`
  bypasses the catalog, so an emergency swap still needs its follow-up `210`
  release. A catalog missing a reference counts as behind; never-deployed
  environments are still skipped. Because a digest-only change is now behind
  under the same sha tag, an open prod request for that tag is rewritten with
  the current references instead of being left stale. Shared with the Azure appliance (Azure #164).
- **Web rollout requires the matching database migration
  ([#207](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/207)).**
  Core #339 enforces each declared rate limit appliance-wide, not once per web
  replica, so load-balanced traffic may hit the same limit sooner. `210` waits
  for the matching migrator before advancing web. `220` cannot run that migration,
  so it refuses web images not proven to predate it; use `210` for those images.
  Core's `20261222000021_shared_rate_limit_bucket` migration is additive and
  does not create an irreversible rollback floor.
- **The web container's ECS liveness probe passes on a `503` from `/api/health`
  ([#189](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/189)).**
  `/api/health` returns 503 while the database is unreachable, and the probe failed on it,
  so a database outage of about 90 s marked web tasks unhealthy and ECS replaced them —
  the restart churn the code comment said it avoided. Both the HTTP and the self-signed
  HTTPS probe now pass below 500 and on 503, and still fail on any other 5xx, a timeout
  or no answer. The ALB target-group health check is unchanged. Every deployment gets a
  new web task definition revision, so the web service rolls its tasks once on the next
  `210` run.
- **210 and 220 refuse incompatible web images in self-signed TLS mode
  ([#194](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/194)).**
  They require the exact web tag and digest in Core's build catalog history and prove the
  source commit includes Core #251. 210 uses the checked mode throughout the run; 220 reads
  the deployed web task definition before either service is rolled. The `off` path and
  existing image signature and migration floor gates remain in place.
- **The signed-role refusal no longer tells the operator to switch the control
  off, and the verifier's role-off and transposition coverage is back
  ([#190](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/190),
  mirrored by
  [Azure #150](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/150)).**
  The "signed, but not as role" error ended with "keep
  REQUIRE_SIGNED_IMAGE_ROLE off until every rollback-reachable digest carries
  it", yet the same branch is reached by a digest signed as a *different* role
  -- the transposition the control exists to refuse. It now tells the operator
  to check that the reference names the intended role and digest, and mentions
  a pre-core-#207 digest only as one possible cause.
  `test_verify_image_signature.sh` restores the cases dropped in the #125
  convergence: a signature failure with the role requirement off (plain
  identity error, no role diagnosis, exactly one `cosign verify` per timestamp
  path), a cli/web transposition with the role required (by tag and by signed
  role), a passing non-api role, an unannotated cli digest, and the look-alike
  values `TRUE`, `yes` and `1`. Both files are shared with the Azure appliance;
  both `sibling_shared_files.py` rows move.
- **The approval-gate golden vectors are a shared file, and close two gaps
  ([#171](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/171),
  mirrored by [Azure #132](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/132)).**
  `scripts/ci/plan_fingerprint_vectors.json` was byte-identical in both
  appliances but nothing checked that, so either side could re-record it
  alone. It is now the fourteenth row of `sibling_shared_files.py`; the
  thirteen existing rows are unchanged, and the count is updated in
  `CLAUDE.md`, the manifest, its test and the `300-validate` comment. Two
  vectors are appended (the first twenty are untouched): `deposed-current-first`
  lists a replace with the current object first and must still hash as
  `deposed`, and `sentinel-second-name` puts the token for the second folded
  name into the plan and must be refused. Both fill gaps an independent review
  of the corpus found — a sort that ignores `deposed`, and a sentinel check of
  only the first name, both passed every earlier vector — and both are now
  listed mutations the corpus must notice. Both appliances' `plan_fingerprint.py`
  (AWS `edf3a05`, Azure `cb4948d`) produce all twenty-two recorded outcomes.
  The vector-uniqueness test now compares digests without their dash
  grouping. No change to the algorithm or to any workflow step.
- **The signed-role verifier is byte-identical with the Azure appliance again
  ([#125](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/125),
  converging with
  [Azure #145](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/145)).**
  Both appliances implemented `REQUIRE_SIGNED_IMAGE_ROLE` independently (AWS
  #179, Azure #145) and merged different bytes, so `sibling_shared_files.py
  --sibling` reported `verify_image_signature.sh` and
  `test_verify_image_signature.sh` as diverged. This appliance adopts Azure
  `main` `f639ef2`'s bytes for both. The one behavioural change is stricter: a
  value other than `true`, `false` or empty now fails the run with an
  `::error::` before cosign runs, where it used to log a `::warning::` and
  verify without the role. The "signed, but not as role" versus "no signature
  from the expected identity" diagnosis is kept; it now re-runs the
  unannotated verify only after the annotated one fails, and names a cause
  only when that re-run succeeds. `SignedImageRoleTests` now pins the
  fail-closed branch, and `CosignPinInventoryTests` gains Azure's
  workflow-level `REQUIRE_SIGNED_IMAGE_ROLE` assertion. Both manifest digests
  move to Azure's. `--sibling` against Azure `f639ef2` reports all eleven
  shared files identical.
- **The shared-file tooling takes back the Azure mirror's fixes
  ([#52](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/52),
  from [Azure #124](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/124)).**
  `test_sibling_shared_files.py` gains the Azure appliance's
  `test_the_sibling_comparison_refuses_a_directory_that_is_not_a_repository`.
  It covers the not-a-repository branch that the `scripts/ci` case never
  reached, because `git -C` resolves `scripts/ci` up to this checkout. The
  wrong-repository case now also asserts that the remote-name check is what
  refused it. In `sibling_shared_files.py`, the docstring now says this file is
  mirrored throughout, not only on the two `SIBLING_*` lines, and it records
  that AWS #164 closed with "no CI parity gate". The eleven rows and their
  digests are unchanged. `python scripts/ci/sibling_shared_files.py --sibling`
  against Azure `main` `6ba5fcb` still reports all eleven files byte-identical.

### Added
- **Optional Route 53-validated CloudFront certificate, default off
  ([#51](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/51),
  TODO.md T-109).** New `route53_zone_id` variable in the security module and both workload
  roots (default `null`). When set, the module does three things:
  - requests a DNS-validated ACM certificate for `custom_domain_name` through the `aws.us_east_1`
    provider, because CloudFront accepts ACM certificates only from `us-east-1`;
  - writes ACM's single validation CNAME into that zone;
  - gives CloudFront the certificate ARN from `aws_acm_certificate_validation`, so the
    distribution never references a certificate that is still pending.

  Validation rules:
  - The zone ID and `acm_certificate_arn` are mutually exclusive.
  - The zone ID requires CloudFront, and must be a bare zone ID.
  - `custom_domain_name` pairs with exactly one of the two.

  No alias record is written. `test_cloudfront_viewer_tls.py` now accepts a `local.` certificate
  reference, provided one reference still drives the whole `viewer_certificate` block. New guard
  `scripts/ci/test_cloudfront_certificate_validation.py`. The deploy-role grants were added with
  #59.

  Review follow-ups on the same branch:
  - The deploy role's `route53:ChangeResourceRecordSets` grant is now emitted only when
    `route53_zone_id` is set. It is scoped to `arn:<partition>:route53:::hostedzone/<zone>` and
    to `_*.<lower(custom_domain_name)>` CNAMEs; it used to cover every zone in the account. The
    identity module gains `route53_zone_id` and `custom_domain_name`, threaded from both workload
    roots.
  - `Initialize-CnaAwsGitHubSecrets.ps1` takes optional `-Route53ZoneId` and `-CustomDomainName`.
    It splices the same scoped statement into the inline bootstrap policy and the boundary, and
    without them grants no Route 53 write at all; the write has left the boundary's service
    ceiling. On an existing environment, re-run the script before naming a zone.
  - The ACM resources move above the CloudFront policy lookups in `modules/security/main.tf`.
  - The README notes the 75-minute validation wait when the zone is not authoritative.
  - New optional environment variable `CNA_ROUTE53_ZONE_ID`. The preflights in `100`, `210`,
    `350` and `360` accept `CNA_CUSTOM_DOMAIN_NAME` with exactly one of it or
    `CNA_CLOUDFRONT_CERTIFICATE_ARN`. Every workload plan step exports `TF_VAR_route53_zone_id`
    only when it is set, never on the command line; the `210` approval-binding steps are
    unchanged. `.secrets.baseline` moves the `100-validate-prereqs.yml` entry from line 240 to
    246 (same hash).

  Not run: issuance against a live zone.
- **Egress DNS allowlist for the app tier
  ([#59](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/59),
  REVIEW.md R-006).** Decision, for owner confirmation: a Route 53 Resolver DNS Firewall rule
  group on each platform VPC rather than AWS Network Firewall, because it needs no routing change
  and costs per query instead of per endpoint-hour.
  - New `dns_firewall.tf`, identical in the dev and prod platform roots. It holds an ALLOW rule for
    an allowlist derived from this repository and the core, then a catch-all `*` rule, plus a
    Resolver query log.
  - New variable `dns_firewall_mode` (`off`, `alert` or `block`; default `alert`). In `alert` the
    catch-all logs and the firewall fails open. In `block` it answers NXDOMAIN and fails closed.
  - New variable `dns_firewall_additional_domains` for customer hosts such as MCP servers.
  - The deploy role gains the Route 53 Resolver firewall and query-log actions, written as nine
    suffix patterns so `deploy_write` stays under the managed-policy size limit. Neither
    `route53resolver:*` nor a RAM-sharing `*Policy` action is granted. The same actions are added
    to the bootstrap policy and the boundary in `Initialize-CnaAwsGitHubSecrets.ps1`.
  - The same change grants the ACM and Route 53 actions for the optional certificate validation
    in [#51](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/51). Record
    changes are limited to `CNAME` names that start with `_`.
  - New guard `scripts/ci/test_dns_firewall_egress.py`.
  - Review follow-ups on the same branch:
    - The allowlist gains Docker's exact layer-blob hosts, `production.cloudfront.docker.com` and
      the `docker-images-prod.<id>.r2.cloudflarestorage.com` bucket used for Personal and
      anonymous pulls, beside `production.cloudflare.docker.com`. Without them a block-mode pull
      would fail on the first layer.
    - `dns_firewall_additional_domains` now rejects `*` and TLD wildcards such as `*.com`.
    - The guard expands the deploy role's resolver patterns against an embedded Service
      Authorization Reference snapshot and asserts exactly the 30 expected actions, none of them
      a `*Policy` action.
    - The README now covers the ECR Public layer host to confirm before `block`, the
      `*.amazonaws.com` S3 exfiltration risk (an S3 gateway-endpoint policy is the follow-up),
      and the query log's ingestion cost and service-key encryption.
    - The deploy role's resolver and ACM grants are account-wide, so two Deny statements keep
      them to this project's resources. `DenyUnownedDnsFirewallAndCertificateChanges` refuses 15
      calls on existing resources (deletes, disassociations, domain-list, rule and association
      changes, `CreateFirewallRule`, `AssociateResolverQueryLogConfig`, `UntagResource`,
      `acm:DeleteCertificate`, `acm:RemoveTagsFromCertificate`) unless the resource is tagged
      `Project = <project_name>`; an absent tag is refused too. `DenyRetaggingOtherProjectsResources`
      refuses `route53resolver:TagResource` and `acm:AddTagsToCertificate` only on a resource that
      already carries a different `Project` tag: the create calls also authorize those two actions
      against a resource with no tags yet, so an absent-tag match would have broken the first apply.
      Residual risk: the role can tag an untagged foreign resource and then act on it. The Service
      Authorization Reference lists `aws:ResourceTag` for all 17 actions. Both statements sit in
      `deploy_iam` and in the bootstrap script's inline policy, not in the permissions boundary,
      which is at its size limit. On an existing environment, re-run the bootstrap script to pick
      them up. `project_name` cannot change while the stack exists, and the guard now checks that
      the script's `-ProjectName` default, every root's `project_name` default and the
      `Project=cna` filter in `330` agree.
    - The README warns against public-suffix wildcards such as `*.co.uk` in
      `dns_firewall_additional_domains`.

  The API-key path is unchanged: keys are entered only on the AI Engine page. Not run: an apply,
  and a review of the alert-mode log.
- **AWS 1.0 ships the artifacts bucket, and a guard pins its grant
  ([#65](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/65),
  REVIEW.md R-012).** Decision: keep the S3 artifacts bucket, the `CNA_STORAGE_BUCKET` and
  `AWS_REGION` injection into both tiers, and the task-role grant, because the core now reads
  and writes the bucket. [Core #70](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/70)
  is closed (the web tier's S3 path in `lib/storage.ts` and `lib/blob.ts`), and core PR #256's
  portal publisher writes `portal-<engagement>/`. The findings-and-dashboards-only limitation
  this issue proposed no longer applies. New guard `scripts/ci/test_artifact_storage_scope.py`:
  - The grant is exactly `s3:GetObject`, `s3:PutObject`, `s3:DeleteObject` and `s3:ListBucket`
    on `<name_prefix>-artifacts-*`.
  - The prefix matches the storage module's bucket name.
  - KMS is `kms:Decrypt` and `kms:GenerateDataKey` on the CMK only, with no `s3:*` and no
    bucket-configuration action.
  - The bucket is SSE-KMS and blocks public access.
  - Both tiers in both roots receive the bucket and Region.

  No Terraform behaviour change. The live upload and publish smoke is not run.
- **The rollback schema-floor guard is now a shared-file manifest row
  (AZURE #127 / AWS #168 follow-up).** `check_rollback_schema_floor.py` and
  its test joined `SHARED_WITH_SIBLING` once AWS #193 (`fdaf52f`) and AZURE
  #151 (`3797127`) had both merged with the same bytes, so the manifest now
  names thirteen files instead of eleven. The count is updated in the four
  places `test_sibling_shared_files.py` checks, and the same edit lands in
  both appliances: `sibling_shared_files.py --sibling` reports 13 of 13
  matching in each direction once both merge.
- **Opt-in in-container TLS on the ALB → web hop
  ([#180](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/180),
  core CORE #251).** New variable `web_tls_mode` (`"off"` | `"self-signed"`,
  default `"off"`, validated) in `modules/compute` and both workload roots. The
  module injects it as `CNA_WEB_TLS_MODE` into the web container only, and
  derives the web target group's protocol and health-check protocol
  (`HTTPS`/`HTTP`, always `protocol_version = "HTTP1"`), its name
  (`<prefix>-tls`/`<prefix>-web` at the default port 3000, otherwise
  `<prefix>-<7 hex>` hashed from port, protocol, protocol version, target type
  and VPC, so no replacement reuses the old name) and the ECS container health check from
  it. The target group now has `create_before_destroy`, so a mode change moves
  the listener rule and the ECS service (both in place) before the old group is
  deleted; expect a short 503 window while new tasks register. With the default
  an existing deployment plans no change to the target group or listener; a
  new web task definition revision carrying `CNA_WEB_TLS_MODE=off` rolls the
  web service once. 210's target-health gate now reads the group's ARN from
  `terraform output web_target_group_arn` instead of its name (which differs by
  mode) and refuses if it is missing; a plan-time precondition rejects a name
  over 32 characters (`-web` and `-tls` are the same length; the hashed form
  needs `name_prefix` of at most 24), and
  another rejects `self-signed` with port 3001 (`web_target_port` or `PORT` in
  `web_environment`), which the core reserves for its loopback Next.js server
  in that mode. The mode travels as the GitHub variable
  `CNA_WEB_TLS_MODE` (set per environment: `dev`, then `hub`) into every
  workload plan in 210, 330, 350 and 360; each plan step passes the raw value
  and resolves it in bash with an exact `=`, because an expression's `==`
  ignores case and would have let `SELF-SIGNED` opt in. Only the literal
  `self-signed` opts in. The TLS target group is `<prefix>-tls`, which fits the
  same 28-character prefix as the ALB. Enforcing CORE #251+ web images while the
  mode is on is AWS #194. New guard `scripts/ci/test_web_tls_mode.py`;
  `test_service_connect_tls.py` now requires the target group's protocols to be
  `local.web_target_protocol` instead of the literal `"HTTP"`. 330, 350 and
  360 now pass `CNA_BEDROCK_MODEL_ID` to their workload plans as 210 does, so a
  `saas` environment's drift or teardown plan no longer fails the
  `bedrock_model_id` validation; `test_workflow_regressions.py` checks all six
  plans. Opt-in (preview
  with 350 in dev, run 210 with the catalog's `ai_mode` and pinned images),
  rollback and the live-only checks are in README → "Encryption in transit
  inside the VPC". Closes the code side of the AWS #75 accepted risk; not yet verified
  against a live account. The container health probe keeps its pass rule
  (status < 500, so a 503 fails); the comment that says otherwise is AWS #189.
- **A fresh customer clone now has one ordered, fail-closed path to its first
  `dev` deploy
  ([#54](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/54),
  [#55](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/55),
  [#56](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/56),
  [#48](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/48),
  [#49](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/49),
  [#50](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/50),
  [#61](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/61)).**
  New `scripts/Test-CnaAwsClonePreflight.ps1` is a read-only preflight run with
  the customer's own credentials before the bootstrap. It checks PowerShell 7,
  AWS CLI v2, `gh` and Terraform at the pinned version; that the active account
  is the expected one, the accounts differ and the Region is enabled; that the
  ALB certificate is `ISSUED`; repository admin rights; that `dev` and `hub`
  exist with `hub` reviewers; and every hand-entered secret and variable, by
  name only. It lists every failure and exits non-zero, and prints both
  bootstrap commands with each environment's lock-table name computed, which
  the first (dev) bootstrap needs before prod exists. Its AWS calls go through
  an allow-list of three describe/get operations and its `gh` calls refuse any
  write flag. The workload roots gain `imports.tf`, which adopts the
  bootstrap-created OIDC provider and deploy role inside the first reviewed
  `210` plan, replacing the local `terraform import` step that needed
  administrator access to remote state; `330`'s destroy is unaffected (a
  destroy plan ignores import blocks). `210` now fails closed, instead of
  warning, when the OIDC provider is missing. README "First deploy of an
  environment" is rewritten as the ten-step runbook with the exact command and
  inputs for each step. `scripts/ci/test_clone_path_readiness.py`, wired into
  `300`, holds all of it.
- **Opt-in cryptographic proof of an image's role: `REQUIRE_SIGNED_IMAGE_ROLE`
  ([#125](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/125),
  phase 2 of [core #207](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/207),
  mirrored by [Azure #86](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/86)).**
  The core now signs `role=<cli|api|web|migrator>` into every digest. When the
  new repository variable `REQUIRE_SIGNED_IMAGE_ROLE` is the literal `true`,
  `scripts/ci/verify_image_signature.sh` adds `-a role=<role>` to both
  timestamp-policy paths of `cosign verify` — never to `cosign verify-attestation`,
  which cannot carry it — and, on failure, re-runs without it so the error says
  either "no signature from the expected identity" or "signed, but not as role
  `<role>`" instead of blaming the timestamp. Unset, empty or `false` is off;
  any other value (`True`, `yes`, `1`) fails the run before cosign is called
  rather than being read as off. `210`, `220` and `320` pass
  `${{ vars.REQUIRE_SIGNED_IMAGE_ROLE }}` at workflow level. The tag-prefix role
  check stays unconditional. **The variable is not created and stays off**: every
  digest signed before core #207 has no annotation, so turning it on before the
  oldest rollback target carries one breaks that rollback. New cases in
  `test_verify_image_signature.sh` drive the fake cosign through on, off,
  look-alike values and both failure modes; `SignedImageRoleTests` in
  `test_workflow_regressions.py` requires every verifier call to receive the
  variable from `vars` and never a literal, and `CosignPinInventoryTests` now
  requires every `COSIGN_VERSION` pin to be at least v3.0.3, the first release
  that verifies annotations in the default bundle format (all three are
  v3.1.6). Both shell files are shared with the Azure appliance, so their
  `sibling_shared_files.py` digests move here and must move identically there.
  Not verified: no real cosign has checked `-a role=` against the registry yet.
- **Diagram editing is self-hosted; no rule may name the hosted draw.io
  ([#154](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/154),
  core #183).** The core now serves the draw.io editor from its own web image
  at `/drawio`, so the appliance needs no egress to `*.diagrams.net` and
  diagram content is not sent to a third-party editor. A whole-repository
  search found no egress rule, allow-list entry, WAF rule or content security
  policy naming the hosted editor, and no data-handling text claiming it, so
  nothing was removed. The only draw.io references left are the optional,
  separate `CNA_DRAWIO_MCP_URL` endpoint and an ignore pattern. README.md
  records the data handling and network prerequisite, and the web image
  growth (about +45 MiB uncompressed, about 18.6 MiB compressed). It also
  records the sizing review: the task sets no `ephemeral_storage`, so Fargate
  gives at least 20 GiB including the pulled image; the container health-check
  `startPeriod` of 60 seconds starts after the pull; and the service sets no
  load-balancer grace period. None of these is tight for the larger image.
  The new guard `scripts/ci/test_no_third_party_diagram_egress.py` fails if
  any Terraform, workflow or script file names a `diagrams.net` host or a
  `draw.io` URL. It runs in 300 and is part of the mutation matrix. The
  wording is cloud-neutral where it is shared with the Azure sibling (Azure
  #116).
- **Deploys, rollbacks and fast redeploys refuse an image built before an irreversible core migration
  ([#168](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/168),
  after [CORE #166](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/166) /
  [core PR #258](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/pull/258);
  mirrored by [Azure #127](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/127)).**
  Core `cf4d389` added migration `20261213000017_audit_event_and_drop_oauth_tokens`,
  which drops `refresh_token`, `access_token` and `id_token` from `Account`. Any
  image built before it fails every sign-in against the migrated schema while
  existing sessions keep working, and the rollback path did not know. The new
  `scripts/ci/check_rollback_schema_floor.py` holds a data-driven list of
  irreversible migration floors (first row: `cf4d389`, CORE #166). It reads each
  image's core commit from its `<role>-sha-<7>` tag and asks the core repository
  for the GitHub comparison `{floor}...{commit}`. Ancestry decides, not
  timestamps, because the release catalog records only the appliance commit.
  Only `ahead` or `identical` passes, and only when the response's merge base
  is the full floor commit. `behind`, `diverged`, a 404, any API or network
  error, a merge base other than the floor, or a tag it cannot parse exits 1
  with an `::error::` naming the
  migration, the floor commit and the consequence — "all sign-in stops; existing
  sessions survive; roll forward to restore". `210` runs it in both release and
  rollback mode, because a release can name an old image too (pasted
  references, a stale update-available issue, a new `230` run that names old
  images). It
  runs in the policy-gates job, after the
  references are resolved and before Terraform or any AWS credential. `220`
  runs it for every image it is given, before any AWS credential. Each run first
  passes the core source through `validate_core_source.sh` and mints a GitHub
  App token limited to `contents: read` on the core repository. There is no
  override. The script and its test, `test_check_rollback_schema_floor.py`, are
  cloud-neutral and meant to be the same bytes as the Azure appliance's copies.
  They join `sibling_shared_files.py` once both appliances have merged them;
  the shared-file count then goes from eleven to thirteen in both repositories
  together, and until then byte-for-byte parity is what is kept in sync.
  `MigrationFloorWiringTests` and
  `MigrationFloorFastRedeployShellTests` pin the call sites.
  `resolve_rollback_target.py` is unchanged: the check judges whatever reference
  the resolver or the operator produced. The release catalog in this repository
  holds no deployed record yet, so no catalog entry predates the floor today.
  Known limits: the image tag is registry metadata that the signature does not
  cover, so a deliberately mislabelled tag would pass. And a GitHub Actions
  re-run executes the workflow file of the original run's commit, so re-running
  a `210`, `220` or `230`→`210` run that started before this check never runs
  it, and "Re-run failed jobs" keeps an earlier successful `policy-gates`
  result. Operators start a fresh `210` or `220` run from current `main`
  instead of re-running an old one (README, *Migration floor*).
  Known limit: the image tag is registry metadata that the signature does not
  cover, so a deliberately mislabelled tag would pass.
- **Every deploy now reads the live Service Connect TLS configuration back
  ([#156](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/156),
  the AWS counterpart of
  [Azure #114](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/114)).**
  - **The provider is not write-only here.** In `hashicorp/aws` 5.100.0
    (`internal/service/ecs/service.go`, read 2026-12-21), `resourceServiceRead` (L1415-1421)
    reads the PRIMARY deployment's `serviceConnectConfiguration`, and
    `flattenServiceConnectTLSConfiguration` (L2769-2783) refreshes the issuer CA ARN, `kms_key`
    and `role_arn`. Removing TLS or swapping its CA therefore shows up as a plan diff, unlike
    Azure's `mutual_tls_enabled`.
  - **What it misses.** The refresh is skipped when the PRIMARY deployment has no Service Connect
    configuration (the guard at L1417), and drift is seen only when someone runs a plan. The new
    check reads the live value at deploy time only; 350/360 still plan without it.
  - **The new check.** `210-deploy.yml` gained the step **Verify Service Connect TLS on the live
    services**, which runs after apply. It calls `aws ecs describe-services` and compares the
    result with the new `service_connect_tls` workload output (enabled flag, CA ARN and service
    names). It records `validation_checks.service_connect_tls` as one of `passed`, `failed`,
    `unreadable` or `not_applicable`.
    - `passed` requires the PRIMARY deployment to be the service's only deployment. When a
      correct PRIMARY is still listed beside an older deployment (a rollout the services-stable
      waiter did not wait out), the verdict is `unreadable`, because those older tasks may not
      use TLS.
    - A PRIMARY deployment that is itself wrong is `failed`.
  - **How the verdict is used.** The plan job seeds the check as `pending`. The unchanged shared
    evaluator then refuses to report `healthy` unless the check is `passed`, or `not_applicable`
    when TLS is disabled by variable.
  - **New files:** `scripts/ci/record_service_connect_tls_evidence.py` and
    `scripts/ci/test_service_connect_tls_live.py`. The test file runs as its own step in
    `300-validate.yml` and is registered in the Terraform guard-mutation matrix. It reads
    Terraform through `tf_source`, so a tree holding an override file or a `.tf.json` file that
    could redefine the output is refused.
  - **What did not change.** No shared file and no IAM statement changed: `ecs:Describe*` was
    already in `ECSRead`. The README go/no-go steps for the `http://` inference must still be
    run on dev. Environments bootstrapped before 2026-12-13 must still re-run
    `Initialize-CnaAwsGitHubSecrets.ps1`.
- **The approval-gate fingerprint is pinned by golden vectors shared with the
  Azure appliance
  ([#171](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/171),
  mirroring [Azure #132](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/132)).**
  `scripts/ci/plan_fingerprint.py` duplicates an algorithm the Azure appliance
  also carries, and the two files cannot be whole-file identical, so
  `sibling_shared_files.py` cannot hold them. `PlanFingerprintVectorTests` in
  `test_workflow_regressions.py` now runs the twenty synthetic, cloud-neutral
  plans in `scripts/ci/plan_fingerprint_vectors.json` — byte-identical to the
  Azure appliance's file (blob `3d25e99`) — and requires the recorded digest
  (or the `SentinelCollision` refusal) for each; this copy at `56a4f8f`
  produced every recorded value. A second test applies fourteen source
  mutations to a copy of the script and fails unless the corpus notices each
  one without relying on a crash. Two of those mutation anchors are spelled for
  this copy's `_is_noop()` helper; the mutations are the same. It proves this
  copy agrees with the corpus, not that the Azure copy still does. The vector
  file is not yet a `sibling_shared_files.py` row — adding it is a coordinated
  change in both repositories — so the shared count stays eleven. The
  `SentinelCollision` docstring no longer says the Azure copy lacks the
  refusal; the corpus records it as an outcome both copies produce. No
  behaviour change.
- **An offline guard that the delivery-portal route reaches the web tier uncached
  ([#167](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/167),
  notified from [core #260](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/260)).**
  Core #260 moved the 30-day portal link into the web tier: `/api/portal/<token>`
  answers with a 302 to a 300-second presigned URL, marked `no-store`. The core
  found no Terraform change was needed here — CloudFront's default behaviour
  already sends everything to the ALB under CachingDisabled, and the ALB's only
  forward is to the web service — but nothing pinned that, and a single cached
  `/api/*` behaviour would hand one client another client's presigned URL and keep
  serving it after revocation. `scripts/ci/test_cloudfront_portal_route.py`
  judges every cache behaviour and ALB listener rule against the whole family
  of portal paths, not a sample — a pattern whose literal prefix leaves room
  for one counts, so `*.png` and `/api/portal/a*` do. Each CloudFront
  behaviour that can match a portal path, and the default unless a safe
  behaviour already matches them all, must be CachingDisabled with no legacy
  TTLs, target the ALB origin, allow GET, and carry no edge function or
  response headers policy that overrides `Cache-Control`. An `aws_lb_*` or
  `aws_alb_*` listener rule that can match a portal path may only forward to
  the web target group (a forward elsewhere, `fixed-response`, `redirect` or
  `authenticate-*` is a finding), and some rule must still forward every
  portal path to web. What it cannot read (a `dynamic` block, a non-literal
  `path_pattern`) is reported as CANNOT VERIFY. It is in `300-validate` and in
  the guard-mutation matrix, where a cached `/api/*` behaviour turns it — and
  only it — red. Not covered: the deployed distribution, listener rule
  priority, and the token reaching CloudFront access logs, which remains a
  decision on #167.

### Fixed
- **A dot-segment no longer turns the Auth.js WAF Allow rules into a bypass of the managed rule
  groups
  ([#198](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/198)).**
  The three Allow rules on the CloudFront web ACL scoped themselves to `/auth/` and `/api/auth/`
  with a LOWERCASE-only `STARTS_WITH` on the URI path. An Allow ends evaluation, so
  `/auth/../api/x` (or `/auth/%2e%2e/api`, `/AUTH/..%2fapi`) was allowed and skipped CRS,
  KnownBadInputs and SQLi, while the origin resolves it to an API route. Each rule now also
  requires, as two `not_statement`s, that the URL-decoded path contains neither `..` nor `%`. The
  `%` test refuses any deeper encoding (`%252e`, `%u002e`) at any depth. Auth.js paths contain
  neither, so sign-in and the OAuth callback are unaffected. A refused request loses only the
  Allow and is inspected by the managed groups.
  URL_DECODE + NORMALIZE_PATH_WIN on the prefix was not chosen, for two reasons. It lets the WAF
  resolve the path its own way, so `/api/x/..%2f..%2fauth/signin` would become `/auth/signin` and
  be allowed. It would also cost 60 more WCU.
  The change adds 120 WCU. The web ACL estimate is 1,409 WCU if a `NONE` transformation is free,
  or 1,459 if it costs 10. Either is under the 1,500 WCU base price tier; this estimate has not
  been checked with `CheckCapacity`.
  `scripts/ci/test_waf_allow_scope_down.py` (in `300-validate` and the guard mutation matrix) runs
  every Allow rule's statement tree through a model of the documented transformations. It fails
  if any of 15 must-refuse paths would be allowed, or if a legitimate Auth.js route would not be.
  The 15 include `\auth\..\api`, `/auth/%252E%252E/api/x`, an ordinary `/api/private` and the
  reverse case above.
  The guard also fails on any of the following:
  - a rule missing either `not_statement` (`..` or `%`);
  - a branch that can allow without a positive path test, such as an OR with a header match;
  - an unmodelled statement that inspects the URI path;
  - an action generated by a `dynamic` block;
  - any `dynamic` block in an Allow rule's statement tree, such as a generated OR branch.
  Sources, read 2026-12-21:
  [string match](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-string-match.html),
  [NOT statement](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-not.html),
  [text transformations](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-transformation.html),
  [WCUs](https://docs.aws.amazon.com/waf/latest/developerguide/aws-waf-capacity-units.html).
- **The Bedrock task-role grant now matches the ARNs Bedrock checks
  ([#58](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/58),
  REVIEW.md R-005).** The application inference profile was granted as
  `inference-profile/<name_prefix>-*`, but its real ARN is
  `application-inference-profile/<generated-id>`. So every call through the profile ARN the app
  is given was denied; it is now granted by `aws_bedrock_inference_profile.chat[0].arn`. A call
  routed through a cross-Region or global profile also needs the foundation model in each
  destination Region. That is now granted on `bedrock:*::foundation-model/<id>` and the
  Region-less global ARN, only under a `bedrock:InferenceProfileArn` condition naming this
  deployment's profiles
  ([inference-profile prerequisites](https://docs.aws.amazon.com/bedrock/latest/userguide/inference-profiles-prereq.html),
  read 2026-12-21). A bare system-defined profile ID (`us.`, `eu.`, `apac.`, `jp.`, `au.`, `ca.`,
  `us-gov.`, `global.`) is now turned into an inference-profile ARN instead of a non-existent
  foundation-model ARN. Provisioned throughput on a profile source is refused at plan time. The
  identity module counts the attachment on a new plan-time `attach_task_bedrock_policy`
  (`local.ai_saas` in both workload roots), because the policy JSON is unknown until the profile
  exists. The task role still gets no `aws-marketplace:*`: first-use model access stays a
  one-time owner step, and `210`'s Converse probe is the live acceptance. New guard
  `scripts/ci/test_bedrock_invoke_policy.py`. No model default was added; `CNA_BEDROCK_MODEL_ID`
  still fails closed for `saas`. Not verified against a live account.
- **The migration floor check refuses every unreadable GitHub answer cleanly
  (PR #187 review follow-ups, AWS #168).**
  `check_rollback_schema_floor.py` now also treats `http.client.HTTPException`
  as cannot-verify. That covers a truncated body (`IncompleteRead`) and a
  malformed response, which previously escaped the handled exceptions and
  left only a traceback. It checks that the comparison `status` is a string
  before looking it up, so `{"status": []}` is refused instead of raising
  `TypeError`. As a last line of defence, `main()` turns any unexpected
  exception into the same `::error::` and step-summary refusal that names the
  migration and its consequence, so a traceback is never the only signal.
  New tests cover a truncated body, a protocol error, non-UTF-8 bytes, a
  string or null top level, and list, object, number and boolean statuses,
  plus an unexpected error with valid and with broken floor data. README,
  this changelog and the `210` comment now state that a GitHub Actions re-run
  of a run that started before the check existed does not run it, and that
  "Re-run failed jobs" keeps an earlier `policy-gates` result. Operators
  start a fresh `210` or `220` run from current `main` instead.
- **Review follow-ups to PR #195 (AWS #167, #154, #165).**
  - **WAF portal label rule (#167).** `/api//portal/<token>/%2e%2e/%2e%2e/health`
    evaded both branches. The unnormalised path has no literal `/api/portal/`, and
    normalisation collapsed the path to `/api/health`. The unnormalised branch is now a
    regex match: a path segment `api` followed later by a segment `portal`, with `/`
    or `\` as separators, after URL decoding and lower-casing. Any path that resolves
    to `/api/portal/...` contains that shape, because normalisation only removes
    segments. AWS WAF has no slash-only transformation. The normalised branch now uses
    `NORMALIZE_PATH_WIN`, so a literal or `%5c` backslash is folded too. The rule costs
    63 WCU.
  - **Portal log guard (#167).**
    - It checks the regex literal, with HCL escapes decoded.
    - Its offline model now covers the regex and `NORMALIZE_PATH_WIN`. It adds
      combined slash and dot-segment cases, backslash and `%5c` cases, and
      prefixes that must not match.
    - `record_fields` string literals are HCL-unescaped, so
      `"\u0063s-uri-stem"` is caught. An undefined escape is refused, and so is a
      list followed by more expression.
    - The edge log bucket's `noncurrent_days` must be a literal 1.
    - The WAF logging configuration must have exactly one filter: DROP, with a
      single label condition and no action condition.
    - Its `resource_arn` must be the same web ACL's `.arn`.
    - The mutation matrix adds a literal-prefix regex and a 30-day noncurrent
      expiry.
  - **Diagram egress guard (#154).** A bare `draw.io` or `diagrams.net` in a CSP
    source list (`frame-src 'self' draw.io;`, `connect-src DRAW.IO`) and a quoted
    `"draw.io"` allow-list entry are now caught. Prose is not.
  - **320 test (#165).** The step-summary check now starts at its own heading, so
    the notice cannot satisfy it.
  - **README (#167).**
    - The edge-log versioning text sits under CloudFront standard logs.
    - It gives the worst case: up to about 2 days past retention, plus lifecycle
      lag.
    - It names the readers: `s3:GetObject` and `s3:GetObjectVersion`.
    - "What is left" adds three unverified items: X-Ray (`enable_xray` defaults
      to true, `url_path = "*"`, 30-day trace retention), core container logs, and
      the `Referer` header on a portal page's subresource requests, which needs
      `Referrer-Policy: no-referrer` from the core.
- **Review follow-ups to PR #186 (AWS #167, #165, #154).**
  - **WAF portal label rule (#167).** `NORMALIZE_PATH` removes dot-segment
    back-references, so `/api/portal/<token>/%2e%2e/%2e%2e/health` normalised
    to `/api/health`. That request was not labelled, and its token-bearing URI
    was logged. The rule now ORs two `uri_path` `CONTAINS "/api/portal/"`
    matches: `URL_DECODE` then `LOWERCASE` without normalisation, and the
    previous `URL_DECODE`, `NORMALIZE_PATH`, `LOWERCASE`. The cost is 70 WCU.
  - **Portal guard (#167).**
    - `test_portal_token_log_protection.py` now checks each branch's exact
      transformation sequence in priority order, and runs an offline model
      over portal URIs that include the review case.
    - The DROP label's account must be the `aws_caller_identity` on the web
      ACL's own `aws.us_east_1` provider, and both roots' alias must be
      `us-east-1`.
    - The 1–7 day default is checked in both workload roots, not only the
      module.
    - `record_fields` is read as a full multi-line literal list. Unresolved
      references such as `local.x` are refused.
    - New self-tests cover reordered priorities, repeated priorities,
      `and_statement`, a wrong account, a wrong region, a long root default,
      and both `record_fields` forms. Two mutation-matrix cases were added:
      dot-segment back-references and the wrong account.
  - **Edge log retention docs (#167).** README no longer presents
    `edge_access_log_retention_days` as a deletion deadline. The bucket is
    versioned, so an expired log stays readable as a noncurrent version for
    about 1 more day, and S3 lifecycle runs asynchronously.
  - **320 notice and step summary (#165).** They now say that `320` publishes
    a direct-S3 portal and issues no `/api/portal/` token, so the run produces
    no 30-day link. That link comes from the appliance UI's own publishing
    flow.
  - **CLI expiry over-statement (#165).** The core CLI's `Expires` (on the
    page and in its output) is publish time plus `--ttl-hours`, later than the
    session's real end, and the CLI has no option to take an explicit expiry.
    The notice, step summary and README now say so and name the time to trust.
  - **Hosted-editor guard (#154).** The guard now also catches wildcard hosts
    (`https://*.draw.io`, `*.diagrams.net`) and bare subdomain hosts as CSP
    lists them (`embed.draw.io`, `embed.diagrams.net`). Prose "draw.io" is
    still not flagged.
- **Both ECS task definitions encoded their containers as JSON strings, which
  would have failed the first plan of every workload root.** The compute
  module wrote `container_definitions = jsonencode(compact([jsonencode(...),
  cond ? jsonencode(sidecar) : ""]))`. `compact` accepts only strings, so each
  container was encoded first and the outer `jsonencode` produced
  `["{\"name\":\"api\",...}"]`, an array of strings. `terraform validate` cannot
  see it (the value is unknown until plan); the AWS provider rejects it once it
  is known. Both are now `jsonencode(concat([merge(...)], sidecar != null ?
  [sidecar] : []))`, a list of objects with the X-Ray sidecar appended only when
  enabled. Proven offline by evaluating both expressions in a provider-less
  configuration (old: array of strings; new: array of objects, with and without
  the sidecar). New guard `scripts/ci/test_container_definitions_shape.py`,
  wired into `300-validate` and the Terraform guard mutation matrix (re-encoding
  the sidecar turns it, and only it, red). Found by the review of AWS #180.
  Cloud-specific; no sibling file changed. Not verified by a plan against AWS.
- **Review fixes to the clone-path change
  ([#61](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/61),
  [#48](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/48),
  [#49](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/49)).**
  A placeholder override no longer passes: `100`'s `check_secret` fails any
  non-empty placeholder in every scope (empty optional overrides still pass,
  because the value is generated), `210` checks all three generated-secret
  overrides for placeholders and floors (database password 8 characters,
  Auth.js secret 32, key exactly 32 bytes of Base64), and both workload roots
  validate the same rules in Terraform. `210`'s OIDC provider check now tells
  `NoSuchEntity` (run the initializer) apart from any other error, such as
  AccessDenied or throttling, which it prints; both fail closed. The preflight
  refuses a non-default `-ProjectName`, because `210` never passes
  `project_name` to Terraform and `imports.tf` would look for `cna-` names; it
  also states that `-SkipGitHub` skips the certificate check. README now says
  an environment must keep its override decision for its lifetime: the live
  values ignore later input, so removing or adding an override diverges
  Terraform's value from the deployed one, and for the credential-encryption
  key a later recreation would make stored credentials undecryptable. It no
  longer promises an `import` row in the value-free approval summary, which
  omits no-op entries. **Upgrade note:** before merging, check every existing
  override secret against the new rules. A short or placeholder-looking value
  now fails `210`, `330`, `350` and `360` at plan time (they fail closed).
  Fixing such a value later diverges from the live value, as described above.
  No environment had been deployed when this landed, because the release
  catalog was empty.
- **`320`'s printed portal link no longer claims a lifetime its signing session cannot give
  ([#165](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/165)).**
  `320` ran `cna publish run --ttl-hours 168` under the default one-hour OIDC role session.
  A presigned URL dies with the role session that signed it, so the "7-day" link stopped
  working within the hour.
  - The lifetime is now the optional repository variable `CNA_PORTAL_LINK_TTL_HOURS`: whole
    hours from 1 to 12 (the STS session ceiling), default 1. A new `Resolve portal link
    lifetime` step validates it and fails closed on anything else.
  - `configure-aws-credentials` now sets `role-duration-seconds` to the same length. If the
    publishing role's `MaxSessionDuration` is shorter, STS refuses and the run fails before
    publishing; a follow-up step names the variable and the role setting.
  - The publish step prints a `::notice::` and a step summary giving the latest time the link
    can still work. That time is the session's issue time plus its duration. The issue time
    is recorded by a new step directly after `configure-aws-credentials`, so the login,
    signature-verification and pull steps in between cannot push it past the real expiry.
  - The `workflow_dispatch` inputs (shared with the Azure sibling), the image-signature step
    and the `COSIGN_VERSION` pin are unchanged.
  - `PublishLinkLifetimeTests` in `test_workflow_regressions.py` pins all of this.

  The 30-day client link remains the web tier's `/api/portal/<token>` route (core #260); the
  README says which link to give clients. The Azure sibling's `320` needs the same variable
  name and contract (its user-delegation SAS can last up to 7 days, so its bound may differ)
  ([Azure #148](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/148)).
- **The client portal token is kept out of WAF logs, and edge access logs expire sooner
  ([#167](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/167)).**
  The 30-day portal link `GET /api/portal/<token>` (core #260) carries a bearer token in
  the URL path, and every access log that records the path stored it.
  - **WAF:** a new priority-0 `Count` rule (`portal-token-path-label`, about 40 WCU) labels
    any request whose URL-decoded, normalised, lower-cased path contains `/api/portal/`. The
    WAF logging configuration gains a `logging_filter` that drops every record with that
    fully qualified label and keeps everything else. Blocked portal requests are dropped too,
    because redaction applies to every record, not one. The rule has request sampling off;
    its CloudWatch metric stays on.
  - **CloudFront:** legacy standard logs cannot leave out the path. The edge log bucket now
    expires objects after the new `edge_access_log_retention_days` (default 7, validated to
    1–30) instead of `log_retention_days` (30). It is declared in the storage module and
    both workload roots. **Applying this shortens retention on existing edge logs.**
  - **ALB:** confirmed there are no ALB access logs.
  - **Guard:** `scripts/ci/test_portal_token_log_protection.py` pins all of this, is
    registered in `300-validate`, and is in the Terraform guard mutation matrix with a new
    case.

  Standard logging v2 field selection is the recorded follow-up. Remaining exposure, and the
  response to it (revoke the token), are in the README. Not applied or verified in an
  account. Cloud-specific; no sibling file changed.
- **The ECS task execution role could not write to the CMK-encrypted container
  log groups (board AWS ARCH-14,
  [#83](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/83)).**
  The awslogs driver calls `PutLogEvents` as the execution role, which held
  only `kms:Decrypt` on the platform key plus `AmazonECSTaskExecutionRolePolicy`
  (no KMS). CloudWatch Logs documents that a caller writing to a log group
  encrypted with a customer managed key "needs additional AWS KMS permissions"
  ([Encrypt log data in CloudWatch Logs using AWS KMS](https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-log-data-kms.html),
  Step 3, retrieved 2026-12-21, re-checked 2026-12-26). `ecs_task_execution_secrets` in
  `modules/identity` gains `UseCmkForEncryptedLogGroups`: `kms:Encrypt`,
  `kms:ReEncrypt*`, `kms:Decrypt`, `kms:GenerateDataKey*`, `kms:Describe*` on
  `aws_kms_key.this.arn` only, with `StringEquals kms:ViaService =
  logs.${data.aws_region.current.name}.amazonaws.com`. It is deliberately not
  also conditioned on `kms:EncryptionContext:aws:logs:arn`: the page documents
  that context for the logs service-principal grant (the key policy already
  uses it), not for the caller grant, and `DescribeKey` carries no encryption
  context, so the condition would fail closed and drop every log line. The key
  policy's `EnableIamUserPermissions` statement delegates to IAM, and the
  deploy boundary's `ServiceCeiling` allows `kms:*`, so neither caps the grant.
  `test_kms_key_policy.py` now pins the statement (exact actions, the one key,
  exactly one `StringEquals` `kms:ViaService` value naming the module's
  `data.aws_region` Region, and no KMS action other than `kms:Decrypt` granted
  elsewhere without the condition), and `test_terraform_guard_mutations.py` gains two cases —
  the condition dropped and the resource widened to `*` — each turning only
  that guard red. Two guard gaps from the PR #192 review are closed:
  `cmk_iam_grant_problems` now ignores conditioned statements, so the
  logs-scoped `kms:Decrypt` cannot stand in for the unconditioned
  `DecryptWithCmk` grant the secrets need; and the check for KMS actions
  outside the `kms:ViaService` statement now matches IAM action names
  case-insensitively and allows only the literal `kms:Decrypt` there, so
  partial wildcards such as `kms:Gen*` and non-family actions such as
  `kms:CreateGrant` go red. The PR #220 review closed four more: the guard
  strips comments first (a commented-out condition or grant is none), refuses
  a document composed with `source_policy_documents` /
  `override_policy_documents`, reports an interpolated `effect` or `actions` as
  CANNOT VERIFY, and requires the Region interpolation to be a
  `data.aws_region` reference. Five more mutations (`DecryptWithCmk` removed,
  an unconditioned `kms:Gen*`, `KMS:generatedatakey` and `kms:CreateGrant`,
  and the condition wrapped in `/* */`) prove each fires. Not verified live: on the first deploy confirm a container
  line actually lands in its `/ecs/<name_prefix>/…` group. Related to AWS
  R-011 ([#64](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/64)):
  IAM least privilege still awaiting account-backed verification; the deploy
  role is unchanged.
- **The production approval gate could never pass, because `github_token` is
  minted per job
  ([#169](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/169),
  notified from [Azure #126](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/126)).**
  [#166](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/166)
  split the production deploy so that `apply_platform` publishes a SHA-256
  fingerprint of the final workload plan and `apply` re-plans and refuses
  anything that does not fingerprint to it. `scripts/ci/plan_fingerprint.py`
  hashed `plan["variables"]` wholesale, and both jobs run their own
  `Generate GitHub App Token` step, so each passed a different
  `TF_VAR_github_token` into its own plan. `terraform show -json` records
  every root variable's value in `variables`, `sensitive = true` ones
  included — `sensitive` suppresses printing, not the JSON document — so the
  two digests could never match and `210` failed at *Refuse a workload plan
  the approval did not cover* on every run that reached the gate — `dev` as
  well as `prod`, since both jobs run for either environment. It failed
  closed, so nothing unapproved was ever applied; but a gate that fires on
  nothing real is a gate that gets removed.

  The mechanism is ported unchanged from the Azure appliance's
  [PR #128](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/128):
  `PLAN_NEUTRALISED_VARIABLES`, set identically in both plan steps, replaces
  each named variable's value with a stable `<neutralised:NAME>` token — in
  its own `variables` entry and as a substring anywhere else in the hashed
  material — before hashing, and the published step summary names what the
  digest does not cover. Values shorter than seven characters are replaced
  only in their own entry, never substituted across the document.

  AWS folds out **`github_token` alone**. Azure additionally folds out
  `deploy_runner_ip`; this appliance declares no such root variable and must
  not grow one, and `scripts/ci/test_workflow_regressions.py` now asserts
  that too. Everything else the two jobs pass comes from `vars`, `secrets`,
  `inputs` or an earlier job's output and is identical in both, and the two
  `Terraform plan (workload) — post-platform` steps remain byte-identical
  down to their `env:` blocks. A future time- or runner-derived input is to
  be pinned once by the publishing job and adopted through a job output, not
  added to this list: pinning preserves the binding, folding out weakens it.

  AWS adds one hardening the sibling does not yet carry: the token is an
  unescaped sentinel, so a planned attribute whose value is literally
  `<neutralised:github_token>` would have fingerprinted the same as one
  carrying the real token — two different plans, one digest. The script now
  refuses such a plan outright rather than publishing a digest two plans
  could share. Nothing plans that value today; it costs nothing and it stays
  free for whoever later adds a `github_*` resource.

  New guards: both steps must name exactly the same fold-out list (a drift
  that would make the two digests cover different material while still
  reporting green), the list read from the workflow must be `github_token`
  and nothing else, the two jobs' **job-level `env:`** and their *Resolve
  Terraform backend targets* steps must match as well as the plan step —
  several `-var` values come from outside the step the old guard compared —
  two plans differing only in the token must fingerprint alike, a real change
  (a different value, action, variable or resource) must still break the
  gate, and a plan carrying the sentinel is refused.

  What the fold-out costs, recorded in the script's own docstring: the
  variable's entry is rewritten whatever its type, so the digest is blind to
  that one variable's presence, type and value together; and the
  cross-document substitution is length-gated rather than structure-aware, so
  folding out a short structured value (a region, an account id) would erase
  it from every ARN and tag embedding it. Both are fine for an opaque
  per-job token that reaches no attribute, and neither is fine for an input
  that identifies a resource.

  The two appliances' copies of `plan_fingerprint.py` are **not**
  byte-identical after this change (each docstring argues from its own
  appliance's inputs), so neither is added to
  `scripts/ci/sibling_shared_files.py`, which stays at eleven files.
- **The shared rollback resolver's docstring described a two-reference
  condition that has been a three-reference condition since
  [#136](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/136)
  ([#160](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/160),
  paired with [Azure #120](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/120)).**
  `scripts/ci/resolve_rollback_target.py` said it runs "only when BOTH
  previous_api_image and previous_web_image were left empty", and `210`'s
  precedence comment repeated it. `previous_migrator_image` joined that
  condition when the rollback was made fail-closed, so a `workflow_call`
  passing the migrator alone is refused rather than silently displaced —
  which was the point of that change. Nothing behaved wrongly; the prose
  understated the condition it described, which is how the next reader forms
  a wrong model of when the resolver runs.

  The resolver is kept **byte-identical** with the Azure appliance, so
  correcting it moves the shared hash and the two repositories had to change
  together: `920871d3…` → `b4fac321…` (the fail-closed fix) → **`d42dd9a0…`**
  (this change), verified equal in both checkouts after the edit. `210`'s
  comment is not shared; each appliance cites its own issue number. Nothing
  enforces that byte identity, which is
  [#159](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/159).

- **The sentinel-collision command-line test passed vacuously under an
  uncaught exception
  ([#171](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/171)).**
  `test_the_sentinel_refusal_reaches_the_command_line` asserted exit code 1,
  empty stdout and the words `fingerprint alike` in stderr. An uncaught
  `SentinelCollision` also exits 1 with empty stdout and a traceback that
  names those words, so deleting the `except SentinelCollision` handler in
  `main()` would have left the guard green while the `::error::` annotation a
  reviewer reads was replaced by a raw traceback. The test now also requires
  stderr to start with `::error::` and to contain no `Traceback`, matching the
  Azure appliance's assertions, and a new mutation test
  (`test_the_sentinel_guard_fails_when_the_handler_is_removed`) copies the
  tree, deletes the handler, and asserts that the guard goes red. The
  cross-repo drift half of #171 is left open for shaping, as the issue asks.

### Added
- **The files shared byte-identically with the Azure appliance are named, and
  guarded
  ([#159](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/159)).**
  Eleven files here are copies, not originals: the same bytes at the same path
  in the sibling appliance. Exactly one of them said so anywhere
  (`scripts/ci/resolve_rollback_target.py`, in a closing docstring line), the
  Azure appliance guarded that marker and this repository did not — so the
  marker could be deleted from this copy with every check green, and the next
  person would have had nothing telling them the file was shared at all. The
  other ten had no statement and no guard to begin with.

  Two things land. First the missing half of the sibling's guard:
  `test_workflow_regressions.py` gains
  `test_the_shared_resolver_still_carries_its_byte_identity_marker`, worded
  close to Azure's so the two are comparable at a glance. Second, and the
  reason a marker guard is not enough — it proves the sentence is still there,
  never that the bytes still match — `scripts/ci/sibling_shared_files.py`
  records all eleven paths with the SHA-256 each must hash to (CRLF
  normalised to LF, so a Windows clone computes the committed value) and the
  evidence that each is shared. The digests are written in groups of four,
  which carry no meaning: an unbroken 64-character hex string is a
  `HexHighEntropyString` finding for the gating detect-secrets job, and the
  alternatives were a `.secrets.baseline` row or a wider `exclude:` in the
  hook. Neither is right for this — the baseline holds hand-audited false
  positives and is worth less for every row that is not one, the exclude list
  is the scanner's path scope, and the digest of a file anyone can read is not
  a secret. Grouping loses no bits and keeps the value readable.
  `scripts/ci/test_sibling_shared_files.py` gates it in `300-validate`, and
  refuses four things besides a changed digest: a manifest whose row count no
  longer matches the number stated in `CLAUDE.md`, in the manifest's docstring
  and in the `300-validate` step comment — without that, deleting one
  four-line row removed a file from coverage for good with every check green —
  a marker-carrying file dropped from the manifest, an empty manifest, and a
  marker search that read fewer files than it should have.

  **What this catches:** an edit to a shared file by someone who did not know
  it was shared. That build now goes red here, offline, with a message naming
  the sibling repository. **What it cannot catch, and is not reported as
  catching:** divergence itself. Nothing running inside this repository can
  see the Azure appliance's bytes, so an editor who changes a shared file
  *and* updates the digest, but opens no sibling pull request, still diverges
  and this guard still passes. What the manifest buys there is reviewability:
  divergence now requires an explicit one-line diff carrying the new digest,
  the identical line must appear in the sibling's copy of the same file, and
  comparing two pull requests becomes comparing two hex strings instead of two
  files.

  **The remaining gap was left open deliberately.** Closing it needs something
  that reads the sibling, and both ways of doing that were weighed and
  declined here rather than built. A scheduled workflow that fetches the
  sibling's blob is the shape of the core's `370-registry-cleanup`: thirteen
  runs, zero successes, seven reporting green while skipped, noticed by
  nobody — a scheduled check with no working notification path is worse than
  no check, because it reads as coverage. A gating cross-repository read in
  `300-validate` would work, and is the only thing that would make parity
  provable in CI, at the price of making every pull request here depend on a
  token's scope over a second repository and on that repository being
  reachable; fail-closed then means an expired token or a GitHub incident
  blocks merges here over a property that changes a few times a year. That
  trade is a human decision and is on the board, not taken in this change.

  Until then the real comparison is one offline command for whoever holds both
  checkouts, which `CLAUDE.md` already describes as the normal way this
  repository is worked: `python3 scripts/ci/sibling_shared_files.py --sibling
  ../Work-Cloud_Network_Azure_Appliance`. It reads the sibling's `origin/main`
  rather than its working tree (`--sibling-ref` overrides) and prints which
  revision each side came from: parity is a property of the two `main`
  branches, and a dirty or mid-rebase clone otherwise gives false reds — or,
  in the direction that matters, an unpushed local revert there gives a false
  green. It fails closed in the way the scheduled check would not. A missing
  sibling path, a missing file there, a revision that does not resolve or a
  partial comparison is a non-zero exit. So is a sibling that is **this**
  repository, or any tree that carries no remote naming the Azure appliance:
  before that refusal existed, `--sibling .` printed "11 shared files match
  the sibling checkout byte for byte" and exited 0, both sides being one side.
  And `--write` is now mutually exclusive with `--sibling`, because it
  returned 0 before any check ran.

  Those four refusals, and the row-count guard above, come from an adversarial
  review of this change that executed the holes rather than reasoning about
  them. The self-comparison one is the fifth instance in this project of a
  check reporting success over nothing.

  **It has already fired on a real change.** Pointed at the sibling the first
  time, it reported the AWS #160 / Azure #120 docstring edit as a live
  divergence. Both halves then merged (AWS `c9238c7`, Azure `a8e62fb`), this
  branch rebased, and the guard went red on the resolver's moved digest — the
  merge-order consequence this design predicts. One row was updated to
  `d42dd9a0…51a4` after confirming, file by file against the sibling's
  `origin/main`, that exactly one of the eleven had changed and that both
  repositories agreed on its new value.

  No core ↔ appliance contract item changed. This is shared surface, so
  sibling and core notification issues are open; the manifest and its guard
  are to be mirrored into the Azure appliance.
- **The Terraform root list is discovered, not written twice
  ([#149](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/149),
  mirroring [Azure #109](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/109)).**
  `300-validate.yml` enumerated `dev/platform dev/workload prod/platform
  prod/workload` in a shell `for` loop while the AWS #138 lock-file guard
  discovered the roots from the tree. Two authoritative lists of the same
  thing with nothing reconciling them: a new `environments/<env>/<stack>`
  would have been *required* to carry a `.terraform.lock.hcl`, because the
  guard discovers it, and never `fmt`-checked or `validate`d, because the loop
  did not know it existed — the weaker treatment, applied silently, with the
  build green. No defect today; the same shape as the `COSIGN_VERSION` pin
  that sat a release behind inside a job's `env:` while every guard passed.

  Discovery now lives in `scripts/ci/tf_source.py`
  (`terraform_source_directories`, `local_module_directories`,
  `terraform_roots`), beside the file discovery and comment classifier already
  there, and `scripts/ci/terraform_roots.py` is how a shell reaches it.
  `.tf.json` counts: Terraform loads it exactly like `.tf` and it matches no
  `*.tf` glob, and the integrity guard can only refuse a directory discovery
  has seen. The CLI prints repository-relative posix paths, LF-separated
  whatever the platform, and **exits 1 with empty stdout when nothing is
  discovered**, so a caller looping over an empty list cannot validate nothing
  and report success. `--with-tests` narrows the list to roots carrying a
  `*.tftest.hcl` suite; none does here yet, so no step reads it.

  `300-validate.yml`'s validate step reads that output; the `fmt` step stays
  `-recursive` and needs no list. The duplicate discovery and the local
  `strip_hcl_comments` in `test_workflow_regressions.py` now delegate to
  `tf_source`; no assertion was weakened or removed.

  The guard that used to parse the `for root in` loop out of the YAML was
  replaced by one that **measures**: it runs the step's own shell body against
  a `terraform` stub that records its arguments, and requires the set of
  `-chdir=` directories the step actually reaches to EQUAL the discovered set.
  A second hardcoded list that agreed today would pass a textual check; it
  does not pass this one. A ninth check keeps `fmt` recursive. Six new cases
  in `scripts/ci/test_terraform_toolchain_pin_mutations.py` prove it, including
  the pair that is the acceptance criterion: a new root carrying its lock file
  with the old hardcoded loop restored must go red, and the same new root with
  the workflow untouched must stay green.
- **Encryption in transit on the web → api hop, written and gated off; the ALB
  hop recorded as cross-repo
  ([#75](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/75)).**
  Two hops inside the VPC were plain HTTP. The owner's answer was "fix now,
  would prefer HTTPS", and the two hops turned out to need opposite treatments.

  **web → api, over ECS Service Connect — implemented, off by default.** This
  is the hop that carries the `CNA_API_TOKEN` bearer token, so it is the one
  that mattered. Private subnets and `aws_vpc_security_group_ingress_rule.app_to_api`
  decide *who can reach* the api port; they do not encrypt what crosses it, and
  a VPC traffic mirror or a compromised sidecar in either task reads the token
  in clear. `infra/terraform/modules/compute/service_connect_tls.tf` now
  provisions an AWS Private CA (self-signed root), an ECS infrastructure role
  carrying
  `AmazonECSInfrastructureRolePolicyForServiceConnectTransportLayerSecurity`,
  and a `tls` block on the api service's Service Connect `service` block.

  Every resource counts off `var.enable_service_connect_tls`, which **defaults
  to `false`**, because a private CA bills from the moment it exists: $50 per
  private CA per month in short-lived certificate mode plus $0.058 per
  certificate (<https://aws.amazon.com/private-ca/pricing/>, read 2026-12-12).
  The module always asks for `SHORT_LIVED_CERTIFICATE`, the mode AWS recommends
  for Service Connect; general-purpose mode is $400 per CA per month for no
  benefit here. No customer-managed KMS key is created — ECS uses an AWS owned
  key, which costs nothing extra and needs no key policy.

  **No application or image change is needed.** The Service Connect proxy
  sidecar terminates TLS, not the container, so `CNA_API_INTERNAL_URL` stays
  `http://api:<port>`: that scheme names the hop from the api container to its
  *own* proxy, inside one task, which is never on the wire. The provider schema
  agrees — `tls` exists only under a Service Connect `service` block, and the
  web service is client-only and has none.

  **Flipping the flag was not sufficient on its own, and the README said so.**
  The deploy role and its permissions boundary carried no `acm-pca` grant and
  no `iam:PassRole` to `ecs.amazonaws.com`, so an apply with the flag set
  failed with `AccessDenied` until both were widened in
  `scripts/Initialize-CnaAwsGitHubSecrets.ps1` and
  `infra/terraform/modules/identity/main.tf` together. That widening enlarges
  the deploy role's blast radius and was deliberately left as a separate
  decision rather than granted quietly by a flag that was off. *Superseded
  later in this same unreleased set — see "Service Connect TLS turned on in
  both workload roots" under Changed, which makes both grants and turns the
  flag on.*

  **ALB → web — not fixable here.** For the ALB to speak HTTPS to the web
  tasks the core `cna:web-*` image would have to terminate TLS. That is a core
  change and reaches both appliances, so it cannot land in this repository
  alone. The target group and its health check stay `HTTP` **on purpose**:
  pointing an HTTPS target group at a container that serves plain HTTP gives an
  ALB whose health checks never pass and Terraform that reads as fixed — the
  same silently-ineffective-hardening trap `test_cloudfront_viewer_tls.py`
  records for the viewer TLS floor.

  `scripts/ci/test_service_connect_tls.py` (54 cases at the time; 57 after the
  Changed entry below) pins all of it: the
  gate's default and its price in the description, the CA's `usage_mode` and
  its required `AmazonECSManaged` tag, that no resource slips the gate and no
  `aws_acmpca_*` resource lives outside the one gated file, the `tls` block's
  wiring, the role's permissions boundary, **and the two hops that must stay
  plain**. Twelve mutations of the real tree were executed against it and all
  twelve were caught. Nothing here has been applied: no plan, no AWS call, and
  the flag has never been true in an account.

### Changed
- **Runtime secrets that can be generated are generated (AWS R-008,
  [#61](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/61)).**
  Each workload root's new `secrets.tf` generates the RDS master password,
  the Auth.js secret and the 32-byte credential-encryption key, and the
  existing runtime module writes them to Secrets Manager under the platform
  key, so no person handles them. `CNA_POSTGRES_ADMIN_PASSWORD`,
  `CNA_NEXTAUTH_SECRET` and `CNA_CREDENTIAL_ENCRYPTION_KEY` become optional
  overrides; a non-empty override still wins, so an existing environment
  replaces nothing, and every affected secret version already ignores later
  input changes. `100` now checks those three as optional and still requires
  the externally issued `CNA_ENTRA_CLIENT_SECRET`, `DOCKERHUB_TOKEN` and the
  GitHub App secrets; `000` no longer requires the PostgreSQL password it never
  used; `210` accepts an absent password override. A supplied key must be
  standard Base64 of exactly 32 bytes. RDS-managed master passwords are the AWS
  pattern but are documented, not adopted: their rotation would break the
  core's static `DATABASE_URL` until a core change lands.
- **Service Connect TLS turned on in both workload roots, and the deploy-role
  blocker that stood in its way removed
  ([#75](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/75)).**
  The entry above shipped the web → api encryption gated off, because turning
  it on bills money and because widening the deploy role is a security
  decision that belonged with the cost decision. The owner took both on
  2026-12-13 and chose **on by default**.

  **What it costs, and who pays.** `$50 per private CA per month`, **per
  deployed appliance**, plus `$0.058` per certificate, charged to whoever
  operates that appliance — for a customer deployment that is the customer,
  not CBTS (<https://aws.amazon.com/private-ca/pricing/>, read 2026-12-13).
  The first private CA in a Region is free for 30 days. A deployment that does
  not want the charge sets `enable_service_connect_tls = false` in its own
  tfvars, which leaves the `CNA_API_TOKEN` bearer token crossing the hop in
  clear inside the private subnets. The README says all of this where an
  operator will read it, and `test_service_connect_tls.py` fails the build if
  it stops saying it.

  **Why on by default rather than opt-in.** The token on this hop is a bearer
  credential: whoever reads it holds full API access until it is rotated. And
  the Azure appliance encrypts the equivalent hop at no extra cost, so an
  opt-in here would let the two clouds drift apart on security posture by
  accident. Both workload roots now default to `true`; the compute module's
  own default stays `false`, because a shared module that provisions a
  billable resource when a caller omits an argument is a trap.
  `test_service_connect_tls.py` asserts that asymmetry in both directions — a
  module drifting to `true` is a surprise bill, a root drifting back to
  `false` silently undoes this decision — and grew from 54 cases to 57. No
  case was removed.

  **The deploy-role grant, least-privileged.** `acm-pca` is **thirteen named
  actions, not `acm-pca:*`**: `CreateCertificateAuthority`,
  `DescribeCertificateAuthority`, `UpdateCertificateAuthority`,
  `DeleteCertificateAuthority`, `GetCertificateAuthorityCsr`,
  `GetCertificateAuthorityCertificate`,
  `ImportCertificateAuthorityCertificate`, `IssueCertificate`,
  `GetCertificate`, `RevokeCertificate`, `ListTags`,
  `TagCertificateAuthority` and `UntagCertificateAuthority`. Each is required
  by a specific resource in `service_connect_tls.tf`; the per-resource
  derivation is in the `InfraManagement` statement's comment, from the AWS
  Service Authorization Reference for `acm-pca` and from hashicorp/aws's own
  provider source, both read 2026-12-13. The deliberate omissions are the
  "Permissions management" actions `CreatePermission`, `PutPolicy`,
  `DeletePolicy` and `DeletePermission`, which can share a private CA with
  another AWS account. `iam:PassRole` gains `ecs.amazonaws.com` — the ECS
  *service* principal that the infrastructure role trusts — inside the
  existing `iam:PassedToService` condition and still scoped to
  `role/<name_prefix>-*`, which is the exact statement shape AWS publishes in
  "Amazon ECS infrastructure IAM role". The same thirteen actions go into the
  permissions boundary, which caps both the deploy role and the infrastructure
  role it creates; `acm-pca:*` was rejected there too, for the cross-account
  sharing power it would hand every bounded role.

  Both copies of the grant moved together, as
  `scripts/ci/test_deploy_role_least_privilege.py` requires, and that guard
  was **not** relaxed to accommodate them: the one allow-list it keeps for
  deliberate widenings gained `ecs.amazonaws.com` with the resource that
  justifies it, and its `terraform console` size calibration was re-measured
  (`deploy_write` 3183 → 3632, `deploy_iam` 3690 → 3710, both well under
  AWS's 6144-character managed-policy limit). No assertion was weakened or
  removed.

  **An appliance bootstrapped before 2026-12-13 must re-run
  `scripts/Initialize-CnaAwsGitHubSecrets.ps1`** for that environment before
  the first apply with TLS on. The permissions boundary is created by that
  script and never by Terraform — a principal that can rewrite its own ceiling
  has no ceiling — so an older boundary caps the new grant away and the apply
  fails on `acm-pca:CreateCertificateAuthority`.

  **Both plaintext hops are untouched.** `api_internal_url` stays `http://`
  (the Service Connect proxy terminates TLS; the application talks to its own
  sidecar) and the ALB target group and health check stay `HTTP` (blocked on a
  core web-image change, core #251). Both remain pinned by the guard.

  **Still unproven against a live account.** No apply here has watched a
  certificate issued or a handshake succeed, and the `http://`-stays-`http://`
  claim is assembled from three separate AWS statements plus the provider
  schema, never stated by AWS in one sentence. The README now carries the
  concrete dev check — CA `ACTIVE` and an `ecs-sc!` secret per service,
  CloudTrail `AssumeRole` with `roleSessionName` `ECSServiceConnectForTLS`
  followed by `IssueCertificate`, and the web → api call still working end to
  end. **Apply and verify dev before any customer deploys prod.**
- **The Foundry recommendation agent is addressed by name, not by id, and a
  guard keeps the old spelling out of this appliance
  ([#145](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/145)).**
  The core migrated `cna/ai_engine/foundry_agent_client.py` from the
  `azure-ai-projects` 1.x "Agents (classic)" surface to the 2.x OpenAI
  Responses protocol (core CORE #228). 2.x resolves a Foundry agent through
  its **name**; there is no lookup that takes an `asst_...` id. The variable is
  therefore `FOUNDRY_RECOMMENDATION_AGENT_NAME`, and its value is an agent
  name. The core still reads `FOUNDRY_RECOMMENDATION_AGENT_ID` as a deprecated
  alias so a deploy that already sets the old key keeps working; it is not a
  spelling anything new may use.

  **Nothing was renamed here, because nothing here injects it.**
  `git grep -i FOUNDRY` on `main` returns eight hits and not one of them is a
  variable: two README rows and one `modules/ai/main.tf` comment describing
  Azure's AI Foundry as the counterpart to Bedrock, three VPC/private-endpoint
  comments in `environments/{dev,prod}/platform/main.tf` saying which Azure
  resource the AWS endpoint mirrors, one line of
  `scripts/ci/update_apply_evidence.py` help text, and one historical CHANGELOG
  entry. The runtime environment this appliance's Terraform injects
  (`environments/{dev,prod}/workload/locals.tf`) is `CNA_AI_MODE`,
  `CNA_APPLIANCE_CLOUD`, `CNA_AI_ENGINE_DEFAULT`, `CNA_BYO_AI_PROVIDERS`,
  `CNA_BEDROCK_MODEL_ID`, `CNA_BEDROCK_INFERENCE_PROFILE_ARN` and the image
  and credential keys — no `FOUNDRY_*` at all. Foundry is an Azure service and
  the enrichment path is Azure-only; the sibling rename is
  [Azure #106](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/106).

  So the change is the part that outlives the finding. A rename that cannot be
  performed today is a rename that gets performed wrongly tomorrow, by whoever
  adds the Foundry path here and copies the spelling out of an old core commit
  or an LLM's memory of the 1.x API. `CLAUDE.md`'s runtime-contract section now
  records the name-not-id rule, and
  `scripts/ci/test_workflow_regressions.py::FoundryRecommendationAgentVariableTests`
  fails the build if any `.tf`, `.tfvars`, `.hcl`, `.yml`, `.yaml`, `.sh`,
  `.py`, `.json` or `.ps1` file under `infra/`, `.github/` or `scripts/`
  spells the variable anything other than `..._NAME` — `_ID` included. The
  guard asserts it read more than fifty files before concluding they were
  clean, so it fails rather than passes if its own scan ever goes empty, and a
  second case pins the regex against both spellings so the assertion cannot rot
  into a no-op. Markdown is deliberately out of scope: `CLAUDE.md` and this
  entry have to be able to name the legacy key in order to explain it.
- **The Terraform CLI pin moves from six workflow `env:` blocks into one
  composite action, and calling `hashicorp/setup-terraform` directly becomes
  a build failure
  ([#146](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/146)).**
  [#138](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/138)
  pinned the CLI here with a workflow-level `env: TERRAFORM_VERSION` declared
  in six workflows and read at all eight `setup-terraform` uses; the Azure
  appliance fixed the same bug hours later
  ([Azure #97](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/97))
  with a composite action. `CLAUDE.md` says the two appliances are
  structurally identical, so one of the shapes had to go, and the composite
  is strictly the better of the two — not for tidiness:
  1. **It is a floor, not an agreement.** Under the `env:` form, a job added
     next year that simply omitted `${{ env.TERRAFORM_VERSION }}` installed
     whatever `latest` was that morning, and no guard could complain: a check
     can only inspect the uses that are there. The guard now forbids
     `hashicorp/setup-terraform` outside the one composite, so the only way to
     install Terraform is the way that is pinned.
  2. **One literal, not six**, and the installer's SHA pin and
     `terraform_wrapper: false` stop being repeated at eight call sites. This
     repository has already paid for the repeated-pin mode: `COSIGN_VERSION`
     is pinned across eight files and `320`'s copy sat in a job's `env:` and
     drifted a release behind while every guard stayed green.

  `.github/actions/setup-terraform/action.yml` holds the SHA-pinned
  `hashicorp/setup-terraform`, `terraform_version: 1.17.3`,
  `terraform_wrapper: false` and a "Record which Terraform ran" step, so every
  job's log says which CLI produced its evidence rather than which one was
  asked for. All eight call sites become `uses: ./.github/actions/setup-terraform`
  with no `with:` block; each was checked to have an `actions/checkout` before
  it in the same job, because a local composite action is resolved from the
  checked-out tree. The six now-unused `env: TERRAFORM_VERSION` entries are
  gone, and with them the whole `env:` mapping in `000` and `300`, where the
  pin was its only key.

  The guard section in `scripts/ci/test_workflow_regressions.py` keeps its
  five lock-file and root checks unchanged and replaces the two pin checks
  with three: nothing but the composite calls the upstream action (a
  comment-stripped text sweep over every workflow of either suffix and every
  local action, so a shape the YAML walker does not model is still caught);
  the composite pins the installer to a SHA and the CLI to an exact `x.y.z`,
  disables the wrapper and records the version; and every call site passes no
  `with:` and has a checkout before it. The twenty-six mutations move to
  `scripts/ci/test_terraform_toolchain_pin_mutations.py` as twenty-nine,
  gaining the direct call from a workflow, from a `*.yaml` workflow and from
  a second composite action, the composite dropping its version, pinning a
  range, leaving the wrapper on, stopping recording and being deleted
  outright, a call site that passes a version or loses its checkout, two roots
  disagreeing on which provider `aws` is, and a module call commented out in
  both spellings — which promotes the called module to an unlocked root that
  300's validate loop never visits. The UNMUTATED control stays first: a guard
  that fires on a correct tree is itself a failure, and the control is what
  makes each mutation's red attributable rather than incidental. The whole set
  is still replayed against an all-LF and an all-CRLF copy of the tree.

  `required_version` and the four root `.terraform.lock.hcl` files are
  untouched. `300-validate` gains one step for the new suite. Nothing in the
  core ↔ appliance contract items 1–5 is affected, so the core needs no
  notification; this is appliance CI only.

### Fixed
- **A rollback could target the release it was launched to get away from: a
  corrupt `latest.json` made the resolver fail open, and a pointer left by an
  earlier rollback made its exclusion a no-op
  ([#136](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/136),
  mirrored in
  [Azure #96](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/96)
  by
  [Azure PR #117](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/117), already merged).**
  `scripts/ci/resolve_rollback_target.py` excludes the currently deployed
  release by reading `.deployment-catalog/<env>/latest.json`. Two ways that
  failed, both ending in the same place — the rollback redeploys the release
  the operator is escaping from, finishes green having changed nothing, during
  the incident it was called for, on prod after a human has spent a `hub`
  approval, with the run summary reporting a clean catalog resolution.
  - **Fail open on a corrupt pointer (the reported defect).** `load()` returns
    `None` both for "the file is absent" and for "the file is present but
    unreadable", and the warning was guarded by `current is not None`, so it
    fired for exactly one of the ways the pointer can fail. A truncated, empty,
    half-written or syntactically broken pointer — and one that parses to `{}`,
    to `null`, or to something that is not an object — left **every** record
    eligible and printed nothing. The newest qualifying record then won, which
    after a successful `210` is normally the release already running.
  - **An exclusion that excluded nothing.** `210`'s "Persist release catalog
    entry" step has no `deploy_mode` condition and the manifest carries
    `deploy_mode: $DEPLOY_MODE`, so a successful **rollback** also overwrites
    `latest.json` — with a record whose run id is newer than every release in
    the catalog. Excluding "at or above the pointer's run id" then excluded
    nothing at all, and the second rollback of an incident resolved the
    release the first one escaped from while reporting that it had excluded
    the deployment running now. The running release is now identified by the
    **images** the pointer carries: a `release` pointer is its own answer, and
    anything else is matched to the release record carrying the same api and
    web references (the newest, when a release was deployed twice). A record
    that deploys those same images is never eligible either, whatever its run
    id.
  - **Every unknown state now refuses instead of guessing.** Absent,
    unreadable, not an object, no usable `workflow_run_id`, or images no
    release record carries: the resolver exits 1, names which state it hit,
    and says why resolving anyway would be worse than stopping.
  - **The refusal keeps rollback available, and cheap.** The resolver only runs
    when the `previous_*` references were left empty; naming
    `previous_api_image` and `previous_web_image` explicitly never selects a
    target from `latest.json` and never reaches the script, so that route is
    open at every moment. The refusal prints the newest promotion-ready
    candidates with their commits and three pinned references, in the step log
    and in the run summary, and says plainly that the release running now could
    not be identified and may be among them. A mistyped reference is refused
    loudly by `validate_image_ref`; a wrongly inferred one is not refused at
    all.
  - **No override flag and no dev/prod split**, deliberately. An exception is
    how a control comes back off by accident, and a control that behaves one
    way in dev is one the operator first meets in prod.
  - **The exclusion is now visible where the decision is taken.** The resolver
    writes `EFFECTIVE_ROLLBACK_EXCLUDED_RUN_ID` beside the three references,
    and `210`'s rollback summary — written in `policy-gates`, in time for the
    apply gate — says "excluding the release deployed now (run N)". If that id
    is missing while the references came from the catalog, `210` refuses: a
    catalog resolution whose exclusion cannot be shown is the state the defect
    produced.
  - **A `workflow_call` rollback passing only `previous_migrator_image` is now
    refused, not silently displaced** (finding 2 of the same issue). The
    resolver's `if:` in both `policy-gates` and `plan` tested api and web only,
    so that call ran the resolver and `MIGRATOR_IMAGE` took the catalog's
    migrator over the caller's, while the summary said no references were
    supplied. All three `previous_*` references must now be empty before the
    catalog chooses, and the half-filled call hits the existing hard error.
    `previous_migrator_image` is declared on `workflow_call` only and is falsy
    on `workflow_dispatch`, so the dialog's own rollback is unaffected. The
    issue recorded this as latent: `230-image-update.yml`, the only in-repo
    caller of `210`, calls it in `release` mode.
  - Robustness, each with its own guard: a catalog record that parses to
    something other than an object, or whose `validation_checks` is not an
    object, is skipped rather than taking the whole resolution down; a record
    with no api or web reference is not a target rather than a `KeyError` at
    the write; a reference carrying a line break is refused rather than
    written to `$GITHUB_ENV`, where it would define variables for every later
    step of a job holding the deployment session; a reference that is not a
    string is coerced and refused downstream by name rather than raising; the
    catalog glob is sorted, so two records sharing a run id resolve the same
    way every time.
  - Guards: `scripts/ci/test_resolve_rollback_target.py` 20 → 49 tests,
    `scripts/ci/test_workflow_regressions.py` 125 → 128. The two tests that
    pinned the fail-open
    (`test_an_unreadable_latest_pointer_leaves_every_record_eligible` and
    `test_a_latest_pointer_with_an_unreadable_run_id_excludes_nothing`) were
    **inverted, not deleted**: the scenarios they describe are still reachable
    and still need a guard, only the right answer changed.
  - `resolve_rollback_target.py` is shared with the Azure appliance and stays
    byte-identical; `210-deploy.yml`'s resolver condition is shared too. The
    shared file moves from
    `920871d3e007b94b0f38b4bd2982b1a288e842c12578a2f252967685037f0a29` to
    `b4fac321adde4d1513264362d6174017d18db834fefeb15bafbee345fce2bef7`
    (sha256 of the LF form), the hash
    [Azure PR #117](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/117) published.
  - Cross-repo: the Azure half is already merged
    ([Azure PR #117](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/117)), so the
    sibling obligation is met and no new appliance issue is owed. Nothing in
    the core <-> appliance contract items 1-5 changes — no image tag scheme,
    manifest key, dispatch event, runtime variable or signing identity — so
    the core needs no notification. Two gaps stay open for the board, both
    pre-existing rather than introduced here: this repository has no guard
    that the shared resolver keeps its byte-identity marker (Azure has one),
    and the "runs only when BOTH references were left empty" wording in the
    resolver's docstring and in `210`'s precedence comment now understates a
    three-reference condition in both appliances — correcting the docstring
    moves the shared hash, so it needs a paired change.
  - **Not verified:** no `210` run was dispatched and no rollback was performed
    against AWS. The evidence is the two test suites and a mutation probe that
    reverted `210-deploy.yml` and watched the new guards redden.
- **`pre-commit run --all-files` rewrote 120+ untouched files, so nobody ran
  it ([#150](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/150)).**
  Two independent causes, both measured before anything was changed.

  **No ruff configuration existed anywhere** — no `pyproject.toml`, no
  `ruff.toml`, no `.ruff.toml` — so the `ruff` and `ruff-format` hooks ran on
  ruff's built-in defaults, which nothing here had agreed to, and
  `300-validate` ran no ruff at all (`grep -c ruff
  .github/workflows/300-validate.yml` → 0). A hook that gates nothing and
  rewrites the tree is the worst of both.

  **`core.autocrlf` decided the working tree, because there was no
  `.gitattributes`.** The repository's blobs were LF — all 132 of them except
  `.gitignore`, which was 64 CRLF lines out of 66 — but a Windows clone with
  `core.autocrlf=true` smudged every file to CRLF on checkout. `mixed-line-ending`
  and `end-of-file-fixer` then rewrote 130 files back to LF on every run and
  failed the commit, while `git status` stayed clean because the clean filter
  put the LF back before git compared anything. Nothing was ever wrong in git;
  the tree you saw and the tree git saw simply disagreed. The recorded answer
  to that was `git commit --no-verify`.

  Fixed as three things, not one. `.gitattributes` pins every checkout to
  `* text=auto eol=lf`, so the hooks have nothing to convert and a Windows
  checkout and `ubuntu-latest` hold the same bytes; `.gitignore` is renormalised
  in the same commit and is the only content this changes. `ruff.toml` states
  the settings that were already true of the code (`line-length = 100` to match
  the core, `target-version = "py314"`, `select = ["E", "W", "F"]`,
  `ignore = ["E501"]`) — wider than ruff's default set and green on the tree
  as it stands. `300-validate` gains a gating `ruff` job, which runs
  `pre-commit run ruff --all-files` rather than its own `pip install ruff==…`
  so that the hook's `rev:` stays the single pin and the two cannot report
  different results.

  **`ruff-format` was removed rather than configured.** No configuration makes
  a formatter a no-op on code that was never formatted: `ruff format` rewrites
  29 of the 31 Python files at every line length measured from 88 to 200,
  because the differences are structural — it joins hand-wrapped
  comprehensions and splits long calls — not a width setting. The choice was
  to reformat all 29 inside a tooling change, or to stop running a formatter
  this repository never adopted. The hook set no longer claims the tree is
  formatted. Adopting formatting later is `ruff format .` plus a
  `300-validate` step, and `line-length` is already the value it would use.

  Verified by running it: `pre-commit run --all-files` is green on a clean
  clone of the branch with every hook Passed and nothing modified. The seven
  `.gitattributes`-is-absent comments in `scripts/ci/` were corrected; no
  guard assertion changed, and the line-ending normalisation in
  `tf_source.py` and the CRLF mutation suites stay exactly as they were —
  `.gitattributes` governs a checkout, not the text a guard is handed.

- **Four ways past this repository's Terraform guards, each confirmed by
  running it rather than by reading the code
  ([#140](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/140)).**
  Fifteen guards under `scripts/ci/` assert security properties of
  `infra/terraform` by reading the `.tf` files as text. The Azure sibling had
  just found three evasion classes that are properties of that shape rather
  than of Azure ([Azure #83](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/83)),
  and explicitly had not checked ours. All three reached us, and a fourth
  spelling of the first did too. Each was executed against the tree as it
  stood: every one left every guard exiting 0 on a configuration Terraform
  would have applied with the control gone.
  1. **A multi-line `/* … */` comment.** Wrapping an `aws_iam_role`'s
     `permissions_boundary` in one removed it from the configuration while
     `test_deploy_role_least_privilege.py` still read the line as live: its
     `strip_comments` knew only `#`, and the attribute kept its own line, so
     the guard's `^\s*permissions_boundary\s*=` anchor still matched. (The
     one-line spelling was already caught, but only by the accident that
     `/* permissions_boundary` no longer starts the line — not by anything
     that knew it was a comment.)
  2. **`*.tf.json`.** Terraform parses JSON as a first-class configuration
     format; a guard globbing `*.tf` never opens it. An
     `aws_vpc_security_group_egress_rule` to `0.0.0.0/0` on the database
     tier — the exact thing `test_database_tier_network.py` exists to
     refuse — was invisible to all fifteen.
  3. **`override.tf` and `*_override.tf`.** Terraform merges these over the
     files it has already read, so a guard that names `main.tf` asserts
     against values that no longer apply. A `main_override.tf` granting the
     deploy role `"Action": "*"` was invisible to all fifteen.
  4. **`count = 0` and an empty `for_each`.** A resource that is declared and
     never instantiated satisfies every guard that asks whether it is
     declared. `count = 0` on an `aws_s3_bucket_public_access_block` passed
     the whole suite.

  The fixes, in the same order:
  1. **`scripts/ci/tf_source.py` is now the one reader** behind every guard
     that parses the tree. Its comment stripper is quote-, heredoc- and
     block-comment aware, because it classifies each character in one pass
     rather than running a regex: a `"/*"` inside a string literal stays
     code and a `/auth/*` inside a comment stays a comment. The sibling's
     first stripper was a single regex and swallowed whole files on exactly
     those two inputs, which is why they are regression cases here
     (`scripts/ci/test_tf_source.py`). It also normalises line endings on
     every read — neither appliance has a `.gitattributes` and both working
     trees are mixed, so a guard anchored on CRLF is green on Windows and red
     on `ubuntu-latest`.
  2. and 3. **are refused, not parsed.** `tf_source.terraform_files()` raises
     on an override or `.tf.json` anywhere in the tree it is given, so the
     eleven guards whose discovery goes through it now fail closed instead of
     reporting a green tree they had not fully read; and the new
     `scripts/ci/test_terraform_source_integrity.py` fails the build for the
     whole tree once, on behalf of all of them. The appliance writes neither
     format, so refusing is both simpler than a second parser and stronger
     than one — it cannot fall behind what Terraform accepts.
  4. **`test_terraform_source_integrity.py` also refuses a literal
     `count = 0` or an empty `for_each`** on any `resource`, `data` or
     `module` in the tree. An expression such as `count = var.x ? 1 : 0` is
     untouched; only the forms that can never instantiate anything are
     reported, so the rule never guesses.
     `test_refuse_destructive_plan.py` already applied the same rule to the
     deploy-identity resources it protects; this extends it to the tree.

  **`scripts/ci/test_terraform_guard_mutations.py`** is the evidence. It
  writes one evading construct into a sandboxed copy of the tree, runs every
  Terraform guard against that copy, and asserts set EQUALITY between the
  guards that go red and the guards the case names — so a defence that stops
  firing turns its own case red, and one that fires on everything turns every
  other case red at once. It also asserts each failure arrives through the
  named assertion rather than through some unrelated breakage, that an
  unmutated copy is green (otherwise a red proves nothing), that a deliberately
  broken tree does go red (otherwise the runner proves nothing), and that
  every case behaves identically under LF and CRLF. One case is a tree with
  nothing wrong with it — a variable whose default is the string `"/*"` — and
  it must stay green: a reader that over-strips could only pass it by reading
  less of the file.

  Not covered, stated so the next reader does not assume it: none of this runs
  `terraform plan`, so it is a source-tree result and says nothing about what
  is deployed. The guards' own subject-matter assertions are unchanged — no
  existing assertion was weakened to make anything pass.

  The same four classes apply to the Azure appliance's guards by construction.
  Azure has fixed its private-origin guard; the rest of its `scripts/ci/` tree
  needs the same sweep, and the mirror is tracked separately.

  `300-validate` gains three steps for the new guards, and the
  `repository-guardrails` job's timeout goes from 5 to 15 minutes to hold the
  mutation suite. No workflow was renumbered or renamed, no input changed, and
  nothing in the core ↔ appliance contract items 1–5 is affected.

- **Every `terraform` command CI ran used whatever HashiCorp had released that
  morning, with providers resolved fresh from the registry
  ([#138](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/138)).**
  `hashicorp/setup-terraform` installs `latest` when `terraform_version` is
  omitted, and it was omitted at all eight uses. The action itself was always
  SHA-pinned, so what floated was not the installer but what it installed.
  Separately, this repository tracked no `.terraform.lock.hcl` at any root, so
  `terraform init` picked provider versions afresh on every run. Two runs of
  the same commit could therefore resolve a different Terraform minor and a
  different provider build: a plan reviewed on Monday was not evidence about
  an apply on Friday, and a provider's new major could change resource
  behaviour with no diff here at all. (Not the failure mode: 210 re-plans
  after approval rather than carrying a saved plan across jobs, so a plan
  built by one Terraform version is never applied by another.)
  1. **The Terraform CLI is pinned to 1.17.3**, declared once per workflow as
     a workflow-level `env: TERRAFORM_VERSION` and read at every
     `setup-terraform` use as `${{ env.TERRAFORM_VERSION }}`. No call site
     carries the literal — the shape `COSIGN_VERSION` already uses, for the
     reason CLAUDE.md gives.
  2. **All four roots now track a `.terraform.lock.hcl`**, generated with
     `terraform providers lock -platform=linux_amd64 -platform=windows_amd64`
     so CI's platform and local work are both covered. Each locks every
     provider its modules reach — `hashicorp/aws` for the platform roots, and
     `aws`, `time`, `random` and `integrations/github` for the workload roots.
     Modules deliberately have none: Terraform honours a lock file only at the
     root it runs in, and one inside a module reads like protection while
     pinning nothing. Note what a lock file cannot tell a reader: it records
     one `h1:` hash per locked platform but never names the platform, so the
     guard asserts the count, and the platform identity rests on the command
     above having been the one that was run.
  3. **`required_version` stays `>= 1.9.0, < 2.0.0`.** The constraint is the
     floor and the major guard for anyone running these roots outside this
     pipeline; the exact pin is what makes CI reproducible. Writing the exact
     version there as well would be a second home for the same value. The new
     guard asserts the pin satisfies every constraint the tree declares, so
     the two cannot drift apart.
  4. **`scripts/ci/test_workflow_regressions.py` guards all of it** with
     seven checks: every use reads the pin; the pin is declared once per
     workflow and never at a call site, in a job's `env`, or through
     `$GITHUB_ENV`; every discovered root has a lock file with a hash per
     platform and every provider its modules need; no module carries an inert
     one; the pin meets every declared `required_version`; 300's validate loop
     visits every root the tree actually has; and nothing under
     `environments/` can be demoted out of being a root. Roots are discovered
     from the tree rather than listed, comments are stripped before any
     pattern runs — in the YAML as well as the HCL — `.tf.json` is parsed as
     JSON rather than regexed, the action name is matched case-insensitively,
     and a `setup-terraform` hidden in a composite action is reported. The
     first draft of the guard was walked past on five of those points by an
     adversarial review; each became a test. Twenty-six mutations assert that
     every break moves exactly its own checks and that three near-misses move
     none, and the whole set is replayed against an all-LF and an all-CRLF
     copy of the tree.
- **`330-teardown` destroyed the deploy identity it promised to keep, and ran
  with no destructive-plan guard at all
  ([#134](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/134)).**
  `scripts/ci/refuse_destructive_plan.py` guarded only `210-deploy`'s two saved
  plans; the teardown path ran `terraform destroy -auto-approve` on a plan
  nobody ever saw. Underneath that, 330's "Keep the deploy identity out of the
  destroy" step had drifted: it named three role-policy attachments
  `modules/identity` does not declare (`deploy_readonly`,
  `deploy_security_audit`, `deploy_billing_reader`) and omitted
  `aws_iam_policy.deploy_iam` and its attachment — the IAM half of the deploy
  grant, split out of `deploy_write`. The loop skips an address that is not in
  state without a word, so the omission was silent and a real teardown would
  have detached and deleted the policy the next deploy needs.
  1. **The workload destroy is now planned, guarded and applied from the saved
     plan** (`terraform plan -destroy -out=tfdestroy` → `terraform show -json`
     → guard → `terraform apply tfdestroy`), the same shape `210-deploy` uses.
     Applying the saved plan means what was checked is what runs.
  2. **The teardown guard protects ADDRESSES, not the deploy path's TYPES.** A
     destroy plan carries `delete` for every address in state, so reusing
     `PROTECTED_RESOURCE_TYPES` there would refuse every teardown. The
     protected set is the deploy identity, which must outlive a teardown.
  3. **The survive-teardown set is pinned against the module in CI.**
     `test_refuse_destructive_plan.py` now compares 330's state-removal list
     and the guard's `PROTECTED_RESOURCE_ADDRESSES` against the resources
     `modules/identity/main.tf` declares, in both directions, so neither kind
     of drift can recur.
  4. **The guard no longer passes on a document that is not a plan.** `{}`,
     `[]`, a bare string or truncated `terraform show` output all used to
     print success and let the apply proceed. The check keys off
     `format_version`, not `resource_changes`: Terraform omits the latter
     entirely when a plan changes no resource, so keying off it would have
     refused every no-op release.
  5. **No guard on the platform destroy, deliberately.** That root declares VPC
     networking, flow logging and VPC endpoints and nothing that must outlive a
     teardown, so its protected set would be empty; the reasoning is recorded
     beside the step so it is not "fixed" later with a placeholder address.
  6. **`tfdestroy` is gitignored** alongside `tfplan`, which the repository
     already ignores because plan files carry variable values in plaintext.

  Known limits, recorded rather than implied. The run-time guard is **not**
  independent of the CI check — both are driven by the same six literal
  address strings — so it is the CI check that carries most of the weight; the
  guard earns its place on the paths where the state removal did not take
  effect. A refusal also stops the run *after* the bucket-emptying and
  deletion-protection steps, which cannot be undone, so recovery is a human
  job; the steps are written out beside the guard. And
  `hashicorp/setup-terraform` is still unpinned across this repository's four
  uses, so every behavioural claim above — reproduced on v1.17.2 — is a claim
  about whatever `latest` is on the day a teardown runs. Pinning it is a
  separate change with its own deploy blast radius and is tracked on the board,
  not slipped in here.
- **A `removed` block's `destroy = false` was presented as protection it does
  not give ([#133](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/133)).**
  Reproduced on Terraform v1.17.2 against a hand-written state: the same
  address plans as `["forget"]` under `terraform plan` and `["delete"]` under
  `terraform plan -destroy`. HashiCorp's `removed` block reference is silent on
  `plan -destroy` and never uses the word "forget", so this is observed, not
  documented, behaviour. This repository has **six** `removed` blocks — three
  addresses in each of the two workload roots, not the two the issue reported.
  The `static_site` and `contributor_insights` blocks already carried the
  caveat; the retired worker's log-group block did not, and its comment said
  "the logs stay readable", which is false on the teardown path. It now states
  the caveat, and `removed_block_findings` fails the build on any `removed`
  block whose adjacent comment omits it. That check is a **keyword** match: it
  proves the author mentioned the teardown path, not that what they wrote about
  it is correct — a human still reads the comment.
- **The secrets-on-a-command-line guard's safe-value exemption is now pinned to
  its anchor ([#133](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/133)).**
  `SAFE_VALUE_PREFIX` is matched with `.search()` on a single token, so the `^`
  is the only thing stopping a value that merely *contains* a reference
  (`"$V"file://x`) from being exempted. Asserted rather than assumed. Azure's
  multi-value `_flag_value` handling is deliberately **not** ported: every AWS
  credential flag in the list takes exactly one scalar, so it would buy
  nothing — recorded in the module docstring with the reasoning.
- **`320-publish-portal` pinned the target environment at a call site
  ([#89](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/89)).**
  The job carried `environment: dev` and `ENVIRONMENT: dev`, so a
  customer-facing delivery action was hard-wired to the development account's
  publishing role and S3 bucket, visible only to someone who read the file.
  `CLAUDE.md` forbids the shape directly, and AWS
  [#60](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/60)
  will attach deployment reviewers to the very environment the pin was
  freezing.
  1. **The environment is now a `workflow_dispatch` choice input**, `dev` or
     `prod`, defaulting to `dev` — the behaviour the workflow had before, so
     nothing changes until someone chooses otherwise. Same input name and
     option list as the Azure sibling's `320` and as this repository's `210`.
  2. **The pin is kept, not dropped.** A GitHub environment is where a
     reviewer gate attaches; removing it would remove the hook #60 exists to
     install. `prod` maps to the `hub` environment exactly as `210` and `220`
     do, because no `prod` environment exists in either appliance and a
     dispatch naming a missing environment fails at job start.
  3. **The input says what it actually selects.** It picks the GitHub
     environment the run uses and the account the target-account assertion
     checks — not the bucket and not the publishing role. `CNA_PUBLISH_BUCKET`
     and `CNA_AWS_ROLE_ARN` are repository-level secrets with no
     environment-scoped override, so a `prod` dispatch fails closed at
     "Validate AWS target inputs" until #60 wires the per-environment values.
     An earlier draft of this change described the input as owning the bucket
     and the role; it does not, and the dialog no longer says it does.
  4. **The concurrency key is deliberately unchanged.** Keying it on the
     environment looked right and is wrong today: one repository-level bucket
     serves both selections, so a dev and a prod publish of one engagement
     write the same `s3://<bucket>/<engagement_id>/` prefix. Splitting the key
     would have removed the mutual exclusion that stops two concurrent writers
     of that prefix. Split it when the bucket is environment-scoped; a guard
     now fails if the environment is added to the key before then.
  5. **A guard pins all of it.** `scripts/ci/test_workflow_regressions.py`
     fails if the input loses its choice type, option list, `required` flag or
     `dev` default, if the job stops resolving `environment:` and
     `ENVIRONMENT` from it, if a literal environment reappears anywhere in
     `320`, if the concurrency key gains the environment, or if `210`, `220`
     and `320` spell the prod-to-`hub` mapping differently.
  6. **The sibling is notified, not implied.** The dispatch input is a shared
     surface and the `dev` default is a new divergence from the Azure `320`,
     which declares no default: Azure
     [#98](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/98)
     carries the numbered actions and is on the CNA Total Workboard.
- **The dispatch dialog's rollback could not reach the rollback-target resolver
  ([#53](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/53)).**
  `scripts/ci/resolve_rollback_target.py` picks the newest approved, healthy,
  promotion-ready release out of `.deployment-catalog/<env>/`, and
  `scripts/ci/test_resolve_rollback_target.py` tested it thoroughly — but the
  script only ran in the `plan` job, and the `policy-gates` job, which runs
  first, rejected a rollback whose `previous_api_image` / `previous_web_image`
  inputs were empty. The resolver was therefore unreachable from the dispatch
  dialog: well-tested dead code. Nothing was testing *reachability*, which is
  why the defect survived a tested script.
  1. **The resolver now runs in `policy-gates` too**, before the gate that used
     to reject the run, under a condition byte-identical to the `plan` job's.
     The gate reads `${EFFECTIVE_*_IMAGE:-$PREVIOUS_*_IMAGE}` rather than the
     inputs alone, so a catalog-resolved target satisfies it.
  2. **A half-filled dialog is refused, not half-resolved.** The pre-existing
     condition fired when *either* reference was empty, so pasting one reference
     and leaving the other blank would have let the resolver overwrite the
     pasted one. Both jobs now resolve only when **both** are empty; one without
     the other is a hard error naming the two valid forms.
  3. **The release that is currently deployed is no longer a rollback target.**
     `resolve_rollback_target.py` now reads `latest.json` and keeps only records
     older than the running `workflow_run_id`; "roll back" to the thing already
     running is a no-op dressed as a recovery. A `latest.json` that is missing or
     carries no usable run id leaves every record eligible and emits a warning —
     it never empties the candidate set silently.
  4. **The chosen target is printed before the apply gate**, as a run-summary
     table naming each pinned digest reference and whether it came from the
     catalog or from the inputs. On `prod` the `policy-gates` job itself runs
     under the `hub` environment, so its reviewer approves before that summary
     exists; the table is read by the *apply* reviewer.
  5. **Reachability guards added** in `scripts/ci/test_workflow_regressions.py`
     (`RollbackDecisionPathTests`, now 24 tests) and five new catalog tests in
     `scripts/ci/test_resolve_rollback_target.py` (now 20). The test that pinned
     the broken state — asserting the dispatch rollback *cannot* reach the
     resolver — was deleted rather than inverted.
  6. **Mutation-proved, nine ways**, with both source files verified
     byte-identical afterwards: the resolver step removed from `policy-gates`;
     the gate reading only the pasted inputs (the original defect, reproduced);
     the condition reverted to `||` in both jobs; the two jobs' conditions made
     to disagree; the run summary dropped; the summary always claiming catalog
     resolution; the resolver moved after the gate it feeds; the running-release
     exclusion removed; and a corrupt `latest.json` emptying the candidate set.
     Each was caught by the named test. No `git stash` was used.

  `resolve_rollback_target.py` is shared byte-identically with the Azure
  appliance; the mirror is tracked as a linked issue, not assumed.
- **Three prerequisite findings in `100-validate-prereqs.yml` reported a problem
  and then let the step pass
  ([#130](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/130),
  mirror of Azure ARCH-04).** The "Verify AWS access" step emitted
  `::error::` for a missing deploy-write policy and for both CloudFront
  managed-prefix-list probes without ever calling `exit 1`, so a run with a
  missing prerequisite ended green and the operator went on to `210`.
  1. **One `check_role_policy` function, one `ACCESS_FAILED` flag, one exit.**
     The deploy-write assertion is fatal; the legacy broad-policy warnings
     (`ReadOnlyAccess`, `SecurityAudit`, `AWSBillingReadOnlyAccess`) stay
     advisory, because the bootstrap attaches none of them and they can only
     come from a hand-attached policy.
  2. **A refused lookup is reported as unverified, never as a finding.** The
     IAM listings used `2>/dev/null || echo ""`, which made `AccessDenied` read
     as "no such policy" — the inverse of the Azure defect, and the reason a
     naive fatal check would false-fail a correctly bootstrapped client. Exit
     codes are now captured separately from the value; a failed listing sets
     `UNVERIFIED=1`, marks every dependent row `⚠️ Unverified`, and the step's
     success line says so. The prefix-list probes distinguish AWS CLI exit `254`
     ("the service returned an error", a real denial —
     <https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-returncodes.html>,
     read 2026-12-12) from any other non-zero, which is unverified.
     Making these checks fatal is safe because the bootstrap's `IamScopedRead`
     grants `iam:GetRole`, `iam:ListRolePolicies` and
     `iam:ListAttachedRolePolicies` over `…:role/${namePrefix}-*` and the deploy
     role is `${namePrefix}-github-deploy`, inside that family; `ec2:*` covers
     both prefix-list calls.
  3. **The permissions boundary (AWS ARCH-10) is now asserted** from
     `iam get-role`'s `Role.PermissionsBoundary.PermissionsBoundaryArn`, treating
     the literal `None` that `--output text` prints for an absent key as absent
     (<https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-output-format.html>).
     A role without one is a fatal finding.
  4. **`scripts/ci/test_prereq_role_checks.py` (new, 14 tests, run by
     `300-validate.yml`)** cross-checks the workflow against the bootstrap: every
     asserted policy must be one the bootstrap creates; every `aws` call in the
     step must be backed by a bootstrap grant; the checked role must fall inside
     the granted ARN family; the advisory policies must be ones the bootstrap
     attaches to nobody; no lookup may swallow its own failure unless an
     in-workflow `# ADVISORY-LOOKUP:` comment says why; and every fatal
     annotation must reach the single exit, which must come last.
  5. **Mutation-proved, twenty ways** — fifteen against the workflow and five
     against the bootstrap, both files verified byte-identical afterwards. Two
     mutations escaped the first version of the guard and were found by an
     independent review: moving the `exit` above the prefix-list findings, and
     silencing a fatal swallowing call with a decorative `# ADVISORY-LOOKUP:`
     marker. Both are now caught.

  **Azure's half of this is already correct** — Azure PR
  [#92](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/92)
  landed the equivalent fix there — so no mirror of the workflow-100 change is
  owed. The Azure defect "the workflow asserts a role the bootstrap grants to
  nobody" **was not present here**: `deploy-write` is created by
  `scripts/Initialize-CnaAwsGitHubSecrets.ps1` and by
  `infra/terraform/modules/identity/main.tf` on both sides.
- **Two statements about the Reachability Analyzer collector became false when
  the core removed it
  ([#141](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/141)).**
  Core #234 (CORE ARCH-02, closing core #192) deleted the `ReachabilityAnalyzer`
  collector from `cna/modules/network/discovery/aws_network_depth.py`. It was
  the only code in the product that wrote to the account being assessed — it
  created a `network-insights-path` and an analysis, tagged them and deleted
  them again — and it had no production caller. The five actions it used
  (`ec2:CreateNetworkInsightsPath`, `ec2:StartNetworkInsightsAnalysis`,
  `ec2:DescribeNetworkInsightsAnalyses`, `ec2:DeleteNetworkInsightsAnalysis`,
  `ec2:DeleteNetworkInsightsPath`) went with it, and the core added
  `tests/unit/test_discovery_is_read_only.py`, which fails its build if any
  module under `cna/modules/` gains a mutating AWS or Azure call again.
  1. **`README.md` explained to customers *why* the assessment role withholds
     the `ec2:*NetworkInsights*` family.** There is no longer a collector to
     withhold it from, so the explanation named code that does not exist. It
     now states the stronger and current fact: the core's discovery path
     performs no write of any kind against the assessed account, the former
     collector was removed in core #234, and the core enforces the property
     with a test rather than by convention.
  2. **`scripts/ci/test_assessment_role_least_privilege.py` reasoned from the
     removed collector in its failure message** for
     `test_no_mutating_or_unexpected_action_is_granted`. The assertion itself
     is unchanged — it still fails on any mutating verb or wildcard outside
     the expected inventory, so the guard is as able to catch a real
     regression as before; only the sentence a maintainer reads when it fires
     was reworded to the current reason.

  No grant changed, because none was ever made: the five actions appear
  nowhere in `scripts/New-CnaAwsAssessmentRole.ps1`, in its StackSet template
  or in any Terraform in this repository (verified by grep over the whole
  tree). No Terraform, no workflow and no deployed behaviour is affected.
  Two items from the notification are recorded and **not** acted on here.
  `ce:GetCostAndUsage` stays gated behind `-IncludeCostCollection`: the core
  found `AWSCostCollector` has no production caller either, but the collector
  still exists, and the switch goes only when it does. And the core's rebuilt
  `module.yaml` `required_permissions` is a derived union of every action the
  code can reach, including the opt-in depth collectors — it is not a
  least-privilege grant and must not be copied into a role as one; the
  base/optional split in `New-CnaAwsAssessmentRole.ps1` remains the authority
  for what a customer actually grants.

### Security

- **The customer assessment role no longer offers a read of security findings
  ([#151](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/151),
  option A).** `scripts/New-CnaAwsAssessmentRole.ps1 -IncludeSecurityCollection`
  added statement `ReadSecurityFindings` — `securityhub:GetFindings`,
  `guardduty:ListDetectors`, `guardduty:ListFindings`, `guardduty:GetFindings`,
  `config:DescribeComplianceByConfigRule` on `Resource "*"` — and with
  `-OrganizationWide` the StackSet carried it to every member account. It was
  justified by the core's `cna/modules/security/discovery/aws_security.py`
  (`AWSSecurityDiscovery`), which nothing in the core calls, so it was a
  standing read path into customer security findings with no consumer. The
  statement, the `-WithSecurityCollection` switch of `New-ScannerPolicyDocument`,
  both call sites (local role and StackSet template), the `+security findings`
  summary text and the `security_collection` report field are removed, and the
  README no longer claims the switch exists. `-IncludeSecurityCollection` itself
  stays as a hidden (`DontShow`) switch whose only use is a terminating `throw`,
  run before any function is defined and so before any AWS call, that says the
  switch was withdrawn and why: deleting the parameter would have given a
  caller PowerShell's bare "a parameter cannot be found" with no reason.
  `test_assessment_role_least_privilege.py` drops the five actions from the
  optional inventory and `securityhub`, `guardduty` and `config` from the
  service allowlist, and a new `WithdrawnSecurityCollectionTests` fails if any
  of those actions, any other action on those services, `ReadSecurityFindings`
  or `WithSecurityCollection` reappears anywhere in the script, or if the
  surviving switch is visible, used anywhere but its throwing gate, or gated
  after the functions; it accepts deleting the switch outright. A role created
  with the switch keeps the statement until the script is re-run without it,
  which rewrites the inline policy (`put-role-policy`) and the StackSet
  template. `-IncludeCostCollection` (whose `AWSCostCollector` also has no core
  caller, see above) and `-IncludeFlowLogSummary` are related but unchanged.
  The core still has to delete or unwire `aws_security.py` so its derived
  permissions stop naming these actions; that is a core change, not made here.

- **The production approval is now bound to the plan that is applied
  ([#68](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/68),
  AWS `R-017`).** A GitHub environment gate runs before a job *starts*. The
  single `apply` job therefore collected its `hub` approval and only then
  re-planned the platform, applied it, planned the workload and applied that
  too. The only plan a reviewer had seen was the speculative one from the
  `plan` job — taken before the platform existed, published as action counts
  alone, and in a greenfield or drifted environment not the same plan at all.
  Nothing tied the approval to what `terraform apply -auto-approve tfplan`
  applied on the far side of the gate.

  The apply is now two jobs on the same protected environment.
  `apply_platform` applies the platform, produces the **final** post-platform
  workload plan, and publishes a SHA-256 fingerprint of it
  (`scripts/ci/plan_fingerprint.py`) as a job output, alongside the workload
  state's lineage and serial and a value-free table of planned addresses and
  actions in the job summary. `apply` is a second `hub` job, so it waits for
  its own approval — given with that table in front of the reviewer — then
  re-plans the workload with a byte-identical step and refuses, before the
  destructive-data guard and before any apply, to proceed unless its own plan
  fingerprints to the published value and the state has not moved.

  The plan file itself still never leaves the runner. A workload plan holds
  every `TF_VAR_*` secret in plaintext and AWS `R-010` forbids uploading one,
  so the binding is a one-way digest: the hashed material includes the planned
  values and the plan's variables, which makes a value-only change fail the
  gate, while the published material is addresses and actions only.

  What this does **not** protect against, stated plainly: the platform apply,
  which must happen before a workload plan can exist and is still covered only
  by its own job's approval and action counts; drift inside a resource that
  plans as `no-op` both times (deliberately excluded from the digest, or
  unrelated drift would break every release); anything applied outside 210, by
  `220-fast-redeploy`, by hand, or by another identity; the ECS migration and
  service-roll steps after the workload apply, which are not part of any plan;
  a reviewer who approves without reading; and a change to `210-deploy.yml`
  itself on the branch being run, which only branch protection governs.

  Guarded by `ApprovedPlanBindingStructureTests`,
  `ApprovedPlanBindingBehaviourTests` and `PlanFingerprintTests` in
  `scripts/ci/test_workflow_regressions.py`: the structural guards fail if the
  two jobs are collapsed, if the check is removed, if the applying job stops
  depending on the publishing one, or if the two workload plan steps drift
  apart; the behavioural guards run the step's real shell and prove it exits
  non-zero on a changed plan, a value-only change, an empty approved
  fingerprint, a moved state and a failed `terraform show`. Validated
  statically and by guard tests only — no environment exists to apply against,
  and nothing here was proved by a live run.
- **The origin-verify header name could be made to collide with the core's log
  allow-list
  ([#131](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/131)).**
  The core web tier now logs inbound request headers by an explicit allow-list
  and reports every other header as a bare count (core #219). That default-deny
  has exactly one hole and it is on this side: an ALB cannot strip a request
  header, so the CloudFront-to-ALB origin-verify secret reaches the container on
  every request, and an operator who named the header after an allow-listed
  name — `x-request-id`, say — would have the live secret written to CloudWatch
  in full. No core-side control can detect that.
  1. **All four declarations of the header-name variable now refuse every name
     on the core's allow-list**, compared with `lower()` so `X-Request-Id` is
     refused as surely as `x-request-id`. The refusal is a new `validation`
     block beside the existing ones: the CloudFront refusals and the
     40-character ELBv2 `HttpHeaderName` bound are untouched.
  2. **The constraint is in each variable's `description`**, not only in a
     comment, so an operator reads it before applying rather than after a plan
     fails.
  3. **The default is unchanged** (`x-cna-origin-verify`), which the core also
     names on its `NEVER_LOGGED_REQUEST_HEADERS` backstop.
  4. **A guard pins the refusal.** `scripts/ci/test_secret_origin_header.py`
     fails if any declaration drops a name, compares case-sensitively, puts the
     refusal behind an operator switch, replaces the CloudFront refusals instead
     of extending them, loses the length bound, states the constraint only in a
     comment, or lets the four copies drift apart.
  **Residual, stated plainly:** the allow-list here is a *snapshot* of the
  core's `LOGGABLE_REQUEST_HEADERS`, read from the core's `main` on 2026-12-12.
  Nothing compares it against the core, so a name added there and not mirrored
  here leaves this guard green while the hole reopens for an operator who picks
  that new name. `300-validate` holds no token for the core, and giving the
  pull-request gate a cross-repository fetch would put the core's availability
  on every pull request's critical path. The repository *does* hold a
  core-scoped read token (`GH_APP_ID` / `GH_APP_PRIVATE_KEY`, as `230` and `320`
  use), so a **scheduled** drift detector that reads the core's allow-list and
  files a board issue on divergence is buildable and is the right permanent fix.
  It is not in this change. Until it exists, the mirror is the `CLAUDE.md`
  cross-repo notification rule — a human obligation, not a control.
- **CloudFront now proves it is *our* CloudFront, and the ALB refuses everything else
  (AWS ARCH-13, [#82](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/82)).**
  AWS ARCH-01 restricted the ALB security group to the AWS-managed
  `com.amazonaws.global.cloudfront.origin-facing` prefix list. That list holds the origin-facing
  ranges of **every** CloudFront distribution in every AWS account, so it narrowed the
  direct-to-ALB path without closing it: anyone who learned the ALB's DNS name could point their
  own distribution at it, arrive from inside the prefix list, and reach the app with this
  deployment's `CLOUDFRONT`-scoped WAF web ACL nowhere on the request path — no rate limiting, no
  IP reputation rules, no managed rule groups.
  The control that closes it has two halves. At the edge, `modules/security` adds a `custom_header`
  to the ALB origin carrying a generated secret; a viewer cannot influence it, and a viewer who
  sends a header of the same name has it overwritten. At the origin, `modules/compute` changes the
  HTTPS listener's default action from `forward` to a fixed-response **403** and adds
  `aws_lb_listener_rule.origin_verify` as the one action that reaches the web target group,
  conditioned on that header. A listener rule rather than a REGIONAL WAFv2 web ACL on the ALB,
  because a web ACL is a second resource plus an association: if the association is absent,
  destroyed or not yet consistent the ALB keeps serving and the control is silently off, whereas a
  listener with no forwarding default action has nothing to fall through to.
  **The secret is never written down.** Two values are generated by `random_password` in
  `modules/runtime` (slots `a` and `b`, 64 alphanumeric characters — alphanumeric because an ALB
  http-header condition matches case-insensitively and treats `*` and `?` as wildcards) and stored
  as `<name-prefix>/alb-origin-verify-{a,b}` in Secrets Manager, under the AWS-managed
  `aws/secretsmanager` key like every other secret in that module. Nothing supplies a value through
  a variable, a tfvars file, a workflow input or a command line. Every variable and output carrying
  one is `sensitive = true`, so the plan prints `(sensitive value)`.
  The value is nonetheless readable in more places than state and Secrets Manager, inherently to
  this AWS pattern: `elasticloadbalancing:DescribeRules` returns both slots in cleartext,
  `cloudfront:GetDistributionConfig` returns the active one, and the ALB cannot strip the header,
  so the web tasks receive it and the core's request logging could record it. README now says so
  instead of naming the state bucket as the boundary. This is a second layer behind the prefix
  list, not a secret of the same class as a signing key.
  **Rotation has no outage window**, because the ALB accepts both slots at all times and
  CloudFront sends one: the new value is already accepted before anything begins sending it.
  Change the idle slot's `alb_origin_verify_rotation_ids` entry and apply; flip
  `alb_origin_verify_active_slot` and apply; once the distribution reads `Deployed`, retire the
  old value by rotating the now-idle slot. The two steps can also be combined, because the
  `security` module now declares `depends_on = [module.compute]` in both workload roots — without
  it the distribution and the listener rule are siblings in the graph and Terraform could update
  the edge first, so the ordering would have been luck rather than an invariant. Rotating the
  *active* slot is the one operation that always opens a window; README says not to.
  There is deliberately **no switch that disables the enforcement** — a toggle is how this would
  come back off by accident. `ALLOW_DIRECT_ALB_INGRESS` still widens the security group, and still
  does not get a request past the listener without the header.
  New guard `scripts/ci/test_secret_origin_header.py` (standard library only, whitespace- and
  comment-insensitive, 31 tests) is wired into `300-validate`. It fails the build if a custom
  CloudFront origin sends no `custom_header`, if the header name on the two halves drifts apart, if
  any ALB listener default action forwards to a target group, if an HTTPS listener stops defaulting
  to 403, if a forwarding listener rule loses its `http_header` condition or gains a variable gate,
  if the accepted values contain an ALB wildcard, if the Secrets Manager version stops being fed by
  a `random_password`, or if an origin-verify value becomes a literal in any `.tf`, `.tfvars` or
  workflow file. Seven mutations were run against the real tree and each one made it fail:
  deleting the `custom_header`; deleting the ALB rejection; replacing the generated secret with a
  literal; adding a bypass listener rule in a file of its own; injecting a literal accepted value
  at the root call site; laundering an off switch through a `local`; and pasting a value into a
  workflow `env:` block under an uppercase key. The last four came from an independent review of
  the first version of the guard, which passed all of them.
  `aws_ecs_service.web` gains a `depends_on` edge to the new listener rule. The target group's
  association with the load balancer used to come from the listener's own forwarding default; it
  now comes only from the rule, so without the edge a cold apply could call `CreateService`
  before the association existed and fail partway through the first deploy of an environment.
  Nothing was planned or applied against an AWS account — none exists yet (AWS R-001 – R-003). The
  evidence is `terraform fmt`, `terraform validate` on both workload roots, and the offline guards.
  **No live request has ever been refused by this control; that it works is inference from the
  configuration and AWS documentation, not an observation.**
- **The two copies of the deploy-write policy agreed only by habit; now a guard
  enforces it ([#129](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/129)).**
  The deploy-write permissions exist twice — the inline bootstrap policy in
  `scripts/Initialize-CnaAwsGitHubSecrets.ps1`, which is the deploy role's only
  grant until the first `210` apply, and `aws_iam_policy.deploy_write` /
  `.deploy_iam` in `infra/terraform/modules/identity/main.tf`, which replaces it.
  They had drifted: the Terraform copy's `InfraManagement` statement granted
  twelve `servicediscovery:*` actions the PowerShell copy did not, so on a fresh
  account the first apply would have failed with `AccessDenied` on the Cloud Map
  HTTP namespace that `modules/compute/main.tf` declares and both ECS services
  reference through `service_connect_configuration`. The drift check added with
  AWS ARCH-10 compared the IAM statements only — `InfraManagement` names no
  `iam:` action — so it passed while the policies disagreed.
  1. **The PowerShell copy gains the servicediscovery actions.** The Terraform
     copy was the correct one: this repository declares
     `aws_service_discovery_http_namespace`, the PowerShell copy declared nothing
     to match it. A full statement-by-statement diff of both documents found no
     other difference, in either direction.
  2. **`servicediscovery:UpdateService` is added to both copies.** It is the one
     action here not derived from a resource this repository declares. AWS's own
     `AmazonECS_FullAccess` (v22, read 2026-12-12) — the policy the Service
     Connect "create a service" prerequisite points the *caller* at — lists
     `servicediscovery` `CreateService`, `DeleteService` **and** `UpdateService`,
     and every `210` redeploy calls `ecs:UpdateService` on a Service Connect
     service. No AWS page states which of these the caller needs and which
     `AWSServiceRoleForECS` performs on its behalf, so this follows AWS's
     documented caller policy rather than a guess. Recorded in `README.md` with
     the fallback if a first apply still fails on a `servicediscovery:` action.
  3. **The guard now compares the whole document.**
     `scripts/ci/test_deploy_role_least_privilege.py` matches the two copies
     statement by statement on name, `Effect`, actions, resources and condition
     keys, operators and values — every statement, not only those that mention
     `iam:`. Resources and condition values are compared after canonicalisation,
     because the copies reach the same ARN by different spellings
     (`local.artifacts_bucket_arn` against
     `arn:${partition}:s3:::${ProjectName}-${Environment}-${RegionShort}-artifacts-*`)
     and reach the same list through differently-named variables
     (`$passRoleServices`, `local.deploy_pass_role_services`); a reference the
     guard cannot resolve is reported as a failure, never waved through.
     **One comparison gap remains, named rather than categorical:** the values of
     `DeleteEnvironmentStateBackend`'s `aws:PrincipalTag/Environment` condition,
     which Terraform selects with an HCL ternary and the script with a PowerShell
     `if`. That one pair is excluded by name in `CONDITION_VALUES_NOT_COMPARED`;
     every other condition value is compared.
  4. **Three ways the reader could still be blind were closed**, found by an
     independent review of this change and each reproduced before being fixed:
     - A statement with **no `Sid`** was skipped by the collector entirely, so an
       unnamed `iam:*` on `Resource: "*"` added to both copies passed all 21
       tests. Statements are now collected positionally and an unnamed one fails
       the build.
     - A value could **extend past the bracket the reader captured**:
       `Action = @(...) + @("iam:*")` — PowerShell array concatenation, the idiom
       the script itself uses two lines away — and `Action = concat(...)` both
       passed. `Action`, `Resource` and `Condition` must now be a single literal
       list or map, and anything else fails with the reason.
     - The guard read **two named policies** and never asked what else the deploy
       role carries, so a third `aws_iam_policy` attached to it, an
       `aws_iam_role_policy` on it, or a second `iam put-role-policy` in the
       bootstrap was unreviewed permission. All three are now enumerated.
     `iam:AWSServiceName` values also gained an allow-list, the treatment
     `iam:PassedToService` already had: a service added to **both** copies used to
     pass the drift comparison unexamined.
  5. **Mutation-proved, fifteen ways**, against scratch copies through the
     guard's env-var overrides; both source files verified byte-identical by
     SHA-256 before and after. Caught: the original drift reproduced exactly; a
     non-IAM action in the Terraform copy only; the same in the PowerShell copy
     only (the other direction); a non-IAM `Resource` widened to a wildcard on one
     side; a `Condition` dropped on one side; a whole non-IAM statement deleted
     from one copy; a `Resource` the guard cannot resolve; an unnamed `iam:*`
     statement in both copies; PowerShell array concatenation; Terraform
     `concat()`; a third managed policy attached to the deploy role; an inline
     policy on it; a second bootstrap `put-role-policy`; a condition value widened
     on one side; an extra `iam:AWSServiceName` service in both copies; and a
     stale spelled-out statement count. No `git stash` was used.
  6. **Policy sizes re-measured and now asserted for all four documents.**
     `terraform console` on the rendered JSON (prod prefix, worst case):
     `deploy_write` 3183 characters (was 3150), `deploy_iam` 3690, against AWS's
     6144-character limit for a customer-managed policy. Issue #129 item 5 asked
     for **both** documents, and the bootstrap script's two had no assertion at
     all: the inline policy is capped at 10240 and the boundary, a customer-managed
     policy, at 6144 (IAM quotas, read 2026-12-12). PowerShell renders at runtime,
     so there is no `terraform console` equivalent; the guard now estimates every
     document's rendered size from its parsed content — each action, each
     resource with its placeholders counted at a realistic width, each condition —
     and a self-check asserts that estimator does not understate the two
     Terraform documents whose true sizes are known. It puts them at 3400 and
     3736 against measured 3183 and 3690 (errs high, as it must), the inline
     policy at 7041/10240 and the boundary at 4024/6144. A stale "roughly 6650"
     in a comment, and two stale spelled-out statement counts ("nine", "eleven",
     for twelve statements), are corrected and the counts are now guarded.
  7. **A comment that claimed a scope the policy does not have is corrected.**
     The `servicediscovery` actions were described as "scoped to the
     namespace/service lifecycle"; the statement is `Resource = ["*"]` with no
     condition, exactly like the `ec2:*` and `rds:*` grants beside it, so
     `DeleteNamespace`, `DeleteService` and `UpdateService` reach every Cloud Map
     namespace and service in the account. Tag-scoping them the way `ECSTagScoped`
     scopes ECS is possible and is deliberately not attempted here; the comment
     now says so instead of implying a control that does not exist.
- **A credential cannot be put on a command line in a workflow
  ([#127](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/127);
  port of AZURE ARCH-19, [Azure #62](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/62) / [Azure PR #89](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/89)).**
  **This guard is preventive and fixed nothing: there was no instance of the
  pattern in this repository when it was added.** Every `${{ secrets.* }}`
  reference in `.github/workflows/` was already an `env:` or `with:` binding, and
  no command line carried a credential-bearing flag with a value. Do not read
  this entry as the record of a defect here. `${{ }}` is substituted before the
  shell runs, so an interpolated secret lands in the runner's script file and in
  `argv`, where world-readable `/proc/<pid>/cmdline` exposes it to every uid on
  the host for the life of the process; log masking does not help, because the
  exposure is the process table and the on-disk script, not the log. The new
  `scripts/ci/test_no_secrets_on_command_lines.py` rejects a credential-shaped
  `${{ secrets.NAME }}` inside a `run:` body (matching TOKEN, PASSWORD, PASSWD,
  SECRET, KEY, CREDENTIAL, PAT, HASH — so `AWS_DEPLOY_ROLE_ARN`, `GH_APP_ID` and
  `CNA_PUBLISH_BUCKET` are identifiers, not credentials), and rejects
  `--secret-string`, `--secret-binary`, `--master-user-password`,
  `--new-master-user-password`, `--password`, `--auth-token`,
  `--authentication-token`, `--token`, `--client-secret`, and `--value` on
  `aws ssm put-parameter`, accepting `--password-stdin` and the AWS CLI's
  `file://` / `fileb://` indirection and a Secrets Manager ARN reference.
  Azure's migration-manifest assertions are not ported: there is no Container
  Apps job here, and no AWS workflow writes a secret-bearing manifest to disk.
  Three corrections came from an independent review of the port:
  the safe-value exemption is tested against **the flag's own value**, not the
  rest of the command — `--secret-string "$V" --secret-id arn:aws:secretsmanager:…`
  is the ordinary shape of a Secrets Manager write, and under the Azure
  original's whole-remainder search the ARN excuses the plaintext value beside
  it; `--auth-token` is ElastiCache's real flag and only the longer
  `--authentication-token` had been listed, so the flag that exists was the one
  not covered; and `--value` **is** carried over after all, scoped by
  `VALUE_FLAG_COMMANDS` to `aws ssm put-parameter` (the AWS counterpart of
  `az keyvault secret set --value`) rather than dropped on the mistaken
  reasoning that AWS has no equivalent — scoping is what keeps
  `210-deploy.yml`'s legitimate `pipx environment --value PIPX_BIN_DIR` from
  being a false positive. The exemption over-reach exists verbatim in the Azure
  copy and is filed back there as
  [Azure #90](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/90).
  Wired into `300-validate.yml` as its own `python3` step so a failure names the
  guard. 42 tests, including negative fixtures for every pattern and a count
  check so the guard cannot pass on an empty set. Mutation-proved against the
  real tree:
  `220-fast-redeploy.yml`'s `DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}`
  `env:` binding was reverted to `docker login --password "${{ secrets.DOCKERHUB_TOKEN }}"`,
  the guard reported both findings located at
  `220-fast-redeploy.yml:refresh:step[3]`, and the file was restored to its exact
  SHA-256. Binding to `env:` does not hide a value from a process running as the
  same uid, which can read the environment too.

### Notified
- **[Azure #111](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/111)**
  — the sibling has the identical defect: byte-identical hook entries in
  `.pre-commit-config.yaml`, no ruff configuration, and no ruff in its
  `300-validate`. `.gitattributes` and `ruff.toml` copy across byte for byte;
  the `ruff` job copies across with its issue reference changed. On the CNA
  Total Workboard, linked to [#150](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/150).
  The core is not affected — it has a `pyproject.toml` and `300-test-codebase`
  already gates `ruff check .` and `ruff format --check .`.
- **[Azure #90](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/90)**
  — the safe-value exemption fix above must travel back to the Azure appliance's
  copy of the guard, where `az containerapp update --secrets "db-url=$DB_URL"`
  beside a `keyvaultref:` on another flag is the equivalent shape. Numbered
  steps in the issue; on the CNA Total Workboard.
- **[Core #225](https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/issues/225)**
  — record only. No core/appliance contract item changes (image tags,
  `latest-build.json`, the `cna-image-published` dispatch, the runtime
  environment contract, the signing identity, `COSIGN_VERSION`). It carries one
  open question for the core: whether the same guard belongs in
  `200-build-images` / `300-test-codebase`, which handle a Docker Hub token.
  On the CNA Total Workboard.
- **The deploy role no longer grants `iam:*` on `Resource: "*"` (AWS ARCH-10,
  [#120](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/120); sibling of Azure ARCH-10,
  [Azure #53](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/53) / [Azure PR #81](https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/pull/81)).**
  The `InfraManagement` statement — in `scripts/Initialize-CnaAwsGitHubSecrets.ps1`
  and, identically, in `aws_iam_policy.deploy_write` in
  `infra/terraform/modules/identity/main.tf` — carried `iam:*` on `Resource: "*"`
  with no `Condition`. Unconditioned, that is a privilege-escalation path and not
  merely a broad grant: the role could create a role, attach `AdministratorAccess`
  and assume it, account-wide. The Azure sibling's deploy identity was at least
  confined to one resource group; this one was not.
  1. `iam:*` is replaced by an **allow-list derived from the `aws_iam_*` resources
     this repository's Terraform actually declares** — five roles, one
     customer-managed policy, one OIDC provider, all named `<name_prefix>-*` —
     scoped to `arn:<partition>:iam::<account>:role/<name_prefix>-*` and the
     matching `policy/` and `oidc-provider/` ARNs. Only the three read actions AWS
     gives no resource-level ARN (`iam:ListRoles`, `iam:ListPolicies`,
     `iam:ListOpenIDConnectProviders`) keep `Resource: "*"`, in a statement of
     their own. It is an allow-list, not a deny-list: the next managed policy AWS
     publishes cannot defeat it.
  2. A **permissions boundary**, `<project>-<env>-<region_short>-deploy-boundary`,
     created by the initializer, with `iam:CreateRole`, `iam:PutRolePolicy`,
     `iam:AttachRolePolicy` and the rest of the role-mutating set conditioned on
     `StringEquals` / `iam:PermissionsBoundary` equal to its ARN. Action scoping
     alone would still have let the role create an unbounded role. Every
     `aws_iam_role` in the Terraform now sets `permissions_boundary`, because with
     the condition in place a role created without it is denied. `iam:TagRole` and
     `iam:UntagRole` are deliberately kept *out* of the conditioned statement: AWS
     does not list `iam:PermissionsBoundary` for them, and a condition key an
     action does not support denies the call outright — an outage, not a control.
  3. `iam:PassRole` is conditioned on `iam:PassedToService`, limited to the three
     services this stack passes a role to — `ecs-tasks.amazonaws.com`,
     `monitoring.rds.amazonaws.com` and `vpc-flow-logs.amazonaws.com`.
  4. Two `Deny` statements, as in AWS's own delegation example: the role may not
     version, retag or delete the boundary policy (whose ARN falls inside the
     policy-family wildcard it can otherwise manage), and may not call
     `iam:DeleteRolePermissionsBoundary`. A third denies IAM user, group, SAML and
     account-alias writes, none of which this stack performs.
  5. **The bootstrap now replaces rather than skips.** `aws iam create-policy`
     fails when a policy of that name already exists, so a re-run on an installed
     client would have kept an older, wider boundary. The script now publishes a
     new default version, prunes the oldest versions against IAM's five-version
     limit, and re-attaches the boundary to a deploy role that pre-dates this
     change. The inline deploy-write policy was already replaced on every run,
     because `put-role-policy` overwrites.
  6. New guard `scripts/ci/test_deploy_role_least_privilege.py`, wired into
     `300-validate.yml`. It fails on a wildcard `iam:` action, on `Resource: "*"`
     in any `Allow` statement that names an `iam:` action outside the one
     read-only statement, on a missing boundary condition, on a bounded action AWS
     does not document as supporting the key, on `iam:PassRole` without its
     service condition, on an `aws_iam_role` with no `permissions_boundary` or
     the wrong one, on an action hidden behind a variable, on a managed policy
     grown past AWS's size limit, and on drift between the PowerShell and
     Terraform copies of the grant. Nine mutations were run against it and all
     nine failed the build.
  7. **The Terraform grant is split across two managed policies**,
     `<name_prefix>-deploy-write` and `<name_prefix>-deploy-iam`, both attached
     to the same role. One document holding both halves renders to 6650
     characters against AWS's 6144-character limit for a customer-managed
     policy — measured with `terraform console` on the rendered JSON using the
     longer `prod` prefix — so the first `terraform apply` would have failed
     with `LimitExceeded`. `terraform validate` does not catch this, and the
     inline bootstrap copy would not have failed first because an inline role
     policy is allowed 10240 characters. After the split the two render to
     3150 and 3538 characters, and the guard now asserts the size.

  **Residual risk, stated plainly.** The boundary ends escalation to account
  administrator, but it does not make the ARN scopes and tag conditions inside
  the deploy policy a hard boundary. Terraform manages the deploy role's own
  policies, so the role keeps `iam:AttachRolePolicy` and
  `iam:CreatePolicyVersion` over `policy/<name_prefix>-*`; anything that can
  version its own managed policy can raise itself to its ceiling. The role's
  true maximum privilege is the boundary's service list — all non-IAM services
  this stack uses, on `Resource: "*"`, within the one account that environment
  uses. A `DenyInlineSelfPolicy` statement blocks the cheapest version of this
  (`iam:PutRolePolicy` on the role's own ARN); closing it properly means taking
  the deploy role out of the Terraform it runs, which is not attempted here.

  Condition-key semantics were verified on 2026-12-12 against the AWS Service
  Authorization Reference and the IAM User Guide, cited inline at each statement.
  **Nothing was applied to a live AWS account and no policy was simulated** — the
  AWS account issues (AWS R-001 – R-003) are still open, so there is no installed
  client to break today, and `terraform validate` plus the offline guards are the
  only execution evidence. Once a client exists, the initializer must be re-run
  before the next `210` so the boundary is in place; an action removed here that
  some apply path actually needs would surface as `AccessDenied` on that run.

### Added
- **The CloudFront viewer TLS floor is now documented and guarded, and no code fix is claimed (AWS ARCH-10, [#79](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/79)).**
  The finding was real and the `[VERIFY]` note on it is now verified: with the default
  `*.cloudfront.net` certificate the distribution's viewer floor is TLSv1, so TLSv1.0 and
  TLSv1.1 are accepted. **There is no setting in this repository that changes that.** AWS
  documents that with the default certificate "CloudFront automatically sets the security
  policy to TLSv1 regardless of the value that you set here"
  ([ViewerCertificate](https://docs.aws.amazon.com/cloudfront/latest/APIReference/API_ViewerCertificate.html),
  read 2026-12-12), and a policy such as `TLSv1.2_2021` is selectable only with a custom
  certificate and SNI
  ([Distribution settings](https://docs.aws.amazon.com/AmazonCloudFront/latest/DeveloperGuide/DownloadDistValuesGeneral.html),
  read 2026-12-12). Writing `TLSv1.2_2021` on both arms would read as a hardened appliance
  and change nothing AWS does, so the Terraform deliberately keeps the literal `TLSv1` on
  the default-certificate arm.
  1. `modules/security/main.tf` states the condition and cites both pages above the
     `viewer_certificate` block.
  2. `README.md` gains an operator-facing prerequisite, "Viewer TLS floor on the CloudFront
     distribution, and when it is TLSv1", naming the two inputs
     (`CNA_CUSTOM_DOMAIN_NAME`, `CNA_CLOUDFRONT_CERTIFICATE_ARN`) that raise the floor.
  3. New guard `scripts/ci/test_cloudfront_viewer_tls.py`, wired into `300-validate.yml`:
     it fails if the custom-certificate arm weakens below `TLSv1.2_2021`, if the
     default-certificate arm is changed to any value AWS would ignore, if the two arms stop
     tracking the same variable, if `ssl_support_method` moves off `sni-only`, or if the
     README drops the statement.
  **Not decided here:** whether prod must have a custom domain and certificate remains AWS
  R-004 ([#57](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/57)),
  a human decision. No prod validation was added.
- **A guard for the origin-protection contract, after the Azure sibling notification (AWS ARCH-24, [#96](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/96)).**
  Azure asked whether this appliance has the equivalent of its new private-origin CI guard
  and README section. **It already did, and no new Terraform was needed:**
  `scripts/ci/test_alb_ingress_restricted.py` (AWS ARCH-01, PR
  [#85](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/pull/85))
  asserts the origin-protection values in both platform roots and in the module defaults
  and is already a `300-validate` step, and `README.md` already carries "CloudFront-only
  ALB ingress, and what it does and does not stop", which answers the notification's
  question 2 in writing — the restriction is a narrowing, the managed prefix list covers
  every CloudFront distribution worldwide, and closing that needs a secret origin header
  (AWS ARCH-03, [#72](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/72)).
  What was missing was anything stopping that evidence from going stale, so new guard
  `scripts/ci/test_origin_protection_contract.py` pins both halves: every
  `scripts/ci/test_*` guard, Python and shell, must have its own step in
  `300-validate.yml` that can still fail the build — dropping the ARCH-01 step, or
  leaving it in place under `continue-on-error`, an `if:`, a `|| true` or a `bash -n`,
  would reopen the finding without touching a `.tf` file and nothing else would notice —
  and the README must keep the phrases that carry the residual exposure.
  **#96 is resolved on evidence rather than by a change**; it closes with this pull
  request, and the decision to close it that way was the repository owner's, recorded here.
- **The three AWS-managed WAF rule-group names are now cited and guarded (AWS ARCH-27).**
  Unlike ARCH-26, **nothing was wrong**: all three names in
  `infra/terraform/modules/security/locals.tf` —
  `AWSManagedRulesCommonRuleSet`, `AWSManagedRulesKnownBadInputsRuleSet` and
  `AWSManagedRulesSQLiRuleSet` — were read off the AWS managed-rule-group pages on
  2026-12-12 and all three match the published strings character for character. No
  defect was found and none is claimed. What was missing was the citation and the check:
  AWS publishes these names, the repository does not choose them, nothing resolved them,
  and WAF rejects an unknown one only at `CreateWebACL` — so the *next* one added could
  have been wrong with nothing to see it, exactly as happened in ARCH-26.
  1. Each name now carries, on the comment line directly above it, the AWS page it was
     quoted from, and a note that the value is verbatim and not inferred from the
     group's human-readable title. The guard checks that comment per entry rather than
     per file, so a fourth group from an already-cited page still has to cite it.
  2. New guard `scripts/ci/test_waf_managed_rule_groups.py`, wired into
     `300-validate.yml` beside the ARCH-26 guard. Same deny-by-value discipline: every
     `AWSManagedRules*` token anywhere under `infra/terraform/` must be one the
     repository has verified against a named AWS page, plus a near-miss sweep that also
     catches a mangled prefix (`AWSManagedRuleCommonRuleSet`,
     `awsmanagedrulescommonruleset`, `AWS_ManagedRules…`). A real-but-uncited group such
     as `AWSManagedRulesLinuxRuleSet` fails too — the rule is "cited", not "plausible".
     The sweep also reads `.github/workflows/*.yml`, because `210-deploy.yml` passes
     around thirty `-var=` arguments and a name could reach a variable that has no
     default without ever appearing in a `.tf` file.
  3. **No plan-time validation was added, because none is available at this repository's
     provider version.** `aws_wafv2_rule_group` has no `vendor_name` and so does not
     appear to cover AWS-published groups (an inference from the argument list; its page
     does not discuss ownership). The right data source,
     `aws_wafv2_managed_rule_group`, first shipped in `hashicorp/aws` v6.29.0; every
     root pins `~> 5.0`, and adding the data source and running `terraform validate` on
     `environments/dev/workload` on 2026-12-12 was rejected with "the provider
     hashicorp/aws does not support data source aws_wafv2_managed_rule_group" — observed
     locally, not assumed. The names therefore remain apply-time values and the offline
     guard is the whole of the protection. So the gap cannot outlive its reason, the
     guard parses the provider constraint in every root: while none can resolve a
     provider carrying the data source it requires the explanation in the module; as
     soon as one can, it requires the data source instead.
  Known limits, stated rather than implied: rule names inside a group
  (`rule_action_override`, e.g. `SizeRestrictions_BODY`) are an adjacent class of
  AWS-published literal with the same apply-time failure mode and are **not** covered —
  none exists in the tree today, and the checks deliberately step over nested blocks so
  that adding one does not raise a finding that cannot be satisfied. A managed rule
  group's `version` pin and `managed_rule_group_configs` are likewise uncovered, and a
  name assembled by `join`/`format` from fragments, or originating entirely outside the
  repository, is beyond any offline check.
  Nothing was planned or applied against AWS, and no AWS account was contacted: the
  names are verified against documentation, not against the service.
  The Azure appliance has the same class of uncited literal, tracked there as issue #75;
  it is not touched here.

### Removed
- **The orphan Contributor Insights log group (AWS ARCH-08 follow-up, [#118](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/118)).**
  `modules/observability` created `/ecs/<prefix>/contributor-insights` behind
  `var.enable_contributor_insights`, which defaulted to `true`, under a comment promising
  rules for "top requesters, top error paths, top slow endpoints". No
  `aws_cloudwatch_contributor_insight_rule` was ever written, nothing wrote a line to the
  group, and no output exported it: it was created on every deploy and stayed empty.
  Removed rather than wired up, because a Contributor Insights rule reads an *existing*
  log group and never needs one of its own — the three contributions the comment named
  would read `/ecs/<prefix>/api` and `/ecs/<prefix>/web`, so even a full implementation
  would leave this group orphaned — and because rules are billed per rule and per matched
  log event, where the empty group costs nothing.
  1. The resource and `var.enable_contributor_insights` are gone from the module. No root
     ever passed the variable, so no root's call changes.
  2. Both workload roots carry a `removed` block with `lifecycle { destroy = false }`, the
     same shape as the retired worker log group beside it.
     `aws_cloudwatch_log_group` is in `210-deploy`'s `PROTECTED_RESOURCE_TYPES`, so a plain
     deletion would make `scripts/ci/refuse_destructive_plan.py` refuse every apply.
     **What each command does, reproduced on Terraform 1.17.2 against a hand-written
     state:** `terraform plan` reports `["forget"]` for the address — the group leaves state
     and is not deleted, the guard sees no `delete` and the apply proceeds; `terraform plan
     -destroy` reports `["delete"]` for the same address, because `destroy = false` covers
     the deploy path only and a destroy ignores it.
     **`330-teardown` needs no new entry, but by two different mechanisms depending on
     when it runs.** Before an environment applies the forget, the group is still in state
     and `terraform destroy` deletes it — the wanted outcome for an empty group, and unlike
     `<prefix>-static-*` there is nothing to empty first. After the forget is applied the
     address is no longer in state, so a destroy plans nothing for it and what removes it
     is `330`'s "Delete drifted resources" step, which sweeps every `/ecs/<prefix>` log
     group and runs only when the workflow is dispatched with
     `delete_drifted_resources = true`; otherwise `330` lists it in the preview and leaves
     it for a human. Delete the blocks once every environment has applied them.
  4. **Until each environment applies**, the pending forget is a non-empty plan, so the
     scheduled drift workflows (`350`, `360`, which treat `plan -detailed-exitcode` = 2 as
     drift) will report drift for that environment. Same behaviour as the worker log
     group's existing `removed` block; not a new finding.
  3. New guard `scripts/ci/test_log_group_consumers.py`, wired into `300-validate.yml`:
     every `aws_cloudwatch_log_group` under `infra/terraform` must be referenced by a
     writer or a reader — a metric or subscription filter, a logging configuration, a flow
     log destination, an IAM policy naming its ARN, or a module output that another module
     or resource actually consumes. A `removed` block is not a consumer, and a root output
     that only re-exports the name to a human is not a consumer.
- **The unused CloudFront origin access control, the static-site bucket policy and
  the static-site bucket itself (AWS ARCH-04, issue #73).** The distribution has one
  origin, the ALB, and one behaviour that targets it. Nothing referenced the OAC: no
  origin block carried an `origin_access_control_id`, no behaviour targeted an S3
  origin, and no producer ever wrote to the bucket — the delivery portal is published
  by `cna publish` (workflow 320) to `CNA_PUBLISH_BUCKET`, configured outside this
  Terraform. They were removed rather than wired up: wiring would have *added* an
  unauthenticated S3 behaviour to a distribution whose only other behaviour reaches
  the Entra-protected app, inventing an exposure to justify dead code. Dead security
  configuration is worse than none — an OAC and a `cloudfront.amazonaws.com` bucket
  grant read, to an auditor and to the next engineer, as "the static site is locked
  down to CloudFront", a control over a bucket that is not served at all.
  1. Gone: `aws_cloudfront_origin_access_control.static`,
     `data.aws_iam_policy_document.static_site`, `aws_s3_bucket_policy.static_site`,
     the two `static_site_bucket_*` security-module inputs, the storage module's
     bucket, its SSE / versioning / public-access-block resources, its two outputs,
     and the `<prefix>-static-*` grant in the deploy role — in
     `modules/identity/locals.tf` *and* in the bootstrap script's inline copy of that
     same policy, `scripts/Initialize-CnaAwsGitHubSecrets.ps1`, which an independent
     review found had been missed. `330-teardown` keeps its `-static-` sweep entry;
     see item 2.
  2. **Nothing is destroyed on the deploy path.** `aws_s3_bucket` is a protected type
     in `refuse_destructive_plan.py`, so both workload roots carry a `removed` block
     with `lifecycle { destroy = false }` — the same pattern the retired worker log
     group uses. An environment that already applied the bucket *forgets* it: the plan
     shows "forget", not "delete", and any objects stay in the account for a human.
     No environment of this appliance has been applied against a live account yet.
     **`terraform destroy` is the exception and ignores `destroy = false`** — verified
     on Terraform 1.17.2 against a `removed` block over a hand-written state, where
     `plan` reported "forget" and `plan -destroy` reported "will be destroyed". So
     `330-teardown` keeps emptying `<prefix>-static-*` before it destroys; dropping it
     from that sweep would have turned a teardown into a `BucketNotEmpty` failure on
     the versioned bucket. An independent review caught this; the first version of the
     change had it wrong in three comments and in this entry.
  3. New guard `scripts/ci/test_cloudfront_origin_wiring.py`, wired into
     `300-validate.yml`: an origin access control may come back only together with an
     origin that uses it. It also fails on a CloudFront bucket grant with no wired
     control, an origin nothing consumes, a behaviour targeting no origin, and a
     reference that names nothing. After an independent review it also covers the
     legacy `aws_cloudfront_origin_access_identity`, a grant written inline on an
     `aws_s3_bucket_policy` rather than in a policy document, and `origin_group`
     members; a trailing `#` comment no longer reads as a missing attribute, a
     principal named in a comment is not read as a grant, and a `dynamic "origin"`
     block is reported as CANNOT VERIFY instead of being mis-read. 23 cases, offline,
     sharing the ALB guard's HCL lexer rather than copying it.

### Security
- **Secrets Manager secrets now use the stack's customer-managed key (AWS ARCH-05,
  issue #74).** All six secrets in `infra/terraform/modules/runtime` were created with
  no `kms_key_id`, so AWS encrypted them with the account's `aws/secretsmanager` key —
  whose policy this repository cannot read or change, and whose use leaves no
  CloudTrail record against a key the deployment owns. The stack already created a
  customer-managed key whose own description listed Secrets Manager as a consumer.
  1. New required `kms_key_arn` input on the runtime module (no default, validated to
     be a KMS key ARN), set on all six secrets and wired from both workload roots as
     `module.identity.kms_key_arn`.
  2. **The key policy needed no new statement, and deliberately did not get one.**
     Secrets Manager performs `GenerateDataKey` and `Decrypt` as the *calling*
     principal, not under a `secretsmanager.amazonaws.com` service principal, so what
     authorises a read is the reader's IAM policy plus the key policy's account-root
     delegation statement. Every principal that touches these secrets already has
     both: the ECS execution role (`kms:Decrypt`), the ECS task role (`kms:Decrypt`,
     `kms:GenerateDataKey`) and the GitHub deploy role (`kms:*`). A
     `secretsmanager.amazonaws.com` statement would have granted nothing real while
     reading as a control that exists.
  3. `scripts/ci/test_kms_key_policy.py` extended rather than duplicated: it now fails
     if any `aws_secretsmanager_secret` omits `kms_key_id` (or writes it as `null` or
     `""`), if a key policy loses its account-root `kms:*` statement, if either ECS
     role loses its KMS actions *on the key resource* (a grant on `*` does not count),
     or if the deploy role loses `kms:*`. The secret check reads every `.tf` file under
     `infra/terraform`, not only the modules. The deploy-role check is the weakest of
     the four: that policy is built with `jsonencode`, which the guard does not parse,
     so the action is located by text — comments are stripped and a `Deny` or
     `NotAction` placement is rejected, but it is not a policy evaluation. The six
     secrets also join the external-CMK consumer inventory tripwire. 53 cases, offline.
  4. Switching the key on an existing secret is an **in-place update, not a
     replacement**: `kms_key_id` carries no `ForceNew` in the AWS provider's
     `aws_secretsmanager_secret` schema and a change is applied through `UpdateSecret`,
     and AWS re-encrypts the `AWSCURRENT`, `AWSPENDING` and `AWSPREVIOUS` versions.
     Secret ARNs and version ids are kept. Not verified against a live account.

- **`320`'s publish container is no longer handed a session wider than the upload it performs
  (AWS ARCH-19).** `320-publish-portal` assumes the client's publishing role and passes the
  resulting session into the CNA CLI container. The role's policy is written by the client and
  is not managed from this repository, so nothing here bounded what that session could do once
  inside the container — the cosign and SLSA verification added by ARCH-11 bounds *which* image
  receives the credentials, not *what they can do*. The role is now assumed with an inline
  session policy, which STS intersects with the role's own identity-based policy
  (`AssumeRoleWithWebIdentity`, `Policy`: "the resulting session's permissions are the
  intersection of the role's identity-based policy and the session policies"), cut to exactly
  the S3 calls `cna publish run --cloud aws` makes: `s3:PutObject`, `s3:GetObject`,
  `s3:AbortMultipartUpload` and `s3:ListMultipartUploadParts` on
  `arn:aws:s3:::<bucket>/<engagement_id>/*`, and `s3:PutBucketCORS` on the bucket. No
  `s3:DeleteObject`, no `s3:ListBucket`, no second prefix, no other service. Each statement
  traces to a call in the core's `cna/delivery_portal/s3_deployer.py`; the `Verify target
  account` step still works because `sts:GetCallerIdentity` requires no permissions.
  Pre-signing the upload outside the container — the stronger end state the finding asks for —
  is not reachable from this repository: the CLI mints the portal's pre-signed `GET` URLs
  itself and embeds them in the HTML it generates, chooses the object keys from the deliverable
  manifest inside the container, and calls the bucket-level `PutBucketCors`, none of which a
  pre-signed object URL can do. That is a core change; see the pull request for the detail.
  `engagement_id` is a `workflow_dispatch` input and is now interpolated into a policy
  document, so it is matched whole against `^[A-Za-z0-9][A-Za-z0-9._-]{0127}$` and
  `CNA_PUBLISH_BUCKET` against an S3 bucket name before either is used; a hostile value fails
  before the role is assumed. The AWS credentials still reach the container by name-only
  `docker run -e` passthrough, so no value is on a command line.
  `scripts/ci/test_workflow_regressions.py` builds the policy by running the workflow's own
  shell and asserts the exact action-to-resource map, so widening it fails the build. Three
  mutations were run: removing the `inline-session-policy` input, adding `s3:DeleteObject`, and
  widening the resource to the whole bucket each make a named test fail. Nothing was planned,
  assumed or applied against an AWS account.
- **`320` names the missing GitHub App secret instead of dying inside the token action
  (AWS ARCH-25 gap 2).** `320` hard-requires `GH_APP_ID` and `GH_APP_PRIVATE_KEY` to read the
  core's build manifest, and without them failed inside `actions/create-github-app-token` with
  a message naming neither secret nor the reason. A preflight step before the token step now
  checks both and emits an `::error::` naming both and pointing at README → Configuration.
  Mutation run: deleting the step makes the named tests fail.
- **`320` re-asserts the verified digest immediately before `docker run` (AWS ARCH-25 gap 3).**
  Steps between the cosign verification and the container run can append to `$GITHUB_ENV`, and
  `CLI_IMAGE` is read from the environment at every use. The run step now refuses to start the
  container unless the reference still ends in `@sha256:<64 hex>`. The cosign verification,
  `COSIGN_VERSION` and the `IMAGE_SIGNING_IDENTITY` check are untouched — they are core ↔
  appliance contract item 5. Mutation run: deleting the re-assertion makes the named test fail.
  Gap 1 of ARCH-25, `permission-contents: read` on the App-token step, was already in place on
  `main` and was left alone.
- **The database tier is now a closed tier: no default route, no egress, and the
  DynamoDB gateway endpoint is gone (AWS ARCH-07 and AWS ARCH-09, issues #76 and
  #78).** Both platform roots previously associated the database subnets with the
  shared private route tables, so the database tier carried a default route to the
  NAT gateway, and `aws_vpc_security_group_egress_rule.database_all` allowed all
  outbound traffic to `0.0.0.0/0`. The database subnets now have their own
  `aws_route_table.database` with no routes beyond the VPC's implicit local route,
  the egress rule is removed (`aws_security_group.database` declares no inline
  `egress` block, so Terraform revokes the default allow-all rule and the group has
  no outbound rule at all), and the endpoint group's `vpce_https_from_db` rule — a
  443 path for a caller that cannot exist — is removed with it. Every capability the
  instance has was checked for a client-side call before the path was closed:
  Enhanced Monitoring, Performance Insights, automated backups and snapshots, KMS
  encryption at rest, the `postgresql` CloudWatch Logs export and Multi-AZ standby
  replication are all carried out by the RDS service, not by the instance; no
  Secrets Manager rotation Lambda exists here; and IAM database authentication is
  off and is the client's call in any case. AWS states the rule directly — "the
  outbound traffic rules typically don't apply to DB instances. Outbound traffic
  rules apply only if the DB instance acts as a client" — and the documented cases
  where a DB instance *is* a client (RDS Custom, Oracle outbound database links, the
  Aurora `aws_s3` / `aws_lambda` extensions) do not apply to a plain
  `aws_db_instance` with engine `postgres`, no parameter group and no extension.
  Separately, the DynamoDB gateway endpoint is removed from both roots and from the
  `enable_vpc_endpoints` description: the only DynamoDB client is Terraform's state
  lock, reached by `terraform init -backend-config=dynamodb_table=` from
  GitHub-hosted runners in `000`, `210`, `330`, `350` and `360`; the only principal
  with DynamoDB actions is the GitHub deploy role in `modules/identity` (the ECS
  task role has none); and `320-publish-portal` runs the CLI image with `docker run`
  on `ubuntu-latest`, outside the VPC. A gateway endpoint installs prefix-list
  routes in every table it is attached to, so it was not inert.
  A new guard, `scripts/ci/test_database_tier_network.py`, is wired into
  `300-validate` and fails the build if a database-tier security group declares
  unrestricted egress (including through a variable whose default is open, and
  including the `0.0.0.0/1` + `128.0.0.0/1` split), if a route table a database
  subnet is associated with gains a default route to any next hop, if the database
  subnets stop using their dedicated table, if the set of VPC endpoints differs from
  the pinned set (DynamoDB is named separately so the specific regression reports
  itself), or if the endpoint group admits the database tier. It reports what it
  cannot resolve offline rather than passing it, and it reuses the HCL lexer in
  `test_alb_ingress_restricted.py`. All three mutations were run against the
  pre-fix text and each makes the matching test fail.
  **Nothing has ever been applied from this repository**, so no live behaviour
  changes: this removes paths from a configuration that has not yet been deployed,
  and the first `210` run is where it is proven against an account. The AWS
  documentation behind the claims above was read on 2026-12-12.
- **The ALB's X-Forwarded-For processing mode is now pinned to `append` (AWS ARCH-27).**
  The core's break-glass admin rate limiter derives its bucket key from `X-Forwarded-For`,
  second element from the right — the viewer IP CloudFront appended. That selection is sound
  only while every hop appends and no hop rewrites. `preserve` would forward the client's own
  header untouched and let the caller choose the key; `remove` would take the limiter's
  trusted path away. `append` is the AWS default and the Terraform did not set it, so the
  dependency was real but silent in both directions: nothing stated it, and nothing would have
  failed if someone changed it. `infra/terraform/modules/compute/main.tf` now declares
  `xff_header_processing_mode = "append"` with the reason in place, and
  `scripts/ci/test_alb_ingress_restricted.py` fails the build if any ALB in the tree omits the
  attribute or sets it to anything else — including through a variable whose default is wrong,
  and including an expression the guard cannot resolve offline, which is reported rather than
  waved through. Both mutations were run: deleting the attribute, and setting it to
  `preserve`, each make the named test fail.
  The ALB's behaviour does not change, because `append` is what AWS was already doing, so this
  pins a contract rather than fixing a live defect. Nothing was planned or applied against an
  AWS account; the argument name, its valid values and its default were read from the AWS
  Application Load Balancer documentation and the `aws_lb` provider documentation on
  2026-12-12.

### Added
- **The `210-deploy` rollback path's decision logic is now exercised in CI (AWS ARCH-30, from
  CORE T-716).** A rollback cannot be driven against live AWS from CI and must not be, so what
  is covered is what decides *whether* a rollback proceeds and *to what*:
  `scripts/ci/test_resolve_rollback_target.py` grows from 4 cases to 15 over the catalog
  resolver (a record that failed any single validation check, a record with no checks block,
  an unhealthy record and a previous rollback are all refused as targets; `latest.json` and
  `deployment-manifest.json` are not read as records; an unparseable file does not stop the
  resolution; run ids are ordered as numbers rather than as text; a record with no migrator
  resolves an empty migrator rather than inventing one; `$GITHUB_ENV` is appended to, not
  replaced; the three references always come from one record), and
  `scripts/ci/test_workflow_regressions.py::RollbackDecisionPathTests` runs `210`'s two
  image-resolution steps as written, with `jq` stubbed, to prove a rollback deploys what the
  resolver wrote, falls back to the `previous_*` references when it did not run, never deploys
  the release inputs, refuses a floating, wrong-role or foreign-namespace reference, reads the
  migrator from the catalog record that deployed the api and fails when no record matches —
  and that the apply job deploys exactly the references the plan job resolved. Six mutations
  of the resolver and of `210` were applied and each makes the named tests fail. Both files
  already run in `300-validate`'s `repository-guardrails` job, so no workflow change was
  needed. **This proves the resolver and the guards behave; it does not prove that a rollback
  succeeds against AWS.** No Terraform runs, no ECS service is updated and no cloud call is
  made by these tests. `210`'s execution half — `terraform apply` with the rolled-back images,
  the migrator task and the post-apply verification — remains unexercised, and exercising it
  needs a deployed environment and its own authorization.
- **The known gap in AWS issue #53 is pinned by a test rather than only described.**
  `policy-gates` refuses a rollback whose `previous_*` inputs are both empty, while the plan
  job's catalog-resolver step runs only when at least one of them *is* empty, so the resolver
  is unreachable from the Run-workflow dialog.
  `RollbackDecisionPathTests::test_the_dispatch_rollback_still_cannot_reach_the_catalog_resolver`
  records that state; whichever way #53 is decided, that test is what has to change, in both
  appliances. The decision itself is still open and is not made here.

### Fixed
- **`220-fast-redeploy` declared success when its post-update health probe failed or was
  skipped (AWS ARCH-29).** The step took a single `curl --max-time 15` at the CloudFront edge
  immediately after the ECS service update and annotated both bad outcomes as `::warning::`
  without exiting non-zero: a non-200 answer warned and passed, and a CloudFront distribution
  the lookup did not find warned, `exit 0`-ed and verified nothing at all. The one-shot timing
  made it noisy on healthy redeploys as well, since a single attempt that early usually
  catches the service mid-replacement. The step now polls 20 times at 15-second intervals,
  accepting `200|302|307|401|403` — the same acceptance set `210-deploy` and the Azure
  sibling's `220` use, so the three cannot drift — and fails the run with `::error::` when the
  app never answers, when the CloudFront distribution is absent, and when the ALB cannot be
  found. A window of nothing but `502` names `CNA_ALB_CERTIFICATE_ARN`, as `210` already does.
  The ECS waiter stays a warning: it can time out on a service that settles seconds later, and
  the HTTP probe is the gate. The Azure sibling already made this change in its ARCH-11 rework
  (`51367e4`), so this is AWS reaching parity and nothing is owed back to it.
  `scripts/ci/test_workflow_regressions.py::FastRedeployHealthGateTests` executes the step's
  real shell under `bash` against stub `aws`, `curl` and `sleep` executables and asserts exit
  codes rather than text; reverting the workflow to its pre-fix body fails 8 of its 12 tests.
  Nothing was dispatched and nothing ran against an AWS account: this is declared behaviour,
  not observed behaviour.
- **CloudWatch alarms were declared so that they could notify nobody, and three of the
  nine resources were declared so that no root could create them (AWS ARCH-08,
  [#77](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/77)).**
  Nothing has ever been applied, so this describes declared configuration, not observed
  behaviour. Four things were wrong in the declaration. The alarm topic had no
  subscription, so even a delivered notification reached no address.
  `local.alarm_actions` in `infra/terraform/modules/observability/locals.tf` was
  `local.alarms_topic_arn != null ? [local.alarms_topic_arn] : []`, an empty-action branch
  in the configuration. The two ALB alarms (`alb_5xx`, `alb_latency_p99`) are gated on
  `var.alb_arn_suffix`, which defaults to null and which neither workload root passed, so
  neither alarm would have been created. The dashboard was gated on `var.enable_dashboard`,
  which defaulted to `false` and which neither root passed, so it would never have been
  created either.
  Now: `aws_sns_topic_subscription.alarms_email` subscribes the address in the new
  `alarm_notification_email` variable, which is declared with an empty default in the module
  and in both workload roots and supplied through the `CNA_ALARM_NOTIFICATION_EMAIL`
  repository variable by `210-deploy`, `350-drift-dev` and `360-drift-prod` — never as a
  literal at a call site. The deliberate choice for an appliance deployed without an address
  is that the topic is still created and every alarm still points at it: the alarms fire and
  stay visible in CloudWatch, and nobody is emailed. `local.alarm_actions` is now
  unconditionally `[local.alarms_topic_arn]`, which is never null because the topic is created
  whenever no external topic ARN is supplied. Both workload roots now pass
  `alb_arn_suffix = module.compute.alb_arn_suffix`, `enable_dashboard` and
  `alarm_notification_email`, and the module's `enable_dashboard` default is `true`.
  The topic was already encrypted with the customer-managed key from `modules/identity`
  (falling back to `alias/aws/sns` when none is supplied), and that key's policy already
  grants `cloudwatch.amazonaws.com` — the extra blocker the issue raised was closed by
  AWS ARCH-02 and is asserted by `scripts/ci/test_kms_key_policy.py`.
  The new guard `scripts/ci/test_alarm_delivery.py`, wired into `300-validate`, fails the
  build if any `aws_cloudwatch_metric_alarm` in the tree omits `alarm_actions` or `ok_actions`
  or can resolve either to an empty list, if any alarm or the dashboard is unreachable under
  a workload root's defaults, if a root stops passing one of the three arguments, or if the
  subscription endpoint becomes a literal address. An expression outside its grammar is
  reported as CANNOT RESOLVE OFFLINE and fails, never passes quietly. It was run against the
  pre-fix tree and failed on all four defects.
  Costs: one SNS topic and its email deliveries (the first 1000 email notifications a month
  are free), two more alarms, and one dashboard (the first three dashboards are free). Nothing
  was planned or applied against an AWS account, and no SNS confirmation has been accepted, so
  delivery itself is unverified.
- **The `CORE_REPO` guard in `100-validate-prereqs` accepted `.` and `..`, which `230` and
  `320` rejected (AWS ARCH-17).** The same value was validated in three workflows by three
  hand-written copies of one pattern, and one copy fell behind: `100` tested only
  `^[A-Za-z0-9_.-]+$`, which `.` and `..` both match, while `230-image-update` and
  `320-publish-portal` excluded them explicitly. The practical impact was low — `CORE_REPO` is
  a repository variable set by an admin, not untrusted input, and it is interpolated into a
  `https://api.github.com/repos/…` path rather than a filesystem path — so this is an
  inconsistency fixed at its cause, not an exploited hole. Nothing was deployed or run against
  GitHub to demonstrate a failure; the defect and the fix are established by reading the
  workflow files and by executing the guard locally.
  The pattern is no longer written out anywhere. `scripts/ci/validate_core_source.sh` (new) is
  the single guard, and all three workflows call it after their checkout and before any
  GitHub App token is requested. It encodes GitHub's own documented rules for a repository
  name — ASCII letters, digits, `.`, `-`, `_`, at most 100 characters, per
  <https://docs.github.com/en/repositories/creating-and-managing-repositories/creating-a-new-repository>
  — and excludes `.` and `..` separately, with a comment saying why: GitHub refuses both, but
  that refusal is **not** documented, and bash's ERE has no negative lookahead to fold it into
  the pattern. The 39-character single-hyphen `CORE_OWNER` login pattern is carried over
  unchanged and is likewise marked as observed, not documented. Adding the 100-character bound
  makes `230` and `320` stricter than before; no case they rejected is now accepted.
  Five tests in `scripts/ci/test_workflow_regressions.py` hold it there. One runs the real
  script over `.`, `..`, the empty string, a value with an embedded newline, leading and
  trailing newlines around a good value, path traversal in two encodings, a slash, a space,
  shell punctuation, a command substitution and 101 characters — and asserts the real producer
  name and a 100-character name are accepted. One sweeps every workflow and every
  `scripts/**/*.sh` and fails on any line that *decides* something about `CORE_OWNER`,
  `CORE_REPO` or `IMAGE_SIGNING_IDENTITY` instead of passing it on, and on any workflow that
  rebuilds the expected signing identity itself. Two more pin that sweep from both sides: ten
  working re-implementations of the guard it must catch, and seven innocent lines it must not
  fire on. The last requires every job that reads the values to run the guard, after its
  checkout, before its App token, with all three variables bound.
  An independent review is why the sweep is shaped that way: the first version matched only
  `"$CORE_REPO" =~` and missed an unquoted left side, reversed operands, `case`, POSIX `[ ]`,
  a `grep` pipeline and every mention of `IMAGE_SIGNING_IDENTITY` — including the `grep` form
  the script's own comment warns against.
  Verified by mutation, three times. Restoring the pre-fix pattern inside the shared script
  fails the behavioural test on `.`, `..` and 101 characters. Restoring `100`'s pre-fix inline
  block fails the sweep and the consumer test — the first attempt at that mutation also showed
  that a *comment* naming the script satisfied a substring check, so the consumer test now
  ignores comments when it asks whether a step runs the guard. Dropping the `CORE_OWNER`
  binding from `230`'s guard step fails the consumer test.
  Also fixed here: the bash-executing tests resolved `bash` through `PATH`, which on Windows
  can be the WSL launcher — it answers every call with exit 1, so positive fixtures failed and,
  more seriously, negative fixtures passed without the guard ever running. They now probe for a
  bash that returns the exit code it is asked for, and skip rather than pretend when none is
  found. This is a local-developer fix; CI was never affected.
  Shared surface: `230`'s and `320`'s guard bodies are meant to match the sibling appliance's.
  The Azure appliance's `100` and `230` already reject `.` and `..`, so it does **not** carry
  this defect, but it now lacks the shared script and the 100-character bound — a linked issue
  asks it to mirror this change. Its `320` has no upstream-source guard at all; that is the
  separate, already-recorded ARCH-11 gap, untouched here.
- **Both AWS-managed CloudFront policy IDs were wrong, and the first `terraform apply`
  of the appliance would have failed because of it (AWS ARCH-26).** `CachingDisabled` was
  `4135ea2d-6724-…` where AWS documents `4135ea2d-6df8-44a3-9df3-4b5a84be39ad`, and
  `AllViewerExceptHostHeader` was `b689b0a8-53d0-4db6-…` where AWS documents
  `b689b0a8-53d0-40ab-baf2-68738e2966ac`. Each wrong value shared only the real ID's first
  group and diverged after it — consistent with a hand-typed UUID, though how they came to be
  wrong is not recorded — and the comment beside
  each one named the right policy, so the module read as correct.
  **No check this repository had could have caught it**, and the expected failure was late:
  CloudFront only rejects an unknown managed policy at `CreateDistribution`, `terraform
  validate` does not resolve managed-policy IDs, and no environment has ever been deployed, so
  the error never had the chance to surface. (That the apply would have been rejected is an
  inference from the documented IDs and the CloudFront API, not an observed result — nothing
  was planned or applied.)
  Three things changed, in increasing order of what they buy:
  1. Both literals are corrected against the AWS pages, cited in place.
  2. The module now resolves each one through a **data source**
     (`aws_cloudfront_cache_policy` / `aws_cloudfront_origin_request_policy`, looked up by the
     documented **id**, not by an inferred name). A wrong ID now fails at **plan**, before any
     resource is touched, instead of partway through creating the distribution. Keeping the
     lookup keyed on the ID means the verbatim documented value is still what gets validated.
  3. `scripts/ci/test_cloudfront_managed_policies.py` (new, wired into `300-validate`) sweeps
     **every UUID-shaped literal** under `infra/terraform` — `.tf`, `.tf.json`, `.tfvars`,
     `.tfvars.json`, `.tftpl` — and fails on any that is not in a cited table. Deny by value,
     not by attribute name: an independent review proved that the first version of this guard,
     which policed three attribute names and two hardcoded local names, was silent on a new
     policy introduced under any other local name, a variable default, a module argument or a
     map entry — that is, on the very shape of the bug it was written for. Each of those probes
     is now a named regression test. Layered on the sweep: the two real IDs swapped between
     slots, a one-character typo, a comment that names a different policy than the ID beside
     it or that names the right one *and* contradicts itself, and the loss of the data-source
     resolution. Adding a managed policy means adding it to the table with its citation.
  Verified by mutation: restoring the real pre-fix file fails the guard; so does reverting the
  call site to the bare locals; so does planting the review's probe A in a real `.tf` file.
- Noted while verifying the above, and **not** changed here: AWS does not document
  `CloudFront-Viewer-Address` among the headers `AllViewerExceptHostHeader` forwards — only
  `AllViewerAndCloudFrontHeaders-2022-06` names the `CloudFront-Viewer-*` set. Anything relying
  on that header reaching the origin under the current policy relies on something undocumented.
  Nothing in this repository does today; the core's break-glass rate limiter reached the same
  conclusion independently and uses `X-Forwarded-For`.

### Security
- **`320-publish-portal` was left on cosign `v3.1.3` by the bump that moved `210` and `220`,
  and nothing noticed.** When `320` gained its digest-resolution and signature gate it also
  gained a `COSIGN_VERSION` pin — written in the **job's** `env`. `CosignPinInventoryTests`
  read only the **workflow's** `env`, so the inventory never saw that pin: `PINNED_WORKFLOWS`
  stayed at two, `CLAUDE.md` went on saying **six** when the platform held seven, and the
  cosign bump to `v3.1.6` moved the two the guard knew about and left `320` behind. Every check
  stayed green.
  The consequence is not cosmetic. `320` resolves the CLI digest from the core manifest, hands
  the container an AWS session, and verifies the signature and SLSA provenance first — and
  [GHSA-m887-h3mp-ww97](https://github.com/sigstore/cosign/security/advisories/GHSA-m887-h3mp-ww97),
  fixed in `v3.1.4`, is an attack on exactly that check: for a legacy-format attestation,
  cosign decoded the DSSE envelope with two different JSON decoders, so an envelope carrying
  both `payload` and `Payload` is signature-checked on one reading and policy-checked on the
  other. The reporter's proof of concept defeats a policy requiring `predicate.builder.id` to
  be the organisation's builder — the check `verify_image_signature.sh` makes. So this workflow
  spent that window verifying with a release vulnerable to the attack it was verifying against.
  `320` now pins **`v3.1.6`** at workflow level, where the convention puts it and where the
  inventory looks.
  **Fixes so this cannot recur:** `_pins()` reads `COSIGN_VERSION` at workflow, job *and* step
  level — a pin anywhere in the file counts, and a file pinning two different releases is an
  error. `PINNED_WORKFLOWS` includes `320`, the platform total is **eight** (three here, three
  in the sibling, two in the core), and `CLAUDE.md` says so. `test_publish_portal_runs_a_verified_digest_not_a_floating_tag`
  accepts `IMAGE_SIGNING_IDENTITY` from either scope for the same reason — asserting on one
  block is how this was missed.
  Verified by mutation: with the fix in place, restoring the **real** pre-fix `320` fails
  `test_the_pins_in_this_repository_agree`. The guard would have caught the drift that happened.
- **cosign `v3.1.3` → `v3.1.6` in `210-deploy` and `220-fast-redeploy`.** These two workflows
  verify every image signature and SLSA provenance before a deploy, so they run the cosign
  release named in the core's contract item 5 — one of six pins that move together, and this
  appliance holds two of them. cosign v3.1.6 fixes four advisories, and
  [GHSA-m887-h3mp-ww97](https://github.com/sigstore/cosign/security/advisories/GHSA-m887-h3mp-ww97)
  is about the gate these workflows *are*: for an attestation in the legacy
  `sha256-<digest>.att` format, which is what the core's `cosign attest` writes, cosign read the
  DSSE envelope with two different JSON decoders, one of them case-insensitive. An envelope
  carrying both `"payload"` and `"Payload"` is signature-checked on one reading and
  type-checked and policy-checked on the other. Anyone able to write to the Docker Hub
  repository could therefore have made `cosign verify-attestation --type slsaprovenance02`
  succeed over a predicate the core never signed — and the reporter's proof of concept defeats
  a policy that pins `predicate.builder.id`, which is precisely the check
  `scripts/ci/verify_image_signature.sh` performs. It needs no key: one genuine DSSE envelope
  on the image is enough, and a plain `cosign sign` by the core leaves one.
  [GHSA-vv3j-mww7-7h5p](https://github.com/sigstore/cosign/security/advisories/GHSA-vv3j-mww7-7h5p)
  is the same shape for RFC3161 timestamps on attestations.
  Bumped with the core (https://github.com/saulpatino-cbts/Work-Cloud_Network_Core/pull/208) and the sibling appliance in the same change set. Whether a
  signature made by v3.1.3 still verifies under v3.1.6 was tested rather than assumed; the core
  pull request records the test and its limits.

### Fixed
- **`verify_image_signature.sh` now binds the role to the reference** (`AWS ARCH-23`). The script
  took a role as its first argument and used it only in log and error strings. Nothing compared
  it with the image being verified, so a `web` digest handed in under role `cli` passed every
  check: the signature, the attestation and the builder were all genuine, for a different image
  than the caller believed.

  The role cannot be proven cryptographically from this side. The core pushes every image by
  digest into one repository (`push-by-digest=true`, no `tags:` in `200-build-images`), so the
  provenance subject is the same `docker.io/<ns>/cna` plus a digest for all four roles and the
  role is in no signed field. What the appliance can check is the tag, which the core applies
  after the push and which `210` and `220` already require: `cna:{api,web,migrator}-sha-<7>`,
  and `cna:sha-<7>` for the CLI, which carries no role prefix. The script now refuses a
  reference whose tag does not match the role it was given, refuses a role that is not one of
  the four, and refuses a reference with no tag at all -- before calling cosign, so a mismatch
  costs nothing. A registry port (`host:5000/ns/cna`) is not mistaken for a tag.

  Seven cases added to `scripts/ci/test_verify_image_signature.sh`, including the defect itself
  (a fully valid `web` reference under role `cli`) and the real CLI shape, which a naive
  `<role>-sha-` rule would have rejected. Shared surface: identical in the Azure appliance.

  **Not covered:** this is a consistency check on the reference, not proof. A tag is registry
  metadata, not something the core signed. Making the role verifiable needs the core to name it
  in the material it signs; that is filed against the core.

### Fixed
- **320's core-manifest fetch: a token with every permission, and the credential on the**
  **command line** (follow-up to `AWS ARCH-11`, `AWS ARCH-21` and `AWS ARCH-22`). `320` gained a
  step that reads `.deployment-catalog/latest-build.json` from the core with a GitHub App token.
  The token declared no `permission-*`, so it carried every permission the App holds on the core
  rather than `contents: read`; and the Authorization header was a `curl -H` argument, where it
  is readable by any process on the runner through `/proc`.

  Both rules already existed and the guards that enforce them already existed. They landed in a
  different pull request in the same merge window, so each branch was green against its own
  merge base and `main` was red once both were in. The fix is the one `230` already uses: a
  `permission-contents: read` on the token step and a mode-600 curl config file removed by a
  trap.

  **Not covered:** nothing stops the next instance. CI validates a pull request against its own
  merge base, not against the `main` it will produce. Requiring branches to be up to date before
  merging is a repository setting, and a human decision.

### Added
- **A guard that every workflow number a tracked file names resolves to a real workflow file**
  (`WorkflowNumberReferenceTests` in `scripts/ci/test_workflow_regressions.py`, run by
  `300-validate`). Ported from the sibling Azure appliance, where `100-validate-prereqs` told
  the operator in its step summary to run "workflow 211 · Deploy Azure Platform (Split)" — a
  workflow that has not existed in either appliance since the import from the core, so the one
  instruction a preflight exists to give pointed at nothing. This repository has no such stale
  reference today; the guard is what keeps it that way through the next rename or retirement.
  It reads every tracked text file except `CHANGELOG.md` (a history must be allowed to name
  retired workflows), the test file itself (it is the detector, and spells retired numbers
  out in its own fixtures), `.terraform.lock.hcl`, and binary suffixes. A tracked file that is
  not valid UTF-8 is **reported, not skipped** — a silent skip takes a whole file out of
  coverage, and PowerShell 5.1 writes UTF-16 with `>`.
  Five shapes decide what counts as a workflow reference — a filename, an `NNN-slug`, the word
  "workflow" before a number, the `·` display form, a possessive — each anchored so version
  strings and backlog ids are not mistaken for one. A sixth shape, a backticked bare number,
  was written and then removed: it is the only shape carrying no workflow-specific token, so it
  read `` `443` ``, `` `404` ``, `` `600` `` and `` `127` `` as workflows, and a census over every
  tracked file here and in the sibling found it contributing no real detection in either.
  A reference that **names** a workflow (`200-build-everything.yml`) is excused only by an
  exactly-matched slug from a short allow-list; a reference to a **bare** number is additionally
  excused for `200`, because this appliance tells operators to "run workflow 200". Keeping those
  two cases apart is the point: while they shared one list, `200-build-everything.yml` passed the
  guard in silence, and `200` is the most-referenced number here.
  Verified by mutation, not by reading — a planted `workflow 211`, a planted `` `340-sync-keys` ``,
  a planted `200-build-everything.yml`, a planted `390-scan-images-v2.yml` and a planted UTF-16
  file were each reported, while a planted `` `443` `` correctly was not.
  Roughly half of this repository's real references are in prose forms no shape catches ("the
  same inputs as the Azure appliance's 210"); the guard covers the structured forms and does not
  claim more.
- **A guard over this appliance's `COSIGN_VERSION` pins, and the real count in `CLAUDE.md`**
  (board AWS ARCH-28). `CLAUDE.md` said the cosign release is "pinned identically here and in the
  core", which reads as two places. It is in **six** workflow files: `210-deploy.yml` and
  `220-fast-redeploy.yml` here, the same two in the Azure appliance (https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance/issues/61), and the core's
  `200-build-images.yml` (signs) and `390-scan-images.yml` (re-verifies). Bumping only what that
  sentence described would have left workflows verifying with a different cosign release than the
  one that signed the image. All six currently read `v3.1.3`, so no deploy was at risk — the
  instruction was wrong, and it is the only thing a person bumping the pin reads. `CLAUDE.md` and
  the `210`/`220` comments now name all six. `CosignPinInventoryTests` in
  `scripts/ci/test_workflow_regressions.py` fails if a workflow here gains or loses a pin, if `210`
  and `220` disagree, or if `CLAUDE.md` stops naming the count and the files. **Not covered:**
  nothing compares the three repositories — no repository can read another's tree in CI — so
  keeping the six equal is still a human job.
- **Least-privilege guard for the customer assessment role in `300-validate`**
  (`scripts/ci/test_assessment_role_least_privilege.py`, board AWS ARCH-12). 27 assertions over
  `New-CnaAwsAssessmentRole.ps1`, written to fail on a *property* rather than a spelling. It fails
  on an `attach-role-policy` call or a `ManagedPolicyArns` key; on an `sts:AssumeRole` resource ARN
  whose account field is neither 12 digits nor a variable validated to 12 digits (so a wildcard
  reached through a variable fails too); on an action inventory that is not EXACTLY the expected
  base set and EXACTLY the expected optional set, parsed from the whole of
  `New-ScannerPolicyDocument` rather than between sentinels; on a service prefix outside the
  allowlist, a mutating verb, or a `"*"` element in any `Action` list; on an IAM statement written
  anywhere the guard does not inspect; on an optional grant gated on anything but its own switch;
  on a trust policy — in the PowerShell document or the StackSet template — that does not name
  exactly the principal parameter, that names an account root or `*`, or that drops the
  `sts:ExternalId` condition; on a missing `ValidatePattern` for `-RoleName` or
  `-ScannerPrincipalArn`; on a `logs:` grant in the base policy or on `Resource "*"`; and on the
  external ID travelling as an `aws` CLI argument. It also parses the StackSet template as YAML and
  its embedded inline policy as JSON, so a template defect surfaces in CI instead of in a
  customer's management account during a StackSet operation. Standard library plus PyYAML, which
  the workflow step installs. Run against the pre-change script it aborts in `setUpClass` and exits
  1 — that script defines none of the structures the guard inspects. Its assertions were proved
  non-vacuous against 22 mutants of the current script, each applied to a throwaway copy; the guard
  catches all 22.
- **Customer-facing documentation for the assessment role** (`README.md` → Giving CNA read-only
  access to an AWS account): what the script does, the exact actions the customer grants and why,
  that the default grant reads no object, record, secret or log content, what the one switch that
  does read log content costs and how it is scoped, that the Reachability Analyzer collector is
  deliberately not covered, which accounts the role can be assumed in, what a re-run does and does
  not remove, and how to rotate and remove the access afterwards.
- **ALB ingress regression guard** (`scripts/ci/test_alb_ingress_restricted.py`, wired into
  `300-validate`'s `repository-guardrails` job). It walks every `infra/terraform/**/*.tf` document and
  fails if an ALB ingress rule admits the open internet without being gated on
  `var.restrict_alb_ingress_to_cloudfront`. It is form-insensitive on purpose: whitespace is
  normalised before matching, the security group is matched by any reference containing `alb`
  (resource, `local.`, `var.` or module output), and it covers `aws_vpc_security_group_ingress_rule`,
  the legacy `aws_security_group_rule` and inline `ingress {}` blocks. A CIDR that arrives through a
  variable is resolved to that variable's declared default, and a set of rules that between them
  cover `0.0.0.0/0` (the `0.0.0.0/1` + `128.0.0.0/1` split) is a finding; IPv6 counts as open only
  for `::/0`, so a narrow IPv6 range is not a false positive. It also asserts the prefix-list rule is
  TCP 443, that the toggle's *declared default* is `true` (the literal `false` is not forbidden —
  the escape hatch has to stay reachable), and that every workflow which plans or destroys the
  platform root passes the toggle and resolves an unset repository variable to restricted. Each
  evasion listed here has its own negative self-test.
- **Managed prefix-list permission probe in `100-validate-prereqs`.** The AWS access check now
  resolves `com.amazonaws.global.cloudfront.origin-facing` and reads one of its entries, read-only,
  so a deploy role missing `ec2:DescribeManagedPrefixLists` or `ec2:GetManagedPrefixListEntries`
  surfaces before a prod plan instead of failing the plan — or `330`'s destroy — in flight.
- **Workflow regression tests in `300-validate`** (`scripts/ci/test_workflow_regressions.py`,
  `scripts/ci/test_refuse_destructive_plan.py`). They fail on a duplicate key in any workflow file (the
  defect that invalidated `100-validate-prereqs`), on a GitHub App token without `repositories:`,
  and on a preflight secret check that accepts a placeholder; and they pin the destructive-plan guard
  for AWS resource types and addresses. The workflow tests install `pyyaml==6.0.3`.
- **Client installation and deployment guidance** (`README.md` → Client installation and first deployment). Documents explicit customer account/Region inputs, per-environment backend bootstrap, client-deploy versus upstream-image-publisher identity, required GitHub environment protection, deploy/verify/rollback/cleanup order, secret rotation, certificate prerequisites, and remaining owner-gated actions. Credential-encryption-key rotation is called out separately because existing encrypted values require the Core owner's supported re-encryption procedure.

### Changed
- **The customer assessment role is least privilege, and can be assumed only in named accounts**
  (board AWS ARCH-12). `New-CnaAwsAssessmentRole.ps1` no longer attaches `ReadOnlyAccess`,
  `SecurityAudit` and `AWSBillingReadOnlyAccess`; it writes one inline policy holding the 22
  configuration-read actions CNA network discovery calls unconditionally, each traced to its call
  site in the core's `cna/modules/network/discovery/`, and detaches those three managed policies
  from an existing role on re-run. It does not remove any other policy attached to the role by
  hand — it lists them and warns — so the guarantee is "none of those three, plus exactly the
  inline policy", not "no broader than a fresh role". `ReadOnlyAccess` was the material problem:
  AWS documents that it also reads *data* in storage services, which a network assessment never
  needs. **The default grant now reads no log content.** `logs:StartQuery` and
  `logs:GetQueryResults` were granted on `Resource: "*"`, which authorises a CloudWatch Logs
  Insights query against *every* log group in the account — application, Lambda, API Gateway, RDS
  and CloudTrail logs included — while the script header and README claimed the role could not read
  record contents. They now sit behind `-IncludeFlowLogSummary`, off by default, and are written
  against `arn:<partition>:logs:*:<account>:log-group:<prefix>*` from a required
  `-FlowLogGroupNamePrefix`; both actions take a log-group resource
  ([CloudWatch Logs actions and resources](https://docs.aws.amazon.com/service-authorization/latest/reference/list_amazoncloudwatchlogs.html),
  checked 2026-12-10). The header and README claims were corrected to match the policy. Cost
  Explorer and security-finding reads stay behind `-IncludeCostCollection` and
  `-IncludeSecurityCollection`, both off by default. `organizations:DescribeOrganization` is gone
  from the scanner user's inline policy: no core code path calls it with that user's credentials.
  `-RoleName` and `-ScannerPrincipalArn` now carry `ValidatePattern`, so `-RoleName '*'` can no
  longer produce `arn:aws:iam::<acct>:role/*` and an `…:root` principal is rejected rather than
  silently trusting every principal in an account. The StackSet parameters, including the external
  ID, travel through a temp file instead of the `aws` command line, and the template's inline
  policy is embedded as a `!Sub` block scalar so member accounts resolve their own partition and
  account id. Success messages now sit inside their `ShouldProcess` branches, so `-WhatIf` reports
  "Would …" instead of claiming a role was created. The
  scanner user's `sts:AssumeRole` permission is written against one ARN per account instead of
  `arn:…:iam::*:role/<name>`; the account list comes from `-AssumeRoleAccountIds`, or from the
  organization's ACTIVE accounts with `-OrganizationWide`, or is this account alone, resolved at
  runtime and never fixed at a call site. The StackSet template carries the same policy inline, so
  member accounts cannot drift from the management account's grant. **Not verified against a live
  AWS account:** the first assessment run after this change must be watched for `AccessDenied`.
- **The ALB admits traffic only from CloudFront** (AWS ARCH-01,
  [#70](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/70)). Both platform
  roots replaced the ALB security group's open 80 and 443 rules with a single TCP 443 rule sourced
  from the AWS-managed `com.amazonaws.global.cloudfront.origin-facing` prefix list, behind the new
  `restrict_alb_ingress_to_cloudfront` bool (default `true`, `nullable = false`); `moved` blocks take
  the two old unindexed rule addresses to `[0]`. The ALB security group's `description` changed to
  match, which forces its replacement — safe now because it carries `name_prefix` with
  `create_before_destroy`, is referenced only by the ALB and `app_from_alb`, and no AWS account has
  been provisioned. The escape hatch is the `ALLOW_DIRECT_ALB_INGRESS` repository (or environment)
  variable: `210` (plan and the apply job's re-plan), `330-teardown` and the `350`/`360` drift
  workflows all resolve it to `-var="restrict_alb_ingress_to_cloudfront=..."`, and an unset variable
  resolves explicitly to restricted. It is not exposed as a `workflow_dispatch` input, so the
  pipeline stays the way it is changed. `220-fast-redeploy` runs no Terraform and needed no change.
  Scope, stated plainly: this admits CloudFront edge servers of *any* distribution, so it narrows the
  path rather than closing it — the complete control additionally needs a secret origin header
  enforced at the ALB, which is deliberately left to AWS ARCH-03
  ([#72](https://github.com/saulpatino-cbts/Work-Cloud_Network_AWS_Appliance/issues/72)) because that
  issue rewrites the CloudFront origin configuration. No CloudFront origin, certificate, WAF or
  listener configuration changed here. The prefix-list resolution, the two required IAM permissions
  and the `moved` blocks are unverified against a live account: no `terraform plan` has been run.
- **Client AWS targets and Terraform state are environment-scoped.** The initializer requires the expected 12-digit account, Region, Region short code, and client repository; it verifies the active AWS account before writes and derives isolated state bucket/lock-table names per repository, account, Region, and environment unless existing names are supplied. Workflows read target variables from the selected GitHub environment and verify the account/Region before Terraform plans, re-plans, applies, destroys, drift plans, and teardown cleanup. No live account or GitHub setting was changed.
- **BYO-AI provider configuration fails closed.** Workload Terraform requires a non-empty, unique Anthropic/OpenAI allowlist for `byo-api`, requires the default engine to be allowed, and injects the same `CNA_BYO_AI_PROVIDERS` JSON into both `api` and `web`. A shared workflow helper validates the JSON before BYO plan/apply, teardown, or drift operations; SaaS remains configured for Bedrock. The application allowlist is not a network-egress control. Existing BYO deployments fail closed until the allowlist is configured and applied.
- **The upstream image publisher is distinct from the client deploy repository.** `230 · Image Update` and prerequisite validation use required `CORE_OWNER`/`CORE_REPO` values to identify the actual publisher and compare `IMAGE_SIGNING_IDENTITY` to that Core workflow. The client repository owner is not used as a fallback.
- **Shared deployment-contract follow-up is tracked in `TODO.md` → T-115.** Azure/Core parity and the Core credential-encryption-key rotation procedure remain unverified; no cross-repository parity is claimed.
- **Three infrastructure-review blockers were corrected locally.** The initializer's OIDC trust document now combines audience and subject under one valid `StringEquals` map; the isolated state-bucket list permission no longer applies an `s3:prefix` condition that can deny `HeadBucket`; and teardown stops on state-bucket deletion failure before attempting lock-table deletion. `REVIEW.md` R-016 (account isolation/IAM scope) and R-017 (prod approval bound to the exact applied plan) remain blocking and are not represented as resolved.
- **Dev/prod account and teardown lock-table isolation fail closed in the local draft.** The initializer requires the other environment's distinct AWS account and lock table, records both pairs as repository variables, and the AWS workflow plan, re-plan, apply, drift, redeploy, publish, teardown, and bootstrap paths validate their selected account before cloud operations. Teardown validates the selected lock table against both registrations before backend deletion. This does not narrow or live-verify broad service permissions; R-016 remains open for account-owner validation, and R-017 still blocks production because approval is not bound to the exact applied workload plan. No live AWS or GitHub changes were made.
- **Bedrock SaaS model selection is explicit and Region-aware** (board AWS-F-05). Removed the stale Claude model default. SaaS plans now require a customer-selected model ID or exact foundation-model/system-defined inference-profile ARN through `CNA_BEDROCK_MODEL_ID`; Terraform accepts either source shape and creates an application inference profile by default. `210` passes the setting to both workload plan paths and no longer treats an unrelated Anthropic model listing as access proof. AWS documentation identifies Region/model support and profile-only cases; the target account's model access and successful Converse call remain unverified under `REVIEW.md` R-005.
- **Cold-start API-before-web dependency added** (board AWS-F-06). The API ECS service waits for steady state, and the web ECS service depends on that service before creation, reducing the inferred Service Connect registration race. Static wiring is verified; actual Cloud Map propagation and first-request behavior require the customer's first deployment and log/health review.
- **Scale-to-zero verification behavior confirmed** (board AWS-F-08). The existing `210` apply step wakes API and web services from a zero desired count before waiting for stability, and the subsequent verification checks edge/application health without asserting ECS replica counts. The worker was later retired, so no worker count exists to verify. This is static code evidence only; dev runtime behavior remains a first-deployment acceptance check.
- **Backlog items follow the core's W12 workflow.** `CLAUDE.md` names the loop every change goes through (spec → specialist implementation → independent adversarial verification → the checks listed there → docs → draft PR, humans merge) and this repository's definition of done; the workflow itself lives in the core's `.claude/orchestration/workflows.md`.
- **Images are deployed by digest** (core `TODO.md` → T-701; v1.0 review findings RELEASE-001 / IMG-012). `230-image-update` now requires the core manifest's `digests{}` and composes the pinned reference `docker.io/<ns>/cna:<role>-sha-<7>@sha256:<digest>` for the api, worker, web and migrator images — the tag stays for people and for the web tier's image-update check, the digest is what the platform pulls — and passes all four to `210` (new `migrator_image` input). A manifest without `digests{}` fails the update with a message to rebuild the core first. `210-deploy` refuses any empty or floating (`*-latest`) reference, drops the `migrator-latest` default and the never-working "resolve from the appliance's own build manifest" step, validates every image input with one shared `validate_image_ref` function (pinned accepted, tag-only accepted with a warning, anything else refused), and records the pinned references in the release catalog. Rollback takes `previous_migrator_image` through `workflow_call`; a dispatch rollback resolves the migrator from the catalog record that matches `previous_api_image` (GitHub caps `workflow_dispatch` at ten inputs). `220-fast-redeploy` applies the same validation; `350`/`360` no longer fall back to floating tags when the catalog has no image (they fail instead); `100-validate-prereqs` checks Docker Hub pull access with an authenticated tags listing rather than by pulling `*-latest`. Terraform image variables lose their `example-namespace/*-latest` module defaults and document the pinned form. Shared change — `230`, `resolve_rollback_target.py`, `validate_image_ref` and the `update-available` issue template are byte-identical in the sibling appliance.
- **`320 · Publish Delivery Portal` runs a verified, digest-pinned CLI image** (board AWS ARCH-11). The workflow pulled and ran the CNA CLI container by tag, with `image_tag` defaulting to the floating `latest`, and handed that container the run's AWS session credentials without any signature check. It now validates `CORE_OWNER`/`CORE_REPO`/`IMAGE_SIGNING_IDENTITY`, fetches the core's `.deployment-catalog/latest-build.json` through the scoped GitHub App token and resolves `images.cli` + `digests.cli` to the combined `docker.io/<ns>/cna:sha-<7>@sha256:<digest>` form — the same manifest, the same validation and the same pinned shape `230-image-update` already uses. `image_tag` no longer defaults to anything; when supplied it must be an immutable `sha-<7>` tag matching the manifest, and `latest` or any other floating tag is refused with an explicit error. `scripts/ci/verify_image_signature.sh` (the script `210`/`220` call, unchanged, under the same `COSIGN_VERSION`) verifies the keyless signature and SLSA provenance against `IMAGE_SIGNING_IDENTITY` before the image is pulled or run. Every manifest value is matched whole with `[[ =~ ]]`, not line-wise with `grep`, so a string carrying a newline cannot smuggle extra `KEY=VALUE` lines into `$GITHUB_ENV`. `scripts/ci/test_workflow_regressions.py` pins the new behaviour. What the workflow publishes, its `dev` environment and its permissions are unchanged. Shared change — the resolve step body, the verification step and the step ordering are intended to be identical in the sibling appliance's `320-publish-portal.yml`, which still has the same defect and is fixed separately; only the AWS target/role steps are cloud-specific. No workflow run was triggered, so the resolution and verification logic is reasoned about, not executed.

### Removed
- **`TODO.md` and `REVIEW.md`**; the backlog and human decisions moved to the CNA Total Workboard
  (<https://github.com/users/saulpatino-cbts/projects/1>). Existing `T-###` / `R-###` ids stay valid as
  the prefix of the matching issue title. `scripts/validate_documentation_model.py` now allows only
  `README.md`, `CHANGELOG.md` and `CLAUDE.md` at the root and fails if either retired file returns.
- **The worker service and every worker image input** (core `REVIEW.md` R-016, core `TODO.md` T-725,
  this repository's `TODO.md` → T-118). The core retired the `cna-worker` image, a run-once placeholder
  superseded by `POST /publish` in `cna-api`, and its `latest-build.json` no longer carries `worker`;
  `230`'s guard required `.images.worker` and failed on every run. Removed: the worker ECS task
  definition, service and autoscaling target and policies; the worker log group (from Terraform state
  only; see below), metric filters
  (`*-worker-errors`, `*-worker-task-duration`), error-rate alarm and ECS CPU/memory alarms; the
  `worker_image` Terraform variable, the worker env/secret maps and the `enable_scale_to_zero` variable,
  which only collapsed the worker; the `worker_image` and `previous_worker_image` inputs of `210-deploy`
  and the `worker_image` input of `220-fast-redeploy` (a coordinated input-contract change, identical in
  the Azure appliance); the worker leg of `230`, `330`, `350` and `360`; `EFFECTIVE_WORKER_IMAGE` from
  `resolve_rollback_target.py`, which still accepts older release-catalog records that carry
  `worker_image`. `230` accepts a manifest with or without `worker`; `210` and `220` no longer take a
  worker input. The worker log
  group is an `aws_cloudwatch_log_group`, a type `210`'s destructive-plan guard refuses to delete, so
  each workload root carries a `removed` block with `lifecycle { destroy = false }`: the group leaves
  state as `forget`, not `delete`, and its logs expire on their retention. This supersedes the AWS-F-08
  entry above (`210` now rolls only web and API). New regression tests: `230` accepts manifests with
  and without `worker`, nothing in the workflows, CI scripts or Terraform references a worker except
  that `removed` block, the destructive-plan guard lets a `forget` through, and the rollback resolver
  (`scripts/ci/test_resolve_rollback_target.py`, now run by `300-validate`) ignores `worker_image`.
  Shared change: `230-image-update.yml`, `resolve_rollback_target.py`, its test and the
  `update-available` issue template are byte-identical in the Azure appliance.

### Fixed
- **`380 · Project Board` no longer fails an issue or a pull request** (board issue #162).
  The board is user-owned, and a GitHub App installation token cannot write a user-owned
  Projects v2 board: `gh project item-add` exits non-zero with `unknown owner type`. The add
  step let that exit propagate, so every newly opened issue and pull request got a red
  `380 · Project Board` run that said nothing about the item. Every run that reached the add has failed: 38 of 38 here, the other 74 skipped for an unset board variable. 380 is bookkeeping and
  gates nothing, so a board that will not accept the item is now a `::warning::` carrying
  `gh`'s own message, and the run succeeds. The entitlement gap is unchanged and board issue
  #162 stays open; this stops it reporting as a build failure, and it does not file the items.
  A failure that is *not* that gap says so instead of citing #162, a malformed
  `PROJECT_BOARD_URL` still fails the run, and a credential pasted into that variable is
  redacted before it reaches the log (a repository variable is never masked the way a secret
  is). The success line also reported nothing useful: it read `.content.url`, which belongs to
  `item-list`'s shape, while `item-add` exports `{id, title, body, type, url}` — so jq returned
  null and the item URL was silently dropped. Eight cases in `scripts/ci/test_workflow_regressions.py` (`ProjectBoardShellTests`) run the step's own shell
  body against a mocked `gh`; reverting the step fails two of them, and the field set is pinned
  separately. Mirrored byte-identical in the Azure appliance and the core, which gains its own copy of 380.
### Security
- **The customer-managed KMS key declares an explicit key policy** (board AWS ARCH-02). The key had
  none, so AWS applied the default — account root with `kms:*`, which only enables IAM-based access —
  while the same key is passed to four CloudWatch log groups and to the alarm SNS topic. Both of those
  services use a key under their own service principal and read the KEY policy, so an IAM policy on a
  role cannot grant them anything; the associations were unsupported. `aws_kms_key.this` in the
  identity module now sets `policy` inline — not through a separate `aws_kms_key_policy` resource,
  which nothing downstream references and which Terraform would therefore be free to create *after* a
  log group or the alarm topic — granting the account root `kms:*` (keeping S3, RDS and the ECS and
  deploy roles working, and keeping the key manageable), the regional `logs.<region>.amazonaws.com`
  principal `kms:Encrypt`, `kms:Decrypt`, `kms:ReEncrypt*`, `kms:GenerateDataKey*` and `kms:Describe*`
  conditioned on `kms:EncryptionContext:aws:logs:arn` for this deployment's `/ecs/<name_prefix>/*` log
  groups, and `cloudwatch.amazonaws.com` `kms:GenerateDataKey*` and `kms:Decrypt` conditioned on
  `aws:SourceAccount`. (Secrets Manager is deliberately absent from that list: `modules/runtime` sets no
  `kms_key_id` on any secret, so the secrets still use the AWS-managed `aws/secretsmanager` key — board
  AWS issue #74.) `scripts/ci/test_kms_key_policy.py`, run by `300-validate`, fails if a module
  *declares* an `aws_kms_key` whose attached key policy omits those service grants, denies them, or
  hardcodes a Region in the logs principal — and fails just as loudly, naming itself, when the policy is
  written in a form it cannot parse (`jsonencode`, a variable, a non-literal list). It cannot see a key
  supplied from outside the module, so the modules that consume one are pinned in an inventory that
  fails the test when it changes. This also clears the key-policy blocker on the alarm notification path
  of board AWS ARCH-08 (issue #77); the missing SNS subscription and the ALB alarms remain open there.
  Static Terraform evidence only: no plan or apply was run and no AWS account was touched, so the apply
  ordering is reasoned from the dependency graph and AWS documentation, not observed.
- **A manifest value can no longer forge a workflow output in `230-image-update`** (board AWS
  ARCH-15). Every value taken out of the core's `.deployment-catalog/latest-build.json` was checked
  with `printf '%s' "$VAR" | grep -Eq '^...$'`. `grep` matches one *line*, so a value whose first
  line was well formed passed the check and carried its remaining lines into `$GITHUB_OUTPUT`, each
  becoming its own `KEY=VALUE` — in a job that goes on to call `210-deploy`. Reproduced locally:
  `printf 'sha-abcdef1\nINJECTED=yes'` gives `grep -Eq '^sha-[0-9a-f]{7}$'` exit 0, and the
  whole-value form `[[ =~ ]]` exit 1. The compare step now declares each expected form once
  (`RE_SHA_TAG`, `RE_COMMIT`, `RE_RUN_ID`, `RE_IMAGE`, `RE_DIGEST`, `RE_IMAGE_REF`,
  `RE_SOURCE_REPO`, `RE_AI_MODE`, `RE_BEHIND`, `RE_NAMESPACE`) and resolves it at the call site;
  matches with bash's `[[ =~ ]]`, which tests the whole value; and writes through one `emit` helper
  that refuses any value containing `\n` or `\r`, re-checks it against its form, and writes it as a
  heredoc whose delimiter is `cna_$(openssl rand -hex 16)`. `run_id` was previously written with no
  validation at all; it is now digits-only. `commit` is checked as a 40-hex SHA when the manifest
  carries one. Error messages no longer echo an unvalidated value back into the log. Four new
  assertions in `scripts/ci/test_workflow_regressions.py` (`ManifestValueInjectionTests`) fail
  against the pre-fix file. **Not verified:** no `230` run against a live core manifest — the
  change is proved statically and by running the `emit` helper and the two matching forms in bash
  locally, not by a workflow run.
- **Every GitHub App token says which permissions it needs** (board AWS ARCH-21). `actions/create-github-app-token`
  mints a token carrying *every* permission the App installation holds unless a `permission-*` input
  narrows it; none of the four call sites set one, so a full-permission token lived for the length
  of jobs that also hold the AWS deployment session. `230`'s token reads one file from the core
  repository and now asks for `permission-contents: read`. The `210` plan, `210` apply and `330`
  tokens exist only to configure Terraform's `github` provider, and this appliance declares no
  `github_*` resource or data source (`grep -rn 'resource "github_\|data "github_' infra/` returns
  nothing), so each asks for `permission-metadata: read` and carries a comment saying to widen it
  deliberately if a `github_*` resource is ever added. `permission-metadata` was confirmed to be a
  real input of the pinned action SHA. The new guard fails any call site with no `permission-*`
  input, or with one granting `write`. **Not verified:** no live run — whether the `github`
  provider tolerates a metadata-only token in `210`/`330` has not been observed, and no workflow in
  this repository has yet run against a live AWS account.
- **No credential reaches `curl` on a command line** (board AWS ARCH-22). `CLAUDE.md` says secrets
  travel "never on a command line", and four call sites did exactly that, where `argv` is readable
  through `/proc` by every process in the job: `230`'s manifest fetch and its prod-request array
  (`-H "Authorization: Bearer $GH_TOKEN"`), and `100`'s Docker Hub token request
  (`-u "${DOCKERHUB_NAMESPACE}:${DOCKERHUB_TOKEN}"`) and registry call
  (`-H "Authorization: Bearer ${TOKEN}"`). Each now writes its credential into a `curl --config`
  file that `mktemp` creates mode 600 under `$RUNNER_TEMP` and an `EXIT` trap removes, and passes
  `--config "$CURL_CONFIG"` instead. The new guard fails on `-H`/`--header` with an `Authorization:`
  header or on `-u`/`--user` with an interpolated value anywhere in a workflow's shell, including
  inside a bash array. **Not verified:** no live run; the config-file form has not been exercised
  against api.github.com or auth.docker.io from a runner. **Found and not changed:** the Entra
  probe in `100` still passes `client_secret=probe` in a `-d` argument — a deliberately bogus
  literal, not a secret, so the guard deliberately ignores a `-d` value with no interpolation.
- **`230-image-update.yml` is byte-identical in both appliances** (AWS `TODO.md` → T-117). The two
  copies had drifted by about 40 lines while enforcing the same policy. The upstream-source check is now
  its own first step, `Validate upstream source independently of client repository`, and runs **before**
  any GitHub App token is requested (AWS previously requested the token from unvalidated variables).
  It requires `CORE_OWNER` to be a valid GitHub login, `CORE_REPO` to be a valid repository name, and
  `IMAGE_SIGNING_IDENTITY` to be exactly
  `https://github.com/<CORE_OWNER>/<CORE_REPO>/.github/workflows/200-build-images.yml@refs/heads/main`.
  `scripts/ci/test_workflow_regressions.py` runs that step against good and bad values.
- **GitHub App tokens in `210` and `330` are scoped to this repository** (mirrors Azure `TODO.md`
  → T-108). Both `210` tokens and the `330` token covered every repository the App is installed on;
  each now sets `repositories: ${{ github.event.repository.name }}`. `230` still names the core
  repository on purpose. The App must therefore be installed on this repository as well as the core.
- **The `210` plan job publishes action counts only, never plan text** (mirrors Azure `TODO.md` →
  T-108). The job summary used to carry up to 2000 lines of `terraform show` output. Provider-generated
  values and future schema mistakes may not carry a sensitivity marker, so only `create`/`update`/
  `delete` counts are published. Trade-off: the apply approver no longer reads the plan text in the
  summary; the apply job re-plans after approval, and binding the approval to the applied plan stays
  open under `REVIEW.md` R-017.
- **`refuse_destructive_plan.py` can protect exact resource addresses** (mirrors Azure). It is now
  byte-identical to the Azure copy: `PROTECTED_RESOURCE_ADDRESSES` is optional and independent of
  `PROTECTED_RESOURCE_TYPES`, and quoted instance keys are refused. AWS sets no addresses today, so
  behaviour is unchanged until a workflow supplies them.
- **Every image is verified against the core's signature and provenance before it is deployed** (core `TODO.md` → T-703; v1.0 review findings RELEASE-003 / IMG-012). The core's `200-build-images` now signs each published digest with cosign (keyless, under its own GitHub Actions OIDC identity) and attaches BuildKit's SLSA v0.2 provenance as a cosign attestation. New shared `scripts/ci/verify_image_signature.sh` runs in `210` on all four images right after the pull-access check, before any plan, and in `220` on every image named: `cosign verify` with the exact certificate identity and issuer, `cosign verify-attestation --type slsaprovenance02`, the attestation subject equal to the digest being deployed, and `predicate.builder.id` under the core repository's `actions/runs/`. The trusted identity is the new repository variable `IMAGE_SIGNING_IDENTITY` (`100` checks it is set) — never the manifest, the dispatch payload or an input — so a tag re-pointed on Docker Hub or an image pushed with the registry credential from anywhere else cannot be rolled out. cosign `v3.1.3` via `sigstore/cosign-installer` (SHA-pinned), the same release the core signs with; the verifier accepts either proof of signing time cosign 3 supports (a Sigstore TSA signed timestamp or Rekor's integrated timestamp), so verification keeps working when Sigstore's signing config moves to Rekor v2. `REVIEW.md` → R-014 records the roll-out order: images built before the core change (including every rollback target recorded so far) do not verify.
- **The image signature verifier accepts both cosign attestation encodings** (`TODO.md` → T-114). cosign v3.1.3 has been observed emitting DSSE envelopes as well as direct in-toto statements. `verify_image_signature.sh` normalizes JSONL and JSON-array output, decodes only the expected in-toto DSSE payload type, and applies the same SLSA v0.2 subject-digest and trusted core-builder-prefix checks to either format. Malformed JSON/base64, unsupported statements, tag-only references, and mismatched digest or builder fail closed. Offline mocked-cosign regression cases are wired into `300 · Validate` and pass locally. The verifier and test script are byte-identical to the Azure worktree. Verification against a real published private digest remains unverified.
- **The API is no longer reachable from the internet, and it now requires a token** (v1.0 review findings SEC-001 / NET-AWS-003 / NET-AWS-004). The internet-facing ALB forwarded `/health`, `/metrics`, `/chat`, `/reports/*` and `/api/v1/*` straight to cna-api, which had no authentication, while the web tier was never told where the API was (`CNA_API_INTERNAL_URL` was injected on Azure only). The api target group, listener rule and load-balancer attachment are gone; the api service registers in an ECS Service Connect namespace and the web container reaches it as `http://api:<port>` through a self-referencing security-group rule on the api port. The runtime module generates `CNA_API_TOKEN` (`random_password`, 48 characters) into Secrets Manager `${prefix}/api-token`, and both the api and the web task definitions receive it as a `valueFrom` secret — the core's API rejects every request without `Authorization: Bearer <token>` (except `/health` and `/ready`) and refuses to start in appliance mode without it. **Upgrade order:** apply this release with `210` before letting `230` roll the core images that carry the token check.
- **Workflow inputs no longer reach the shell unquoted** (DEVOPS-001, DEVOPS-009). Every `${{ inputs.* }}`, `${{ github.event.* }}`, `${{ steps.*.outputs.* }}` and `${{ vars.* }}` that was interpolated into a `run:` block in `000`, `210`, `220`, `230` and `330` is bound through `env:` and referenced as a quoted variable; image references and names are additionally allow-listed by pattern. `230-image-update` validates the dispatch payload before it can start `210`: the namespace shape, `sha_tag`, and every `images.*` against `^docker\.io/<DOCKERHUB_NAMESPACE>/cna:(api|web|worker|migrator)-sha-[0-9a-f]{7}$` with the tag equal to `<role>-<sha_tag>`; its job permissions are the minimum each job needs.
- **Terraform plan files are no longer uploaded as artifacts** (DEVOPS-002). A saved plan stores variable values in plaintext, so the `tfplan-*` artifacts carried the database admin password, the Entra client secret, the NextAuth secret and the credential-encryption key for anyone with read access. The plan text goes to the step summary and the apply job re-plans. Past artifacts still need deleting — `REVIEW.md` → R-010.
- **`340-sync-keys` is removed** (DEVOPS-003). It exported every runtime secret into a downloadable `.env` artifact. Secrets stay in Secrets Manager; the console is the read path.
- **Prod-destroying jobs run under the `hub` environment** (DEVOPS-005 / DEVOPS-AWS-002). `330-teardown`'s destroy, drift-cleanup, secret-purge and backend-destroy jobs for `prod` now wait for `hub`'s required reviewers; the typed `DESTROY` confirmation is re-checked before deletion protection is lifted.
- The deploy role's new Cloud Map permission is scoped to the namespace and service lifecycle actions Terraform and ECS Service Connect use, not `servicediscovery:*`.

### Fixed
- **`100-validate-prereqs` never checked the repository out** (board AWS ARCH-16). Its one job
  runs `source "$GITHUB_WORKSPACE/scripts/ci/assert_distinct_aws_accounts.sh"`, and the file
  contained no `actions/checkout` at all, so on a fresh runner that path is an empty directory and
  the assertion that stops dev and prod resolving to the same AWS account either never ran or
  failed the preflight for the wrong reason. The job now starts with the same SHA-pinned
  `actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0  # v7.0.0` every other job in the
  repository uses. The new guard walks every job in every workflow, and fails when a step's shell
  reads `$GITHUB_WORKSPACE` or a `scripts/…/` path with no checkout earlier in that job; it also
  fails if the repository ever carries two different checkout pins. **Not verified:** which of the
  two runtime behaviours the preflight had is still unknown — no live run was observed before or
  after, so the fix is proved statically only.
- **`scripts/ci/test_verify_image_signature.sh` is byte-identical to the Azure copy again.** It had
  drifted by two lines (digest fixtures built with `printf` instead of literals); behaviour is the same.
- **`100-validate-prereqs.yml` was an invalid workflow file.** The "Check required GitHub Variables"
  step declared `AWS_REGION` twice in its `env` map, so GitHub rejected the whole file: every push
  produced a failed run named after the file path and the workflow could not be dispatched. The
  duplicate key is removed and a stale comment claiming the job has no `environment:` key is
  corrected. Every workflow in the Core, AWS and Azure repositories was scanned for duplicate keys;
  none other was found.
- **ECS health checks used `curl`, which the core images do not ship** (NET-AWS-001). Every api and web task would have been marked unhealthy and restarted in a loop. The api check is a Python `urllib` probe of `/health`; the web check is a Node `fetch` of `/api/health`.
- **`enable_scale_to_zero` can no longer park the api and web at zero** (NET-AWS-006) — target-tracking cannot scale a service from 0, so dev would have stayed down after its first idle window. The api and web keep `max(1, min_count)`; only the worker honours scale-to-zero.
- **Availability zones derive from the region** (NET-AWS-007). `us-east-1a`/`us-east-1b` were hardcoded; the platform roots now read `data.aws_availability_zones` (overridable with `availability_zones`), and `320-publish-portal` uses the `AWS_REGION` variable.

### Changed
- `README.md`: `340` removed from the layout, scope and configuration tables.
- The core's build manifest now also carries `digests{}` (`docker.io/<ns>/cna@sha256:…`) next to `images{}`; `210` still deploys by immutable tag — moving to digests is the core's `TODO.md` → T-701.

### Added
- **The destroy guard also protects S3 buckets** (mirror of the Azure appliance's T-101 widening, which added the Foundry account, its model deployment and the storage account there). `210`'s apply job now refuses a plan that would delete or replace an `aws_s3_bucket` on top of the CloudWatch log-group and RDS guard — the artifacts, static-site and edge-log buckets hold data no re-apply brings back.
- **`380 · Project Board`** (`TODO.md` → T-103). Adds every newly opened or reopened issue and pull request — `230`'s `update-available` issues especially — to the one GitHub Project shared with the core and the sibling appliance, with `gh project item-add` (no third-party action to pin). Inert by design until the core's `REVIEW.md` R-012 chooses the token: the job is skipped while the `PROJECT_BOARD_URL` variable is unset and exits with a notice while the `PROJECT_BOARD_TOKEN` secret is unset, never failing an issue or PR over a missing board. Shared workflow — identical in the sibling appliance in the same change set.
- **`210` refuses a plan that would destroy the log store or the database** (mirror of the Azure appliance's `TODO.md` → T-103 guard). Right before each `terraform apply`, the apply job runs `terraform show -json tfplan` through the new shared `scripts/ci/refuse_destructive_plan.py`, which fails the run if any `aws_cloudwatch_log_group` or `aws_db_instance` would be deleted or replaced — history no re-apply brings back. The protected types are the step's `PROTECTED_RESOURCE_TYPES`; a human fixes state or knowingly lifts the guard for one run. Shared script and step, identical to the Azure appliance's.
- **`210` verifies the Bedrock path from inside the environment** (the AWS twin of the Azure appliance's `TODO.md` → T-104). The manifest's `bedrock_model_access` and `bedrock_task_role_inference` were hardcoded `required` and nothing ever flipped them. In `saas` mode the apply job now runs a one-off Fargate task — same cluster, subnets, task role and api image as `cna-api` — executing `scripts/ci/probe_bedrock_path.py`: one Converse call against the model or inference profile the api is configured with. Success passes both; a denial naming the model fails `bedrock_model_access` (the console opt-in `REVIEW.md` R-005 asks for); any other failure leaves it `unverified`. The verdicts enter the manifest through `update_apply_evidence.py` (new optional `AI_PATH_CHECKS` input), and `evaluate_deployment_evidence.py` now refuses `healthy` — and the catalog entry — while any validation check is not `passed` / `not_applicable`, recording the outstanding checks instead. Shared scripts mirrored from the Azure appliance in the same change set.
- **A failing drift check now reaches a person** (`TODO.md` → T-110). `350 · Drift Detection · dev` and `360 · Drift Detection · prod` gain a `report-failure` job that runs when the drift job fails and opens a GitHub issue assigned to the repository owner, deduplicated by exact title so a month of daily failures is one issue that gets staler and louder — each further failure adds a comment — instead of the workflow-author e-mail that a bot-authored schedule sends to nobody. The platform `terraform init` step now classifies the failure: a missing state backend or an empty state is "the dev/prod environment does not exist" (a deleted or never-deployed environment — the five-week silence behind T-110), everything else "the drift check failed"; the two get different issue titles and messages. Drift itself is still a run warning, never an issue. Shared workflow change — mirrored in the Azure appliance in the same change set.
- **Edge access logging** (`TODO.md` → T-111, `terraform-aws:edge-access-logging`). The storage module gains a `<prefix>-logs-<hex>` bucket — SSE-S3, versioned, public access blocked, objects expiring after `log_retention_days`, ACLs left enabled because CloudFront standard logging delivers through the `awslogsdelivery` bucket ACL — and the security module writes CloudFront standard logs to it under `cloudfront/` (cookies excluded) and the WAF web ACL's logs to a us-east-1 CloudWatch log group `aws-waf-logs-<prefix>` with the `cookie` and `authorization` headers redacted, so edge traffic and blocked requests are auditable without a session token ever landing in a log line. Both are behind the roots' `enable_edge_logging` (default `true`); the log group uses the CloudWatch service key because the platform's customer-managed key lives in the deployment region and cannot encrypt a us-east-1 group. New workload outputs `logs_bucket` and `waf_log_group_name`; `330`'s pre-destroy bucket emptying includes the `-logs-` prefix. Cloud-specific Terraform and the AWS-only destroy step — no sibling change.
- **RDS observability options** (T-111, `terraform-aws:rds-observability-options`). The database module takes `performance_insights_enabled` (encrypted with the platform KMS key, 7-day retention by default), `monitoring_interval` (a non-zero value creates the `<prefix>-rds-monitoring` role with `AmazonRDSEnhancedMonitoringRole` and turns enhanced monitoring on) and `iam_database_authentication_enabled`, surfaced on the roots as `db_performance_insights_enabled`, `db_monitoring_interval` and `db_iam_authentication_enabled`. Prod enables Performance Insights and 60-second enhanced monitoring; dev enables neither; IAM authentication is off in both because the application connects with `DATABASE_URL`.
- **The seven operational workflows are real** (`TODO.md` → T-102): `000 · Bootstrap Backend`, `100 · Validate Prerequisites`, `220 · Fast Redeploy`, `330 · Teardown Platform`, `340 · Sync Local Keys`, `350 · Drift Detection · dev` and `360 · Drift Detection · prod` replace their fail-fast scaffolds with the Azure sibling's job shape, step for step, on unchanged inputs. `000` creates and hardens the state bucket (versioning, SSE-KMS, public access blocked), creates the `LockID` lock table, initialises the platform state and confirms the `TFSTATE_*`/`AWS_REGION*` variables — idempotent against what `scripts/Initialize-CnaAwsGitHubSecrets.ps1` already made. `100` checks the secrets and variables the README table lists (`CNA_ENTRA_TENANT_ID` included), probes that the Entra client id still exists, checks Docker Hub pull access, assumes the deploy role and verifies its reader and deploy-write policies, the state backend and Bedrock model access (R-005, the AWS twin of Azure's provider-registration check). `220` rolls one or more ECS services to a new image with `scripts/ci/ecs_update_image.sh` (a new task-definition revision from the current one, tagged so the deploy role's tag-scoped ECS permissions apply, then a forced deployment) and probes `/api/health` through CloudFront. `330` keeps the safety gates, then — AWS having no resource group to delete — runs a real `terraform destroy`, workload then platform, after forgetting the deploy identity in state (so the destroy cannot delete the role it runs as), lifting RDS deletion protection and emptying the versioned buckets; it clears both state objects, previews and optionally deletes tagged leftovers, force-deletes secrets still in their recovery window (the twin of Azure's soft-delete purge) and, on request, removes the backend — refusing while the other environment still has state in the shared bucket. `340` reads the four Secrets Manager secrets plus the Bedrock contract values from the api task definition into a 1-day `.env` artifact; there is no firewall window to open or close. `350`/`360` plan both roots with `-detailed-exitcode` against the images and `ai_mode` recorded in the release catalog, warn on drift, and fail when the plan itself errors (same handling as the Azure appliance, which already has it); `350`'s daily schedule is present but commented out until dev has been deployed once. Authored and validated (YAML, every `run` block under `bash -n`, yamllint, every action SHA-pinned, `terraform validate`), not yet run.

### Changed
- **`TODO.md` → T-104 closed** ("consume the `github_deploy_role_arn` output in CI"): the wiring it asks for has been in place since `210` (T-101) and the operational workflows (T-102) — every AWS-touching workflow assumes `AWS_DEPLOY_ROLE_ARN` through OIDC with `id-token: write` and no long-lived key. What remains is the secret's value, which is `REVIEW.md` R-003's repository-admin step. Documentation only.
- **The X-Ray daemon sidecar is pinned** (T-111, `terraform-aws:xray-sidecar-latest-tag`): `public.ecr.aws/xray/aws-xray-daemon:3.7.0` through the compute module's new `xray_daemon_image` variable, whose validation rejects `:latest` and untagged references, so a task-definition rebuild can no longer change the running daemon silently. Bump the default deliberately.
- **The two ECR interface endpoints are off by default** (T-111, new finding `terraform-aws:ecr-endpoints-unused`). Both platform roots gain `enable_ecr_endpoints` (default `false`) gating `ecr.api` and `ecr.dkr`: the appliance pulls its images from Docker Hub and the X-Ray daemon from ECR Public, neither of which a private ECR endpoint serves, so the pair was an hourly charge per AZ that carried no traffic. The default platform now creates seven endpoints; `TODO.md` → T-105 records the change. Enable the variable only if the images are ever mirrored into a private ECR registry.
- **The deploy-write IAM policy allows `dynamodb:CreateTable`, `DescribeTable` and `TagResource`** on top of the state-lock item actions, so `000` can create the lock table under CI; `DeleteTable` is deliberately absent — the table outlives every environment and only an account admin removes it. The bootstrap script's inline copy matches.


- **`210 · Deploy` is a real release workflow** (`TODO.md` → T-101). The fail-fast scaffold is replaced by the Azure sibling's four jobs, step for step, with the same inputs, artifacts and release-catalog contract: `policy-gates` (Docker Hub defaults and pull check, `terraform fmt`/`init`/`validate` on both roots, a curated Checkov gate of 22 `CKV_AWS_*`/`CKV2_AWS_*` checks chosen from a scan of the roots so it blocks regressions rather than day one, a read-only Bedrock model-access warning for `saas`), `plan` (SHA-pinned images from `latest-build.json`, GitHub App token, platform plan, workload plan with the platform outputs passed as `-var` — the AWS roots take `vpc_id`, subnet and security-group ids as variables where Azure uses data sources — and the deployment manifest), `apply` (under `hub` for prod: platform apply, post-platform workload re-plan and apply, `aws rds wait db-instance-available`, the database migration as a one-off Fargate task registered from the api task definition with the migrator image and only `DATABASE_URL` from its secrets, an ECS service roll — dev services asleep at scale-to-zero are woken to one task for verification — the NextAuth redirect-URI report against the CloudFront domain, and the apply evidence) and `verify` (reachability poll on the CloudFront domain, ALB target-group healthy percentage written in the Azure Monitor shape `evaluate_deployment_evidence.py` already reads, non-blocking CloudWatch success-rate telemetry, CloudFront distribution state as the promotion record, ACM expiry when `CNA_ALB_CERTIFICATE_ARN` is set, evidence evaluation, catalog persist/commit/push, provenance artifact). Cloud swaps only: `aws-actions/configure-aws-credentials` with `AWS_DEPLOY_ROLE_ARN`, the S3/DynamoDB backend with `<env>/{platform,workload}.tfstate` keys, `TF_VAR_db_admin_password` / `TF_VAR_dockerhub_token` in place of the Azure names, `saas ⇒ bedrock` for `ai_engine_default`, and no Key Vault/storage firewall windows or private-link approval (IAM-gated services need none). New repository variables: `CNA_ENTRA_TENANT_ID` (AWS has no Azure OIDC secret to read the tenant from), optional `AWS_TARGET_ACCOUNT_ID` and `CNA_ALB_CERTIFICATE_ARN`. Every action is SHA-pinned, including `actions/create-github-app-token`. Authored and validated (YAML, every `run` block under `bash -n`, `terraform validate` on all four roots, the Checkov gate green on dev and prod), not yet run — there is no account (`REVIEW.md` R-001); the first live run is T-108's.
- **`scripts/ci/update_apply_evidence.py` records a cloud-neutral `edge_host_name`** (Front Door endpoint on Azure, CloudFront domain on AWS) beside the existing Azure keys, plus `cloudfront_distribution_id`, `ecs_cluster_name`, `alb_dns_name`, `db_address` and `artifacts_bucket` when set; an Azure run's output is unchanged apart from the added key. Shared script — mirrored to the sibling appliance in the same change set.

### Fixed
- **The deploy-write IAM policy now allows `bedrock:*`, `sns:*` and `xray:*`** (T-111, the account-independent part of `terraform-aws:gated:oidc-role`). The stack creates a Bedrock inference profile (and an optional guardrail), an SNS alarm topic and an X-Ray sampling rule, but only the bootstrap script's inline copy of the policy allowed them; once `terraform import` hands the role to Terraform and the managed policy replaces that copy, the very next `210` apply would have failed on the first of them. The module and the script's copy carry the same action list again. The wider tightening to concrete resource ARNs stays gated on the first live account (`REVIEW.md` R-003).
- **The deploy-write IAM policy denied every ECS create and describe call.** `modules/identity` scoped `ecs:*` by `aws:ResourceTag/Project`, but a create call has no resource tag yet (IAM evaluates `aws:RequestTag` there) and `Describe*`/`List*` carry no resource, so the first `terraform apply` and `210`'s migrator `run-task` would both have failed with AccessDenied. Split into `ECSCreateTagged` (`CreateCluster`, `CreateService`, `RegisterTaskDefinition`, `RunTask`, `TagResource` with `aws:RequestTag/Project`), `ECSRead` (`Describe*`, `List*`, `DeregisterTaskDefinition`) and the unchanged tag-scoped `ecs:*` for mutations. The bootstrap script's inline copy carries the same three statements. Found while authoring T-101; the wider least-privilege tightening stays T-111.
- **AWS bootstrap and scanner-account scripts** (`TODO.md` → T-112), the counterparts of the Azure appliance's `Initialize-CnaGitHubSecrets.ps1` and `New-CnaAssessmentServicePrincipal.ps1`. `scripts/Initialize-CnaAwsGitHubSecrets.ps1` creates, idempotently and under the operator's `aws` and `gh` sessions, everything `REVIEW.md` R-001 – R-003 ask a human for: the GitHub OIDC provider, the environment's `<project>-<env>-<region_short>-github-deploy` role with the identity module's exact trust policy (so `terraform import` adopts it drift-free — the script prints the five import commands), its three reader policies and an inline bootstrap copy of the module's deploy-write policy for the first apply (removed again with `-RemoveBootstrapPolicy` once Terraform's managed policy is attached; it also names `bedrock`, `sns` and `xray`, which the stack creates and the module's policy does not yet allow), the versioned SSE-KMS public-access-blocked state bucket and `LockID` lock table, the `dev`/`prod`/`hub` environments, the `AWS_DEPLOY_ROLE_ARN` secret and the `TFSTATE_BUCKET`, `TFSTATE_LOCK_TABLE`, `AWS_REGION`, `AWS_REGION_SHORT` variables. `scripts/New-CnaAwsAssessmentRole.ps1` creates the read-only scanner role the app's "Add Cloud Connection" form asks for — trust limited to one principal with an `sts:ExternalId` condition, `ReadOnlyAccess` + `SecurityAudit` + `AWSBillingReadOnlyAccess` — in the management account and, with `-OrganizationWide`, in every member account through a service-managed, auto-deploying CloudFormation StackSet so the same role name exists everywhere discovery assumes it; `-CreateScannerUser` adds the least-privilege IAM user (assume that role, list accounts, describe regions) and mints the access key the form needs, printed once and never stored. Neither script writes a credential to disk; the JSON run reports go to the gitignored `.reports/`. Cloud-specific scripts only — no sibling change.
- **MCP and draw.io endpoints reach the web tier** (`TODO.md` → T-113). Both workload roots gain the five variables the Azure sibling's roots already had — `azure_mcp_endpoint`, `azure_mcp_transport` (default `streamable-http`), `aws_mcp_endpoint`, `aws_mcp_transport` (default `streamable-http`) and `drawio_mcp_url` — and pass them to the web container as `CNA_AZURE_MCP_ENDPOINT`, `CNA_AZURE_MCP_TRANSPORT`, `CNA_AWS_MCP_ENDPOINT`, `CNA_AWS_MCP_TRANSPORT` and `CNA_DRAWIO_MCP_URL`, exactly as Azure does. All five are optional and default to the app's own fallbacks (offline recommendation library, `localhost` draw.io), so an existing plan is unchanged until a value is supplied. `README.md` lists the matching `CNA_*` repository variables, and `210-deploy` passes them to both the workload plan and apply-time re-plan. Cloud-specific Terraform and AWS workflow only — no sibling change.
- **Image-update check contract for the web tier** (core `CHANGELOG.md` → Unreleased, Admin → Updates). Both workload roots inject `CNA_WEB_IMAGE` (the deployed web image reference), `CNA_IMAGE_REGISTRY_USERNAME`, `CNA_APPLIANCE_REPO` (`github_owner/github_repository`) and, as a secret-backed variable, `CNA_IMAGE_REGISTRY_TOKEN` from the `password` key of the Docker Hub Secrets Manager secret ECS pulls with — the same pull-only credential, no new GitHub secret or variable. The web tier uses them to compare its running build with the newest published build in the registry and to link to this repository's `230-image-update` and `210-deploy`. Mirrored in the sibling appliance.
- **Deployment-side backlog transferred from the core** (core `TODO.md` T-507, 2026-09-15). The core removed its copy of the deployment layer (core T-504) and handed over every item that describes this repository's Terraform and workflows: `TODO.md` T-104 – T-110 (deploy-role ARN consumption, platform and workload root applies, Bedrock model ids, parity verification, Route 53 + ACM validation, drift-check visibility) and `REVIEW.md` R-008 (runtime secrets have no defaults). T-111 carries the 27 Terraform findings the core's production-readiness review engine had recorded for the AWS modules — 21 audit/verified-compliant records and the six gated escalations now owned by R-001 – R-005 and R-008 — with paths rebased to `infra/terraform/modules/`. `scripts/validate_documentation_model.py` picks up the core's `.kiro/` exclusion so the two copies stay identical.
- **Initial import from the core repository** (`saulpatino-cbts/Work-Cloud_Network_Assessment` at `1951830`). The AWS Terraform (`infra/terraform/providers/aws/*` → `infra/terraform/modules/*`, `infra/terraform/environments/aws/{dev,prod}` → `infra/terraform/environments/{dev,prod}`), the deploy and operations workflows (`000`, `100`, `211`/`212` → `210-deploy`, `220`, `320`, `330`, `340`, `350`, `360`), the CI evidence scripts and the release catalog were cut from the core so that customers see one cloud per repository. Module sources were rewritten to the new layout; nothing else in the Terraform changed. `320-publish-portal` lost its `cloud` input — this appliance publishes to Amazon S3 only.
- **`230 · Image Update`.** Listens for the core's `cna-image-published` dispatch and polls the core's build manifest every six hours; auto-deploys `dev` through `210` with the recorded `ai_mode`, and opens an `update-available` issue for `prod`. Never touches an environment that has not been deployed once.
- **`300 · Validate`.** This repository's CI: `detect-secrets` (gating), the documentation-model guard, and `terraform fmt` / `terraform validate` on all four roots.
- `README.md` (the intro page), `CLAUDE.md` (agent rules: app code lives in the core; every structural change is mirrored to the sibling appliance), `REVIEW.md`, `TODO.md`, and the `update-available` issue template.
- `000`, `100`, `220`, `330`, `340`, `350` and `360` are fail-fast scaffolds with the same inputs as the Azure appliance; `210-deploy` is the core's `212` scaffold renamed. All of them point at `REVIEW.md` R-001 – R-003 and `TODO.md` T-101 / T-102.

### Changed
- **The core is now `Work-Cloud_Network_Core`** (core `TODO.md` T-509, 2026-09-18). The application code and the image builds moved from the project's original repository, `Work-Cloud_Network_Assessment`, into a dedicated internal core repository; the original is being deleted (core `REVIEW.md` → R-014). `CLAUDE.md` and `README.md` point at the new repository and its Wiki, and the `CORE_REPO` variable — the only place `230-image-update` learns where the build manifest lives — must be set to the new name by the repository admin (`REVIEW.md` R-009). Nothing else changes: the image tag scheme, the manifest schema, the `cna-image-published` dispatch and the runtime environment contract are the same, so a deployed environment is unaffected. Mirrored in the sibling appliance in the same change set.
- **Every workflow runs on GitHub-hosted runners (`ubuntu-latest`).** `300 · Validate` moved first (its jobs need no cloud credentials, and a new repository had no runner registered, which left the first pull request's checks queued indefinitely); the deploy and operations workflows — `000`, `100`, `210`, `220`, `230`, `320`, `330`, `340`, `350`, `360` — follow now that the self-hosted runner the original repository used is retired. Nothing in them needs a private network: cloud access is OIDC, and the real jobs (`230`, `300`, `320`) use only GitHub, Docker Hub and the AWS APIs; the scaffolds keep the same `runs-on` so they fail on their own message, not on a missing runner. `scripts/bootstrap-runner.sh` (the VPS runner provisioner) and its `.secrets.baseline` entry are removed. Mirrored in the sibling appliance.

### Removed
- **Two Azure-only CI scripts that had been copied here** — `scripts/ci/approve_frontdoor_private_link.sh` and `scripts/ci/detect_alz_diagnostic_policies.sh` (Azure Front Door private-link approval and Azure Landing Zone diagnostic-policy detection). No AWS workflow ever called them and `CLAUDE.md` forbids Azure content in this repository; they were carried over with the rest of `scripts/ci/` when the deployment layer was cut from the original repository. Found by the repository-split validation of 2026-09-22, which rebuilt the original repository's trees from the history the core imported (its final state, `5d3b914`, and the state just before the deployment layer was removed, `8bb989d`) and compared every one of the 214 files that left the core against the `main` branch of the core and both appliances: all application code is in the core, all 60 AWS Terraform files are here (56 byte-identical, 4 differing only in the rewritten module `source` paths and the later image-update change), the `211`/`212` deploy workflows became each appliance's `210`, the release catalog moved intact to the Azure appliance, and nothing points at a path that no longer exists. Three pre-existing gaps the same validation recorded are tracked, not fixed, here: the operational workflows are still fail-fast scaffolds (`TODO.md` T-101 / T-102, `REVIEW.md` R-001 – R-003), this repository has no bootstrap or scanner-account scripts (`TODO.md` T-112), and the workload roots do not inject the MCP and draw.io endpoints the Azure roots do (`TODO.md` T-113). The original repository, `Work-Cloud_Network_Assessment`, stays archived: the validation read only the imported history and opened nothing there. Commits made in the archive after `5d3b914` (2026-09-15) and before it was archived (2026-09-18) were not reachable from this session and are not covered.
