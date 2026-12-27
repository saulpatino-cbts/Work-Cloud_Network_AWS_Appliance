# CLAUDE.md — Cloud Network Assessment AWS Appliance

Instructions for AI coding agents working in this repository. `README.md` is the
human intro page; this file states the rules an agent must not infer wrongly.

## What this repository is — and is not

This is the **AWS appliance** for the Cloud Network Assessment (CNA)
platform: AWS Terraform plus the workflows that deploy, update,
watch and tear down an environment. It runs container images built by the
**core** repository, <https://github.com/saulpatino-cbts/Work-Cloud_Network_Core>.

- **Application code never lives here.** No `apps/`, no `cna/`, no Dockerfiles.
  A feature is implemented once in the core; both appliances receive it through
  the images (`docker.io/<namespace>/cna:{api,web,migrator}-sha-<7>`).
- **Nothing for Azure lives here.** The sibling appliance is
  <https://github.com/saulpatino-cbts/Work-Cloud_Network_Azure_Appliance>. Do not add Azure
  Terraform, actions, secrets, regions or wording to this repository.

## Cross-repo change notification (mandatory)

The CNA platform is three repositories under `saulpatino-cbts`: the **core**,
this **AWS appliance**, and the **Azure appliance**. A shared-surface change
here (a workflow edit, a shared script, a catalog-schema change, a convention,
a doc-structure change, a finding fix) **MUST notify the Azure appliance AND the
core** — the Azure engineer must learn of it, and the core owns the contract.
Notification is not optional and not implied:

1. Open (or update) a GitHub issue in the Azure appliance repository (and in
   the core, if the change affects the contract) describing the change, why it
   matters there, and the exact action needed (numbered steps). Whoever works
   the Azure appliance does the same back toward this repo and the core.
2. Put every such issue on the shared board, **CNA Total Workboard**
   (`https://github.com/users/saulpatino-cbts/projects/1`), and link the
   sibling issues to each other.
3. Then do the mirror itself (link the sibling PR) or leave the linked issue
   open, naming the sibling and the exact change.

Cloud-specific edits (Terraform module bodies, OIDC login, state backend,
Secrets Manager, fast-redeploy command, Bedrock wiring, S3 publish) stay inside
this repo and need no sibling mirror — but if an edit touches anything else, it
is shared-surface and the notification above is required.

> Board write note: the board is owned by the `saulpatino-cbts` *user* account.
> The `cna-workboard-bot` GitHub App can create issues but **cannot** write a
> user-owned Projects v2 board; board writes use the owner's own token.
> The backlog lives on this board; `TODO.md` and `REVIEW.md` no longer exist.

## The two appliances are identical — mirror every change

This repository and the sibling are the same repository except for the
cloud-specific list in `README.md` → "Identical to the sibling, except". That
means:

1. **Any structural change is made in both repositories in the same change
   set**: a workflow edit, a new input, a script, a catalog-schema change, a
   document, a convention. Open the sibling pull request alongside this one and
   link them, or — if you genuinely cannot — leave a linked board issue here that
   names the sibling and the exact change. Never leave the mirror implied.
2. **Workflow numbers, names and inputs are shared** with the core and the
   sibling. Never renumber, rename or change an input's contract unilaterally.
3. **Cloud-specific edits stay inside the cloud-specific files** (the Terraform
   module bodies, the OIDC login step, the state backend, the vault, the fast
   redeploy command, the SaaS engine wiring, the publish storage). If an edit
   touches anything else, it is a shared change — see rule 1.

## The core ↔ appliance contract (read-only from here)

These are defined by the core and consumed here. Changing them starts in the
core and is mirrored into both appliances by the core's own `CLAUDE.md` rule:

- Image tag scheme on Docker Hub (immutable `*-sha-<7>`, floating `*-latest`).
- `.deployment-catalog/latest-build.json` in the core (fields `sha_tag`,
  `commit`, `built_at`, `run_id`, `images{}`) — what `230-image-update` reads.
- `repository_dispatch` event `cna-image-published` with that manifest as the
  payload — what `230-image-update` listens for.
- The runtime environment contract Terraform injects into the images:
  `CNA_AI_MODE` (`saas` | `byo-api`), `CNA_APPLIANCE_CLOUD` (`aws`),
  `CNA_AI_ENGINE_DEFAULT`, the SaaS engine variables (`CNA_BEDROCK_MODEL_ID`, `CNA_BEDROCK_INFERENCE_PROFILE_ARN`),
  `CREDENTIAL_ENCRYPTION_KEY` and `CREDENTIAL_ENCRYPTION_KEYS_PREVIOUS` (web container only,
  every mode; the api must never receive or be able to read them, AWS #231 / core #346), the
  independent BYO keyring `CNA_BYO_KEY_ENCRYPTION_KEY` and `CNA_BYO_KEY_ENCRYPTION_KEYS_PREVIOUS`
  (web and api, `byo-api` only, disjoint from the cloud keyring), and — web container only — `CNA_WEB_TLS_MODE`
  (`off` | `self-signed`, core CORE #251; from `var.web_tls_mode`, default `off`;
  `self-signed` makes the ALB target group HTTPS, AWS #180; the Azure appliance
  keeps it `off`, Azure #115).
  The core also reads a Microsoft Foundry pair (`FOUNDRY_PROJECT_ENDPOINT` and
  the recommendation agent) for its Azure-only enrichment path. **This appliance
  injects neither, and must not start injecting them by the old spelling.**
  Since the core moved to `azure-ai-projects` 2.x (core CORE #228 / AWS #145)
  the 2.x Responses surface addresses a Foundry agent by its **name**, so the
  variable is `FOUNDRY_RECOMMENDATION_AGENT_NAME` and its value is an agent
  name, never an `asst_...` GUID. `FOUNDRY_RECOMMENDATION_AGENT_ID` survives in
  the core only as a deprecated alias that is still read, so an existing deploy
  does not break; it is not a spelling anything new may use. If this appliance
  ever gains the Foundry path, it starts at `..._NAME`.
  `scripts/ci/test_workflow_regressions.py`
  (`FoundryRecommendationAgentVariableTests`) fails the build if any Terraform,
  workflow or script file here spells the variable anything but `..._NAME` —
  prose in `CLAUDE.md` and `CHANGELOG.md` is out of its scope, which is why this
  paragraph may name the legacy key.
- Image signatures and provenance: the core's `200-build-images` signs every
  published digest with cosign, keyless, under its workflow identity
  (`https://github.com/<owner>/<core>/.github/workflows/200-build-images.yml@refs/heads/main`,
  issuer `https://token.actions.githubusercontent.com`) and attaches BuildKit's
  SLSA v0.2 provenance (`slsaprovenance02`, `builder.id` = the run URL). `210`,
  `220` and `320` verify all of it with `scripts/ci/verify_image_signature.sh`
  against the `IMAGE_SIGNING_IDENTITY` variable — the only place the trusted
  identity lives — before any deploy; an unsigned or foreign image never
  reaches a plan. `320-publish-portal` is in that list because it is a
  privileged run too: it resolves the CLI digest from the core manifest and
  hands the container an AWS session, so it verifies before it runs.
  Since core #207 each digest also carries a signed `role=<role>` annotation;
  the verifier requires it (`cosign verify -a role=<role>`) only when the
  repository variable `REQUIRE_SIGNED_IMAGE_ROLE` is the literal `true`
  (AWS #125); unset, empty or `false` is off, and any other value fails the
  run rather than being read as off. It is off and must stay off until the oldest rollback target
  carries the annotation — a human decision recorded on #125 — and the
  tag-prefix role check runs either way. Annotations need cosign ≥ v3.0.3,
  which `CosignPinInventoryTests` enforces as a floor.
  `REQUIRE_SIGNED_IMAGE_COMMIT` (core #361, AWS #238), read the same way and
  also off by default, requires the signed `commit=<sha>` annotation in `210`
  and `220` and makes the migration floor order that signed commit.
  `COSIGN_VERSION` is pinned in **eight** workflow files that must
  be bumped together: `210-deploy.yml`, `220-fast-redeploy.yml` and
  `320-publish-portal.yml` here, the same three in the sibling appliance, and the
  core's `200-build-images.yml` (signs) and
  `390-scan-images.yml` (re-verifies). `scripts/ci/test_workflow_regressions.py`
  asserts the three pins here agree with each other and that this file still names
  the right number — reading each workflow's job and step `env` as well as its
  own, because the `320` pin was written in a job `env` where an inventory that
  only read the top of the file could not see it, and drifted a release behind
  in silence. Nothing compares the three repositories, so a bump is a human
  job in all three.

## Deployment rules

- **`ai_mode` is chosen in the Run-workflow dialog** and recorded in the release
  catalog. `230-image-update` passes the recorded mode through unchanged — an
  image update must never flip it. Flipping a live environment between `saas`
  and `byo-api` destroys or creates the cloud AI resources: it needs a
  board issue and a human decision first.
- **The BYO AI API keys are entered only on the app's AI Engine page.** Never
  accept an AI key (or any secret) through a `workflow_dispatch` input, a
  Terraform variable value, a repository variable, or a file in this repository.
- **`.deployment-catalog/` is owned by workflows.** `210-deploy` writes it,
  `230-image-update` and `350`/`360` read it. Never hand-edit it; never delete
  archives.
- **`220-fast-redeploy` bypasses Terraform and the catalog.** It is for
  emergencies; it must be followed by a real `210` release.
- **Prod is human-gated, and the gate is bound to the plan it approved.** A
  GitHub environment gate runs before a job *starts*, so a single `apply` job
  collects its approval and only then plans — which is how a reviewer came to
  approve an action count from the speculative `plan` job while
  `terraform apply -auto-approve tfplan` later applied whatever the
  post-platform plan produced (AWS #68 / AWS `R-017`). The apply is therefore
  two `hub` jobs. `apply_platform` applies the platform, produces the **final**
  workload plan, and publishes `scripts/ci/plan_fingerprint.py`'s SHA-256 digest
  of it as a job output together with a value-free table of addresses and
  actions. `apply` waits for its own approval, re-plans the workload with a
  byte-identical step, and refuses to apply anything whose fingerprint — or
  whose workload state lineage and serial — differs from what was published.
  The plan file still never leaves the runner: it holds every `TF_VAR_*` secret
  in plaintext and AWS `R-010` forbids uploading one, which is why the binding
  is a digest and not an artifact. Splitting the two jobs, dropping the check,
  or letting the two workload plan steps drift apart each fail
  `ApprovedPlanBindingStructureTests` in
  `scripts/ci/test_workflow_regressions.py`. `230` only opens an issue for
  prod; it never deploys it.
- **Secrets travel as GitHub secrets → OIDC / AWS Secrets Manager → `TF_VAR_*` env or
  container secrets.** Never as `-var` on a command line, never in a dispatch
  input, never committed.

## Repository conventions

- **Documents:** `README.md`, `CHANGELOG.md` and this `CLAUDE.md` are the only
  markdown files (plus `.github/ISSUE_TEMPLATE/`).
  `scripts/validate_documentation_model.py` enforces this in `300-validate`.
  Long-form documentation goes to the core's Wiki. The backlog and every human
  decision live on the CNA Total Workboard, not in files; a bare `T-###` /
  `R-###` in a code comment or the CHANGELOG is an id from this repository's
  retired `TODO.md` / `REVIEW.md`, and the matching board issue title starts
  with `AWS T-###` / `AWS R-###`.
- **Never hardcode a value at a call site.** Declare it as a Terraform variable
  and resolve at runtime. Variables a human must supply take no default.
- **Every GitHub Action is pinned to a SHA digest.** `detect-secrets` fails the
  build on any finding not in `.secrets.baseline`; the baseline holds only
  hand-audited false positives (this repository does not enable the inline
  pragma filter — a pragma comment does nothing).
- **`pre-commit run --all-files` must rewrite nothing, and it is runnable.**
  It was not, until AWS #150: with no ruff configuration the `ruff` and
  `ruff-format` hooks ran on ruff's defaults and reformatted 29 of the 31
  Python files, and with no `.gitattributes` a Windows checkout was CRLF, so
  `mixed-line-ending` and `end-of-file-fixer` rewrote 130 more. `--no-verify`
  was the workaround and it is not one: **never commit with `--no-verify`**.
  If a hook rewrites a file you did not touch, that is a defect in the hook
  set, to be fixed here rather than skipped. Three things hold the line.
  `.gitattributes` pins every checkout to `* text=auto eol=lf`, so Windows and
  `ubuntu-latest` hold the same bytes — do not override it per clone with
  `core.autocrlf`. `ruff.toml` at the root holds the ruff settings (it is not
  a `pyproject.toml`: nothing here is a Python distribution); widening
  `select` there is a code change, not a tooling change, because the tree must
  pass what it selects and a sprayed `# noqa` is worse than an unselected
  rule. `300-validate`'s `ruff` job runs `pre-commit run ruff --all-files`,
  not its own `pip install ruff==…`, so the hook's `rev:` stays the one pin.
  There is deliberately **no formatter**: no configuration makes `ruff format`
  a no-op on code that was never formatted, so it was removed from the hooks
  rather than being allowed to rewrite the tree. Adopting it is a decision,
  one command (`ruff format .`) and a new gate — not something to add back
  quietly.
- **The Terraform toolchain is pinned too, and the action pin does not cover
  it.** `hashicorp/setup-terraform` is SHA-pinned, but that pins the installer,
  not what it installs: omit `terraform_version` and it installs `latest`.
  The version, the installer's SHA pin and `terraform_wrapper: false`
  therefore live in **one composite action**,
  `.github/actions/setup-terraform/action.yml`, which also logs
  `terraform version`. All nine call sites across the six workflows that
  install Terraform (`000`, `210`, `300`, `330`, `350`, `360`) are
  `uses: ./.github/actions/setup-terraform` with **no `with:` at all**, and
  calling `hashicorp/setup-terraform` from anywhere else — a workflow of
  either suffix, or another local action — is forbidden by guard. That
  prohibition is the point: under the previous form (a workflow-level
  `env: TERRAFORM_VERSION` read at every call site, AWS #138) a new job that
  simply forgot the reference installed `latest` and nothing complained, which
  is the same repeated-pin mode that let `320`'s `COSIGN_VERSION` sit in a
  job's `env:` and drift a release behind while every guard stayed green. A
  local composite action is resolved from the checked-out tree, so every call
  site needs an `actions/checkout` before it in the same job. The Azure
  appliance has the identical shape (Azure #97, AWS #146). **Which directories are roots is discovered, never listed.** A root is a
  directory under `infra/terraform/` holding Terraform source that no other
  directory calls as a local module. `scripts/ci/tf_source.py` answers that
  question (`terraform_roots()`), `scripts/ci/terraform_roots.py` is how a
  shell reaches the same answer, and `300-validate`'s validate loop reads it
  rather than naming paths (AWS #149, the mirror of Azure #109). A new
  `environments/<env>/<stack>` is therefore `fmt`-checked, `validate`d and
  required to carry a lock file with no workflow edit at all; before this, the
  guard discovered roots while the workflow listed four, so the next root got
  the weaker treatment silently, with the build green. Provider versions
  are pinned by a tracked `.terraform.lock.hcl` at
  each of the four roots that exist today, generated for `linux_amd64` (CI) and
  `windows_amd64` (local); regenerate with `terraform providers lock
  -platform=linux_amd64 -platform=windows_amd64` and use exactly those
  platforms — a lock file records one `h1:` hash per platform but never names
  it, so the guard can only count the hashes, and a lock built for the wrong
  two would pass here and fail `terraform init` on `ubuntu-latest`. Modules get none: Terraform honours a lock file
  only at the root it runs in, so one in a module is inert.
  `scripts/ci/test_workflow_regressions.py` guards every part of that,
  including that the pin satisfies each `required_version` the tree declares —
  which is why the roots keep the looser `>= 1.9.0, < 2.0.0` —
  and `scripts/ci/test_terraform_toolchain_pin_mutations.py` proves each of
  those eight checks fires, by breaking one thing at a time in a copy of the
  tree against an unmutated control.
- Start with the CNA Total Workboard when picking up work; an item whose
  **Waiting on** is `Human decision` needs a human before work starts.
- **Working a backlog item** (a board issue, or the appliance half of a core
  issue), from a session holding both appliance checkouts: spec → a specialist
  implements → a *different* agent verifies → findings folded → checks → docs →
  draft PR;
  humans merge. Shared files are edited once and copied byte-identically; the
  delivery step diffs the sibling's hunks.
  `scripts/ci/sibling_shared_files.py` names the fourteen such files and the
  digest each must hash to, and `300-validate` gates it (AWS #159) — so
  editing one without knowing it was shared is a red check rather than
  nothing. That guard is offline and proves only that **this** copy is
  unchanged; the parity check is
  `python3 scripts/ci/sibling_shared_files.py --sibling <azure checkout>`,
  run from a session holding both, and it is still a human step. It reads the
  sibling's `origin/main`, not its working tree, and refuses a tree that is
  this repository or that carries no remote naming the Azure appliance. Definition of done here, on the
  final tree — the gates `300-validate` runs: `pre-commit run detect-secrets
  --all-files` (the hook rewrites line numbers in `.secrets.baseline` — stage
  it and re-run); `scripts/validate_documentation_model.py`;
  `terraform fmt -check -recursive infra/terraform/` and `terraform validate`
  on every root `scripts/ci/terraform_roots.py` discovers. Local only (not a CI gate): `actionlint` on every changed
  workflow. The sibling PR is opened and linked, with the merge order when it
  matters. Never merge, never `terraform apply`, never deploy — `210` under
  `hub` is the human gate.

## Current status

The Terraform is complete and validates, and every workflow is real — `210-deploy`
and the operational set `000`, `100`, `220`, `330`, `350`, `360` follow the
Azure sibling's job shape step for step on ECS/RDS/CloudFront — but none has run
against a live account until the AWS account issues (AWS R-001 – R-003 on the board) are resolved. The first live
runs (AWS T-105 – T-108) are where the remaining risk is. `350`'s daily schedule is
commented out until dev has been deployed once; enable it then.
