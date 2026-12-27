#!/usr/bin/env bash
# Registry selection and verification for the core's digest-only registry
# catalog v2 (core CORE #355, AWS #174). AWS-only: the Azure appliance reads
# the same catalog with its own registry (`registries.acr`).
#
# The canonical reference everywhere in this repository stays the Docker Hub
# form the core publishes in `images{}` + `digests{}`:
#   docker.io/<ns>/cna:<role>-sha-<7>@sha256:<64 hex>
# The digest is the image's identity in every registry: the core copies the
# image, its cosign signature bundles and its attestations (OCI referrers)
# into the vendor ECR repository byte for byte and never re-signs. So the
# ECR reference is the same tag and digest under another repository, and it
# is verified there, against the copy the tasks will pull:
#   1. the manifest bytes the registry returns hash to the pinned digest
#      (compared, not assumed);
#   2. the index carries a BuildKit SPDX SBOM attestation whose decoded
#      payload is a complete SPDX 2.x document (required from v2);
#   3. verify_image_signature.sh — signature from IMAGE_SIGNING_IDENTITY,
#      SLSA provenance, and the role annotation when REQUIRE_SIGNED_IMAGE_ROLE
#      is `true` — on the ECR reference itself, because signatures stored as
#      referrers are registry-scoped.
#
# Subcommands:
#   resolve-repository
#       Prints the repository to deploy from, or nothing for Docker Hub.
#       VENDOR_ECR_REPOSITORY  empty = Docker Hub; else must be an ECR URL.
#       IMAGE_REGISTRY_FALLBACK  only the literal `dockerhub` forces Docker
#                                Hub (the contract's explicit fallback);
#                                empty = off; anything else fails.
#       REGISTRY_FALLBACK_INPUT  the per-run dispatch input
#                                `registry_fallback` (preferred over the
#                                variable): `dockerhub` forces Docker Hub for
#                                this run; empty or `none` = defer to the
#                                variable; anything else fails. Both values
#                                are validated before either is applied.
#       DEPLOY_MODE, CATALOG_DIR, EFFECTIVE_API_IMAGE, EFFECTIVE_WEB_IMAGE
#                                a rollback deploys from the registry its
#                                release record names (`image_repository`;
#                                absent = a v1-era release = Docker Hub).
#   effective-ref <canonical> <repository>
#   verify <role> <canonical> <repository>
#   login <repository>
#   verify-sbom <role> <pinned reference>
#       Requires the BuildKit SPDX SBOM attestation in the index the pinned
#       reference names, in whichever registry it lives (ECR or Docker Hub).
#   sbom-check <role> <canonical>
#       Docker Hub mode. Asks SBOM_POLICY_BIN (default: check_web_tls_floor.py
#       --sbom-required, reading Core main's catalog) whether the release
#       that published <canonical> promised an SBOM -- catalog v2 does, a v1
#       entry (and so an older rollback target) does not -- and runs
#       verify-sbom only when it did. Prints `required` or `not-required`.
#
# Never falls back to Docker Hub on its own: a failed ECR pull or check fails.
set -euo pipefail

ECR_REPOSITORY_RE='^[0-9]{12}\.dkr\.ecr\.[a-z0-9-]+\.amazonaws\.com/[a-z0-9._/-]+$'
CANONICAL_RE='^docker\.io/[a-z0-9][a-z0-9_-]*/cna(:[A-Za-z0-9_.-]+)(@sha256:[0-9a-f]{64})$'
SBOM_PREDICATE='https://spdx.dev/Document'
# True when the decoded SBOM holds at least one `SPDX` statement, every one is
# a document with the SPDX 2.x required document-creation fields, and each
# runnable platform in $platforms has its own (buildx keys the payload by
# platform; a one-platform index may print the statement unkeyed).
SPDX_DOCUMENTS='def nonempty: type == "string" and length > 0;
  def spdx: type == "object"
      and (.spdxVersion | type == "string" and test("^SPDX-2\\.[0-9]+$"))
      and .SPDXID == "SPDXRef-DOCUMENT"
      and (.dataLicense | nonempty) and (.name | nonempty) and (.documentNamespace | nonempty)
      and (.creationInfo | type == "object")
      and (.creationInfo.created | nonempty)
      and (.creationInfo.creators | type == "array" and length > 0 and all(.[]; nonempty));
  . as $sbom
  | [.. | objects | select(has("SPDX")) | .SPDX] as $docs
  | ($docs | length) > 0 and all($docs[]; spdx)
    and ($platforms | length) > 0
    and all($platforms[]; . as $p
      | ($sbom[$p]?.SPDX // (if ($platforms | length) == 1 then $sbom.SPDX? else null end)) | spdx)'
# The runnable platforms of an index, `os/architecture[/variant]`; an entry
# without a readable platform is an error rather than skipped.
INDEX_PLATFORMS='[.manifests[]? | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest")
  | .platform
  | if type == "object" and (.os | type == "string") and (.architecture | type == "string")
    then .os + "/" + .architecture + (if (.variant // "") != "" then "/" + .variant else "" end)
    else error("platform") end]'

DOCKER_BIN="${DOCKER_BIN:-docker}"
AWS_BIN="${AWS_BIN:-aws}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VERIFY_SIGNATURE_BIN="${VERIFY_SIGNATURE_BIN:-$SCRIPT_DIR/verify_image_signature.sh}"
SBOM_POLICY_BIN="${SBOM_POLICY_BIN:-python3 $SCRIPT_DIR/check_web_tls_floor.py --sbom-required}"
PINNED_RE='^(.+)(:[A-Za-z0-9_.-]+)?(@sha256:[0-9a-f]{64})$'

fail() {
  echo "::error::$*" >&2
  exit 1
}

check_repository() {
  local repository="$1"
  [[ -z "$repository" || "$repository" =~ $ECR_REPOSITORY_RE ]] \
    || fail "'${repository}' is not an ECR repository URL (<12-digit account>.dkr.ecr.<region>.amazonaws.com/<name>)."
}

resolve_repository() {
  local configured="${VENDOR_ECR_REPOSITORY:-}" fallback="${IMAGE_REGISTRY_FALLBACK:-}"
  # Both fallback values are validated first; then the per-run choice
  # (dispatch input `registry_fallback`) wins over the standing variable, and
  # either one forces Docker Hub before the configured ECR repository is read,
  # so a forced fallback still works while that variable is misconfigured.
  # Same order and wording as the Azure appliance's copy (Azure #190).
  case "${REGISTRY_FALLBACK_INPUT:-}" in
    ""|none|dockerhub) ;;
    *) fail "registry_fallback is '${REGISTRY_FALLBACK_INPUT}': expected 'none' or 'dockerhub'." ;;
  esac
  case "$fallback" in
    ""|dockerhub) ;;
    *) fail "IMAGE_REGISTRY_FALLBACK is '${fallback}': expected 'dockerhub' or unset. Refusing rather than guessing the registry." ;;
  esac
  if [ "${REGISTRY_FALLBACK_INPUT:-}" = dockerhub ]; then
    echo "::warning::registry_fallback=dockerhub: this run deploys from Docker Hub by explicit choice." >&2
    return 0
  fi
  if [ "$fallback" = dockerhub ]; then
    echo "::warning::IMAGE_REGISTRY_FALLBACK=dockerhub: deploying from Docker Hub by explicit choice." >&2
    return 0
  fi
  check_repository "$configured"
  if [ "${DEPLOY_MODE:-}" = "rollback" ]; then
    local dir="${CATALOG_DIR:?CATALOG_DIR is required for a rollback}" api="${EFFECTIVE_API_IMAGE:?}" web="${EFFECTIVE_WEB_IMAGE:?}"
    local found="" count=0 file value
    shopt -s nullglob
    for file in "$dir"/*.json; do
      # "match:<repository>" for a record of this release, nothing otherwise;
      # an unreadable record is skipped, as resolve_rollback_target.py does.
      value="$(jq -r --arg a "$api" --arg w "$web" \
        'if type == "object" and .api_image == $a and .web_image == $w then "match:" + ((.image_repository // "") | tostring) else empty end' \
        "$file" 2>/dev/null)" || continue
      [ -n "$value" ] || continue
      value="${value#match:}"
      if [ "$count" -gt 0 ] && [ "$value" != "$found" ]; then
        fail "The release catalog records the rollback target in more than one registry ('${found:-Docker Hub}' and '${value:-Docker Hub}'). Set IMAGE_REGISTRY_FALLBACK=dockerhub or repair the records."
      fi
      found="$value"
      count=$((count + 1))
    done
    if [ "$count" -gt 0 ]; then
      check_repository "$found"
      printf '%s\n' "$found"
      return 0
    fi
  fi
  printf '%s\n' "$configured"
}

effective_ref() {
  local canonical="$1" repository="$2"
  [[ "$canonical" =~ $CANONICAL_RE ]] || fail "'${canonical}' is not a pinned docker.io/<ns>/cna:<tag>@sha256:<64 hex> reference."
  local tag="${BASH_REMATCH[1]}" pinned="${BASH_REMATCH[2]}"
  check_repository "$repository"
  if [ -z "$repository" ]; then
    printf '%s\n' "$canonical"
  else
    printf '%s%s%s\n' "$repository" "$tag" "$pinned"
  fi
}

# Writes the registry's bytes for <repository>@<digest> to <file> and fails
# unless they hash to <digest>. `imagetools inspect --raw` may end the
# document with a newline the registry did not serve, so one trailing newline
# is also tried; nothing else is.
fetch_verified() {
  local reference="$1" digest="$2" file="$3" actual
  "$DOCKER_BIN" buildx imagetools inspect --raw "$reference" > "$file" \
    || fail "Could not read ${reference} from the registry (no automatic Docker Hub fallback)."
  actual="sha256:$(sha256sum < "$file" | cut -d' ' -f1)"
  if [ "$actual" != "$digest" ] && [ "$(tail -c1 "$file" | od -An -c | tr -d ' ')" = '\n' ]; then
    head -c -1 "$file" > "$file.trimmed" && mv "$file.trimmed" "$file"
    actual="sha256:$(sha256sum < "$file" | cut -d' ' -f1)"
  fi
  [ "$actual" = "$digest" ] || fail "${reference}: the registry returned content with digest ${actual}, not the pinned ${digest}."
}

# The index <reference> pins must hash to its digest, and every runnable
# platform manifest in it must have a BuildKit attestation manifest (linked by
# `vnd.docker.reference.digest`) carrying an SPDX SBOM layer; the attestation
# manifests are read from the same repository, so this works against the ECR
# copy and against Docker Hub.
sbom_covered_subjects() { # <role> <reference> <repository> <index> <work dir>
  local role="$1" reference="$2" repository="$3" index="$4" work="$5" attestations one subject
  attestations="$(jq -r '.manifests[]? | select(.annotations["vnd.docker.reference.type"] == "attestation-manifest")
    | "\(.digest) \(.annotations["vnd.docker.reference.digest"] // "")"' "$index")"
  [ -n "$attestations" ] || fail "${role}: ${reference} carries no BuildKit attestation manifest, so it has no SBOM; catalog v2 requires one."
  while read -r one subject; do
    subject="${subject%$'\r'}"
    [[ "$one" =~ ^sha256:[0-9a-f]{64}$ ]] || fail "${role}: malformed attestation digest '${one}'."
    fetch_verified "${repository}@${one}" "$one" "$work/attestation.json"
    if jq -e --arg p "$SBOM_PREDICATE" 'any(.layers[]?; .annotations["in-toto.io/predicate-type"] == $p)' "$work/attestation.json" > /dev/null; then
      printf '%s\n' "$subject"
    fi
  done <<< "$attestations"
}

verify_sbom() {
  local role="$1" reference="$2" repository digest index platforms covered one
  [[ "$reference" =~ $PINNED_RE ]] || fail "${role}: '${reference}' is not pinned to a sha256 digest."
  digest="${reference##*@}"
  repository="${reference%@*}"
  [[ "${repository##*/}" == *:* ]] && repository="${repository%:*}"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  echo "${role}: comparing ${repository}'s copy with ${digest} and looking for its SBOM"
  fetch_verified "$reference" "$digest" "$work/index.json"
  index="$work/index.json"
  platforms="$(jq -c "$INDEX_PLATFORMS" "$index" 2> /dev/null)" \
    || fail "${role}: ${reference} lists a runnable manifest without a platform; cannot tell which SBOM covers it."
  [ "$platforms" != "[]" ] || fail "${role}: ${reference} lists no runnable platform manifest."
  covered="$(sbom_covered_subjects "$role" "$reference" "$repository" "$index" "$work")"
  while IFS= read -r one; do
    one="${one%$'\r'}"
    grep -qxF -- "$one" <<< "$covered" \
      || fail "${role}: ${reference}'s platform manifest ${one} has no SPDX SBOM attestation (${SBOM_PREDICATE}); catalog v2 requires one per platform."
  done < <(jq -r '.manifests[]? | select(.annotations["vnd.docker.reference.type"] != "attestation-manifest") | .digest' "$index")
  # The annotation alone proves nothing about the payload: buildx fetches the
  # SBOM blob itself (its content store refuses bytes that do not hash to the
  # descriptor's digest) and every runnable platform's decoded `SPDX`
  # statement must be an SPDX 2.x document carrying the fields that spec requires.
  "$DOCKER_BIN" buildx imagetools inspect "$reference" --format '{{json .SBOM}}' > "$work/sbom.json" \
    || fail "${role}: could not read the SBOM payload of ${reference}."
  jq -e --argjson platforms "$platforms" "$SPDX_DOCUMENTS" "$work/sbom.json" > /dev/null 2>&1 \
    || fail "${role}: ${reference}'s SBOM attestation does not carry a readable SPDX document for every platform (${platforms})."
}

verify() {
  local role="$1" canonical="$2" repository="$3" reference
  reference="$(effective_ref "$canonical" "$repository")"
  if [ -n "$repository" ]; then
    verify_sbom "$role" "$reference"
  fi
  "$VERIFY_SIGNATURE_BIN" "$role" "$reference"
}

sbom_check() {
  local role="$1" canonical="$2" required
  [[ "$canonical" =~ $CANONICAL_RE ]] || fail "'${canonical}' is not a pinned docker.io/<ns>/cna:<tag>@sha256:<64 hex> reference."
  # shellcheck disable=SC2086  # SBOM_POLICY_BIN is a command line.
  required="$($SBOM_POLICY_BIN "$canonical")" || fail "${role}: could not tell from Core's catalog whether ${canonical} must carry an SBOM."
  case "$required" in
    true) verify_sbom "$role" "$canonical"; echo "required" ;;
    false) echo "::notice::${role}: ${canonical} was published by a catalog v1 release, which promised no SBOM; not required." >&2; echo "not-required" ;;
    *) fail "${role}: the SBOM policy answered '${required}', not true or false." ;;
  esac
}

login() {
  local repository="$1" host region
  [ -n "$repository" ] || return 0
  check_repository "$repository"
  host="${repository%%/*}"
  region="$(cut -d. -f4 <<< "$host")"
  "$AWS_BIN" ecr get-login-password --region "$region" \
    | "$DOCKER_BIN" login --username AWS --password-stdin "$host"
}

command="${1:-}"
shift || true
case "$command" in
  resolve-repository) resolve_repository ;;
  effective-ref) [ "$#" -eq 2 ] || fail "usage: image_registry.sh effective-ref <canonical> <repository>"; effective_ref "$1" "$2" ;;
  verify) [ "$#" -eq 3 ] || fail "usage: image_registry.sh verify <role> <canonical> <repository>"; verify "$1" "$2" "$3" ;;
  login) [ "$#" -eq 1 ] || fail "usage: image_registry.sh login <repository>"; login "$1" ;;
  verify-sbom) [ "$#" -eq 2 ] || fail "usage: image_registry.sh verify-sbom <role> <pinned reference>"; verify_sbom "$1" "$2" ;;
  sbom-check) [ "$#" -eq 2 ] || fail "usage: image_registry.sh sbom-check <role> <canonical>"; sbom_check "$1" "$2" ;;
  *) fail "usage: image_registry.sh resolve-repository | effective-ref | verify | login | verify-sbom | sbom-check" ;;
esac
