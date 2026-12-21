#!/usr/bin/env bash
# Verify that an image this appliance is about to deploy was built and signed by
# the core's 200-build-images workflow (core TODO.md T-703). Shared across both
# appliances — keep byte-identical. Called by 210 (every image, before the plan)
# and 220 (every image named) after `docker login`, so cosign can read the
# signatures from the private Docker Hub repository:
# References must be digest-pinned; tag-only verification is not permitted.
#
#   scripts/ci/verify_image_signature.sh <role> <reference>
#
# <role> is one of cli, api, web, migrator, and it is checked against the
# reference's tag -- see the role binding below for what that does and does
# not prove.
#
# Environment:
#   IMAGE_SIGNING_IDENTITY  (required) the exact Sigstore certificate identity of
#                           the signer — the core workflow's OIDC subject,
#                           https://github.com/<owner>/<core>/.github/workflows/200-build-images.yml@refs/heads/main
#   SIGSTORE_OIDC_ISSUER    (required) https://token.actions.githubusercontent.com
#   REQUIRE_SIGNED_IMAGE_ROLE (optional) the literal `true` makes check 1 also
#                           require the core's signed `role=<role>` annotation
#                           (core #207, AWS #125 / Azure #86); unset, empty or
#                           anything else leaves it off. Off by default: every
#                           digest signed before core #207 carries no
#                           annotation, so turning it on before the oldest
#                           rollback target carries one breaks that rollback.
#
# Three checks, each fatal:
#   1. cosign verify             — a keyless signature on the digest whose
#                                  certificate carries exactly that identity and
#                                  issuer, recorded in the transparency log --
#                                  and, with REQUIRE_SIGNED_IMAGE_ROLE=true, a
#                                  signed `role=<role>` annotation (`-a`).
#   2. cosign verify-attestation — a SLSA v0.2 provenance attestation under the
#                                  same identity; direct statements and DSSE
#                                  envelopes are normalized and checked equally.
#   3. the statement's subject is the digest being deployed and its
#                                  predicate.builder.id names a workflow run of
#                                  the core repository the identity belongs to.
# The trusted identity comes from the repository variable only — never from the
# core's manifest, the dispatch payload or a workflow input.
set -euo pipefail

ROLE="${1:-}"
REF="${2:-}"
if [ -z "$ROLE" ] || [ -z "$REF" ]; then
  echo "::error::usage: verify_image_signature.sh <role> <reference>" >&2
  exit 1
fi
IDENTITY="${IMAGE_SIGNING_IDENTITY:-}"
ISSUER="${SIGSTORE_OIDC_ISSUER:-}"
IDENTITY_PATTERN='^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml@refs/heads/[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$'
if [ -z "$IDENTITY" ]; then
  echo "::error::IMAGE_SIGNING_IDENTITY variable is required: the core 200-build-images workflow identity, https://github.com/<owner>/<core>/.github/workflows/200-build-images.yml@refs/heads/main (README.md → Configuration)." >&2
  exit 1
fi
if ! [[ "$IDENTITY" =~ $IDENTITY_PATTERN ]] || [[ "$IDENTITY" == *"/../"* || "$IDENTITY" == *"/.." || "$IDENTITY" == *"/./"* ]]; then
  echo "::error::IMAGE_SIGNING_IDENTITY '${IDENTITY}' is not a GitHub Actions workflow identity (https://github.com/<owner>/<repo>/.github/workflows/<file>.yml@refs/heads/<branch>)." >&2
  exit 1
fi
if [ -z "$ISSUER" ]; then
  echo "::error::SIGSTORE_OIDC_ISSUER is not set." >&2
  exit 1
fi
# https://github.com/<owner>/<core>: the identity up to /.github/.
CORE_REPO_URL="${IDENTITY%%/.github/*}"
EXPECTED_BUILDER_PREFIX="${CORE_REPO_URL}/actions/runs/"

if [[ "$REF" =~ @sha256:([0-9a-f]{64})$ ]]; then
  EXPECTED_DIGEST="${BASH_REMATCH[1]}"
elif [[ "$REF" == *@* ]]; then
  echo "::error::${ROLE} image reference '${REF}' has a malformed digest suffix (expected @sha256:<64 lowercase hex>)." >&2
  exit 1
else
  echo "::error::${ROLE} image reference '${REF}' is not digest-pinned; supply a reference ending in @sha256:<64 lowercase hex>." >&2
  exit 1
fi
# Bind the role to the reference.
#
# The core pushes every image by digest into one repository
# (`push-by-digest=true` with no `tags:` in 200-build-images), so the role
# appears nowhere in the material that is signed: the provenance subject is
# the same `docker.io/<ns>/cna` plus a digest for all four roles. A web
# digest therefore passes every check above when handed in under role `cli`.
# The signature, the attestation and the builder are all genuine -- they are
# simply for a different image than the caller believes. Until this point the
# role argument was used only in log lines.
#
# The tag is what this appliance can check. The core applies it after the
# push, the callers already require it (CLAUDE.md contract item 1:
# `cna:{api,web,migrator}-sha-<7>`, and the CLI image `cna:sha-<7>` with no
# role prefix), and 210 and 220 already refuse a reference whose tag does not
# match that shape. Checking it here turns a role/reference transposition in a
# caller into a failure instead of a wrong but perfectly verified deploy.
#
# This is a consistency check on the reference, not cryptographic proof of the
# role: a tag is metadata the registry holds, not something the core signed.
# Proving the role needs the core to name it in the material it signs.
#
# Since core #207 it does: every digest 200-build-images signs carries
# `role=<role>` in the simple-signing payload's `optional` section, and
# REQUIRE_SIGNED_IMAGE_ROLE=true makes `cosign verify` demand it (below). This
# tag check stays unconditional all the same: it fails a caller-side
# transposition before cosign runs, and it is the only role check while the
# variable is off.
case "$ROLE" in
  cli)               EXPECTED_TAG_PREFIX="sha-" ;;
  api|web|migrator)  EXPECTED_TAG_PREFIX="${ROLE}-sha-" ;;
  *)
    echo "::error::unknown role '${ROLE}': expected one of cli, api, web, migrator." >&2
    exit 1
    ;;
esac
REF_WITHOUT_DIGEST="${REF%@*}"
# Only the last path segment may carry the tag, so a registry port
# (host:5000/ns/cna) is not mistaken for one.
REF_LAST_SEGMENT="${REF_WITHOUT_DIGEST##*/}"
if [[ "$REF_LAST_SEGMENT" != *:* ]]; then
  echo "::error::${ROLE} image reference '${REF}' carries no tag, so the role cannot be checked against it; supply the combined form <image>:<tag>@sha256:<digest>." >&2
  exit 1
fi
REF_TAG="${REF_LAST_SEGMENT##*:}"
if [ "${REF_TAG#"$EXPECTED_TAG_PREFIX"}" = "$REF_TAG" ]; then
  echo "::error::role '${ROLE}' does not match reference '${REF}': tag '${REF_TAG}' does not begin with '${EXPECTED_TAG_PREFIX}'. A reference for another role verifies correctly and deploys the wrong image." >&2
  exit 1
fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# The signed role (core #207; AWS #125 / Azure #86). Only the literal `true`
# turns it on -- an unset repository variable reaches here as the empty
# string -- and any other non-empty value is reported, so a `True` or `yes`
# that silently leaves the check off is at least visible in the log.
ROLE_ANNOTATION_ARGS=()
case "${REQUIRE_SIGNED_IMAGE_ROLE:-}" in
  true)
    ROLE_ANNOTATION_ARGS=(-a "role=${ROLE}")
    ;;
  ""|false) ;;
  *)
    echo "::warning::REQUIRE_SIGNED_IMAGE_ROLE='${REQUIRE_SIGNED_IMAGE_ROLE}' is not the literal 'true'; the signed role annotation is NOT required." >&2
    ;;
esac

# cosign 3 accepts exactly one proof of signing time per verification: an
# RFC 3161 signed timestamp from Sigstore's TSA (`--use-signed-timestamps`,
# required once the signing config points at Rekor v2) or Rekor v1's
# integrated timestamp (the default). Both time sources come from the same
# TUF-distributed trusted root, so either is an equally valid policy; the core
# signs with the signing config of the day, so try the TSA form first and fall
# back to the integrated timestamp. Identity, issuer and transparency-log
# inclusion are enforced identically on both paths.
#
# `cosign verify` additionally receives ROLE_ANNOTATION_ARGS on both paths;
# `cosign verify-attestation` never does, because `cosign attest` has no `-a`
# flag and the attestation does not carry the role. When the annotated verify
# fails, it is re-run without the annotation, so the error says which of two
# different things is wrong: no signature from the identity at all, or a
# genuine signature that does not name this role. Without that the failure
# reads as a timestamp problem and points an operator at Rekor.
cosign_verify_with_either_timestamp() {
  local out="$1"; shift
  local subcommand="$1"
  local -a annotation=()
  if [ "$subcommand" = "verify" ] && [ "${#ROLE_ANNOTATION_ARGS[@]}" -gt 0 ]; then
    annotation=("${ROLE_ANNOTATION_ARGS[@]}")
  fi
  if cosign "$@" ${annotation[@]+"${annotation[@]}"} --use-signed-timestamps > "$out" 2> "$WORK/stderr.tsa"; then
    echo "  (verified with a signed timestamp)"
    return 0
  fi
  if cosign "$@" ${annotation[@]+"${annotation[@]}"} > "$out" 2> "$WORK/stderr.tlog"; then
    echo "  (verified with the transparency-log integrated timestamp)"
    return 0
  fi
  if [ "${#annotation[@]}" -gt 0 ]; then
    if cosign "$@" --use-signed-timestamps > /dev/null 2> "$WORK/stderr.unannotated.tsa" \
       || cosign "$@" > /dev/null 2> "$WORK/stderr.unannotated.tlog"; then
      echo "::error::${ROLE}: ${REF} is signed, but not as role '${ROLE}': a signature from ${IDENTITY} verifies, but none carries the signed annotation role=${ROLE} that REQUIRE_SIGNED_IMAGE_ROLE=true requires. The digest was signed before core #207 or for another role; the timestamp policy is not the cause." >&2
      echo "--- --use-signed-timestamps, with the role annotation:" >&2; cat "$WORK/stderr.tsa" >&2
      echo "--- integrated timestamp, with the role annotation:" >&2; cat "$WORK/stderr.tlog" >&2
      return 1
    fi
  fi
  if [ "$subcommand" = "verify" ]; then
    echo "::error::${ROLE}: no signature from the expected identity ${IDENTITY} on ${REF}: cosign verify failed with both timestamp policies." >&2
  else
    echo "::error::${ROLE}: cosign ${subcommand} failed for ${REF} with both timestamp policies." >&2
  fi
  echo "--- --use-signed-timestamps:" >&2; cat "$WORK/stderr.tsa" >&2
  echo "--- integrated timestamp:" >&2; cat "$WORK/stderr.tlog" >&2
  return 1
}

echo "${ROLE}: verifying signature on ${REF}"
cosign_verify_with_either_timestamp "$WORK/signatures.json" verify \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  --output json "$REF"
if ! SIGNATURE_COUNT="$(jq -er 'if type == "array" then length else error("expected an array") end' "$WORK/signatures.json")"; then
  echo "::error::${ROLE}: cosign returned malformed signature JSON for ${REF}." >&2
  exit 1
fi
if [ "$SIGNATURE_COUNT" -lt 1 ]; then
  echo "::error::${ROLE}: cosign reported no signature for ${REF}." >&2
  exit 1
fi
if ! jq -e --arg d "sha256:${EXPECTED_DIGEST}" \
     'all(.[]; .critical.image["docker-manifest-digest"] == $d)' "$WORK/signatures.json" > /dev/null; then
  echo "::error::${ROLE}: the verified signature is on a different digest than ${REF}." >&2
  exit 1
fi

echo "${ROLE}: verifying SLSA provenance attestation"
cosign_verify_with_either_timestamp "$WORK/attestations.jsonl" verify-attestation \
  --type slsaprovenance02 \
  --certificate-identity "$IDENTITY" \
  --certificate-oidc-issuer "$ISSUER" \
  "$REF"
# cosign can emit one DSSE envelope or direct in-toto statements per line, and
# some versions emit a JSON array. Normalize both shapes before policy checks.
if ! jq -ec '
  if type == "array" then .[]
  elif type == "object" then .
  else error("expected an object or array of objects")
  end
' "$WORK/attestations.jsonl" > "$WORK/attestation_records.jsonl"; then
  echo "::error::${ROLE}: cosign returned malformed attestation JSON for ${REF}." >&2
  exit 1
fi
if [ ! -s "$WORK/attestation_records.jsonl" ]; then
  echo "::error::${ROLE}: cosign returned no attestations for ${REF}." >&2
  exit 1
fi

: > "$WORK/statements.jsonl"
while IFS= read -r record; do
  if printf '%s\n' "$record" | jq -e 'type == "object" and has("payload")' > /dev/null; then
    if ! payload="$(printf '%s\n' "$record" | jq -er '
      if (.payload | type == "string" and length > 0)
         and ((.payloadType // "application/vnd.in-toto+json") == "application/vnd.in-toto+json")
      then .payload
      else error("invalid DSSE payload or payloadType")
      end
    ')"; then
      echo "::error::${ROLE}: cosign returned an invalid DSSE envelope for ${REF}." >&2
      exit 1
    fi
    if ! printf '%s' "$payload" | base64 -d > "$WORK/statement.json"; then
      echo "::error::${ROLE}: cosign returned an invalid base64 DSSE payload for ${REF}." >&2
      exit 1
    fi
    if ! jq -e '
      type == "object"
      and .predicateType == "https://slsa.dev/provenance/v0.2"
      and (.subject | type == "array")
      and (.predicate | type == "object")
    ' "$WORK/statement.json" > /dev/null; then
      echo "::error::${ROLE}: DSSE payload is not an in-toto SLSA v0.2 statement for ${REF}." >&2
      exit 1
    fi
    jq -c . "$WORK/statement.json" >> "$WORK/statements.jsonl"
  elif printf '%s\n' "$record" | jq -e '
    type == "object"
    and .predicateType == "https://slsa.dev/provenance/v0.2"
    and (.subject | type == "array")
    and (.predicate | type == "object")
  ' > /dev/null; then
    printf '%s\n' "$record" >> "$WORK/statements.jsonl"
  else
    echo "::error::${ROLE}: cosign returned an unsupported attestation shape for ${REF}." >&2
    exit 1
  fi
done < "$WORK/attestation_records.jsonl"

if ! VERDICT="$(jq -s -r --arg d "$EXPECTED_DIGEST" --arg p "$EXPECTED_BUILDER_PREFIX" '
  map(select(.predicateType == "https://slsa.dev/provenance/v0.2"))
  | map({subjects: [.subject[]?.digest.sha256? // empty], builder: (.predicate.builder.id // "")})
  | map(select((.subjects | index($d) != null) and (.builder | startswith($p))))
  | if length > 0 then "ok " + .[0].builder else "none" end
' "$WORK/statements.jsonl")"; then
  echo "::error::${ROLE}: cosign returned malformed SLSA provenance for ${REF}." >&2
  exit 1
fi
if [ "$VERDICT" = "none" ]; then
  echo "::error::${ROLE}: no SLSA v0.2 provenance on ${REF} has subject sha256:${EXPECTED_DIGEST} and a builder under ${EXPECTED_BUILDER_PREFIX}." >&2
  exit 1
fi
echo "${ROLE}: signature and provenance verified — identity ${IDENTITY}, builder ${VERDICT#ok }"
