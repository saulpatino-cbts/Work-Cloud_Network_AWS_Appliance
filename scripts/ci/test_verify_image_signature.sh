#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
VERIFIER="${SCRIPT_DIR}/verify_image_signature.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for command in base64 grep jq; do
  if ! command -v "$command" > /dev/null; then
    echo "Missing required test command: ${command}" >&2
    exit 1
  fi
done

mkdir "$WORK/bin"
cat > "$WORK/bin/cosign" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail

printf '%s\n' invoked >> "${MOCK_COSIGN_MARKER:?}"
COMMAND="$1"
shift
ARGS=("$@")
# One line per invocation, so a test can assert exactly what cosign was asked.
printf '%s %s\n' "$COMMAND" "$*" >> "${MOCK_COSIGN_ARGS_LOG:-/dev/null}"

has_option() {
  local i
  for ((i = 0; i < ${#ARGS[@]} - 1; i++)); do
    if [[ "${ARGS[i]}" == "$1" && "${ARGS[i + 1]}" == "$2" ]]; then
      return 0
    fi
  done
  return 1
}

# The `-a key=value` pairs cosign was asked to require.
annotations=()
for ((i = 0; i < ${#ARGS[@]}; i++)); do
  if [[ "${ARGS[i]}" == "-a" ]]; then
    annotations+=("${ARGS[i + 1]:-}")
  fi
done

has_option --certificate-identity "${IMAGE_SIGNING_IDENTITY:?}" || exit 10
has_option --certificate-oidc-issuer "${SIGSTORE_OIDC_ISSUER:?}" || exit 11

# No signature from the expected identity at all, whatever else is asked.
if [[ "${MOCK_NO_IDENTITY_SIGNATURE:-0}" == "1" && "$COMMAND" == "verify" ]]; then
  echo "Error: no matching signatures: none of the expected identities matched" >&2
  exit 1
fi

if [[ "${MOCK_FAIL_SIGNED_TIMESTAMP:-0}" == "1" ]]; then
  for argument in "${ARGS[@]}"; do
    if [[ "$argument" == "--use-signed-timestamps" ]]; then
      echo "mock TSA verification failure" >&2
      exit 1
    fi
  done
fi

case "$COMMAND" in
  verify)
    # MOCK_SIGNED_ROLE is the role the signature was annotated with; empty
    # models a digest signed before core #207, with no annotation at all.
    for annotation in ${annotations[@]+"${annotations[@]}"}; do
      if [[ -z "${MOCK_SIGNED_ROLE:-}" || "$annotation" != "role=${MOCK_SIGNED_ROLE}" ]]; then
        echo "Error: no matching claims: invalid or missing annotation in claim" >&2
        exit 1
      fi
    done
    printf '%s\n' "${MOCK_SIGNATURES_JSON:?}"
    ;;
  verify-attestation)
    # `cosign attest` has no -a, so asking for one here could never pass.
    if [[ ${#annotations[@]} -gt 0 ]]; then
      echo "mock: verify-attestation received -a" >&2
      exit 14
    fi
    has_option --type slsaprovenance02 || exit 12
    printf '%s\n' "${MOCK_ATTESTATIONS_JSON:?}"
    ;;
  *)
    exit 13
    ;;
esac
MOCK
chmod +x "$WORK/bin/cosign"

export PATH="${WORK}/bin:${PATH}"
export IMAGE_SIGNING_IDENTITY="https://github.com/acme/Work-Cloud_Network_Core/.github/workflows/200-build-images.yml@refs/heads/main"
export SIGSTORE_OIDC_ISSUER="https://token.actions.githubusercontent.com"
export MOCK_COSIGN_MARKER="${WORK}/cosign-invoked"
export MOCK_COSIGN_ARGS_LOG="${WORK}/cosign-args"
# Every case above the signed-role section runs with the variable unset, as a
# repository that never created it does.
unset REQUIRE_SIGNED_IMAGE_ROLE MOCK_SIGNED_ROLE MOCK_NO_IDENTITY_SIGNATURE

DIGEST="0000000000000000000000000000000000000000000000000000000000000000"
OTHER_DIGEST="1111111111111111111111111111111111111111111111111111111111111111"
BUILDER="https://github.com/acme/Work-Cloud_Network_Core/actions/runs/123456789"
OTHER_BUILDER="https://github.com/attacker/other/actions/runs/123456789"
PINNED_REF="docker.io/acme/cna:api-sha-1234567@sha256:${DIGEST}"
TAG_ONLY_REF="docker.io/acme/cna:api-sha-1234567"

make_statement() {
  jq -cn --arg digest "$1" --arg builder "$2" '{
    predicateType: "https://slsa.dev/provenance/v0.2",
    subject: [{name: "cna-api", digest: {sha256: $digest}}],
    predicate: {builder: {id: $builder}}
  }'
}

make_envelope() {
  local statement="$1"
  local payload
  payload="$(printf '%s' "$statement" | base64 | tr -d '\r\n')"
  jq -cn --arg payload "$payload" '{
    payloadType: "application/vnd.in-toto+json",
    payload: $payload,
    signatures: [{sig: "mock-signature"}]
  }'
}

expect_failure() {
  local description="$1"
  local expected="$2"
  shift 2
  if "$VERIFIER" "$@" > "$WORK/stdout" 2> "$WORK/stderr"; then
    echo "FAIL: ${description} unexpectedly succeeded" >&2
    exit 1
  fi
  if ! grep -Fq -- "$expected" "$WORK/stderr"; then
    echo "FAIL: ${description} did not report '${expected}'" >&2
    cat "$WORK/stderr" >&2
    exit 1
  fi
}

export MOCK_SIGNATURES_JSON
MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
export MOCK_SIGNATURES_JSON
export MOCK_ATTESTATIONS_JSON
MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
export MOCK_ATTESTATIONS_JSON

rm -f "$MOCK_COSIGN_MARKER"
expect_failure "tag-only reference" "not digest-pinned" api "$TAG_ONLY_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign was invoked for a tag-only reference" >&2
  exit 1
fi

expect_failure "malformed digest reference" "malformed digest suffix" api "${PINNED_REF%?}z"

MOCK_SIGNATURES_JSON="not-json"
export MOCK_SIGNATURES_JSON
expect_failure "malformed signature JSON" "malformed signature JSON" api "$PINNED_REF"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${OTHER_DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
export MOCK_SIGNATURES_JSON
expect_failure "signature digest mismatch" "different digest" api "$PINNED_REF"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
MOCK_ATTESTATIONS_JSON="not-json"
export MOCK_SIGNATURES_JSON MOCK_ATTESTATIONS_JSON
expect_failure "malformed attestation JSON" "malformed attestation JSON" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$OTHER_DIGEST" "$BUILDER")")"
export MOCK_ATTESTATIONS_JSON
expect_failure "attestation subject mismatch" "no SLSA v0.2 provenance" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON='{"payload":"***","payloadType":"application/vnd.in-toto+json"}'
export MOCK_ATTESTATIONS_JSON
expect_failure "invalid DSSE base64 payload" "invalid base64 DSSE payload" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON='{"unsupported":"shape"}'
export MOCK_ATTESTATIONS_JSON
expect_failure "unsupported attestation shape" "unsupported attestation shape" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$OTHER_BUILDER")")"
export MOCK_ATTESTATIONS_JSON
expect_failure "attestation builder mismatch" "no SLSA v0.2 provenance" api "$PINNED_REF"

MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
MOCK_ATTESTATIONS_JSON="$(jq -cn --argjson envelope "$MOCK_ATTESTATIONS_JSON" '[$envelope]')"
MOCK_FAIL_SIGNED_TIMESTAMP=1
export MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP
if ! "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: valid DSSE envelope was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "verified with the transparency-log integrated timestamp" "$WORK/stdout"
grep -Fq "signature and provenance verified" "$WORK/stdout"

MOCK_ATTESTATIONS_JSON="$(make_statement "$DIGEST" "$BUILDER")"
MOCK_FAIL_SIGNED_TIMESTAMP=0
export MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP
if ! "$VERIFIER" api "$PINNED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: valid direct statement was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"

# --- the role is bound to the reference (AWS ARCH-23 / AZURE ARCH-16) -------
# Before this, the role argument reached only log strings: a web digest passed
# under role cli verified perfectly, because the core signs by digest and the
# role is in no signed field.

WEB_REF="docker.io/acme/cna:web-sha-1234567@sha256:${DIGEST}"
CLI_REF="docker.io/acme/cna:sha-1234567@sha256:${DIGEST}"
PORTED_REF="registry.example.com:5000/acme/cna:api-sha-1234567@sha256:${DIGEST}"
UNTAGGED_REF="docker.io/acme/cna@sha256:${DIGEST}"
PORTED_UNTAGGED_REF="registry.example.com:5000/acme/cna@sha256:${DIGEST}"

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
MOCK_FAIL_SIGNED_TIMESTAMP=0
export MOCK_SIGNATURES_JSON MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP

# The defect itself: everything cryptographic about this reference is valid.
rm -f "$MOCK_COSIGN_MARKER"
expect_failure "web reference under role cli" "does not begin with 'sha-'" cli "$WEB_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign ran before the role was checked" >&2
  exit 1
fi

expect_failure "api reference under role web" "does not begin with 'web-sha-'" web "$PINNED_REF"
expect_failure "cli reference under role api" "does not begin with 'api-sha-'" api "$CLI_REF"
expect_failure "unknown role" "unknown role 'portal'" portal "$PINNED_REF"
expect_failure "reference with no tag" "carries no tag" api "$UNTAGGED_REF"
# Without splitting the last path segment off first, the registry port reads
# as the tag and this is rejected for the wrong reason.
expect_failure "untagged reference on a registry with a port" "carries no tag" api "$PORTED_UNTAGGED_REF"

# The CLI image is `cna:sha-<7>`, with no role prefix (CLAUDE.md contract
# item 1). A rule of `<role>-sha-` for every role would reject the real thing.
if ! "$VERIFIER" cli "$CLI_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: the real CLI reference shape was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi
grep -Fq "signature and provenance verified" "$WORK/stdout"

if ! "$VERIFIER" web "$WEB_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a matching web reference was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi

# A registry port is not a tag.
if ! "$VERIFIER" api "$PORTED_REF" > "$WORK/stdout" 2> "$WORK/stderr"; then
  echo "FAIL: a reference with a registry port was rejected" >&2
  cat "$WORK/stderr" >&2
  exit 1
fi

# --- the signed role annotation (core #207; AWS #125 / Azure #86) ----------
# REQUIRE_SIGNED_IMAGE_ROLE=true adds `-a role=<role>` to both timestamp paths
# of `cosign verify`, and never to `cosign verify-attestation`. Anything but
# the literal `true` leaves it off.

expect_success() {
  local description="$1"
  shift
  : > "$MOCK_COSIGN_ARGS_LOG"
  if ! "$VERIFIER" "$@" > "$WORK/stdout" 2> "$WORK/stderr"; then
    echo "FAIL: ${description} was rejected" >&2
    cat "$WORK/stderr" >&2
    exit 1
  fi
  grep -Fq "signature and provenance verified" "$WORK/stdout"
}

assert_no_annotation_anywhere() {
  if grep -Eq -- '(^| )-a( |$)' "$MOCK_COSIGN_ARGS_LOG"; then
    echo "FAIL: $1: cosign received -a although the role is not required" >&2
    cat "$MOCK_COSIGN_ARGS_LOG" >&2
    exit 1
  fi
}

assert_attestation_never_annotated() {
  if grep -E '^verify-attestation ' "$MOCK_COSIGN_ARGS_LOG" | grep -Eq -- '(^| )-a( |$)'; then
    echo "FAIL: $1: verify-attestation received -a" >&2
    cat "$MOCK_COSIGN_ARGS_LOG" >&2
    exit 1
  fi
}

MOCK_SIGNATURES_JSON="$(jq -cn --arg digest "sha256:${DIGEST}" '[{critical:{image:{"docker-manifest-digest":$digest}}}]')"
MOCK_ATTESTATIONS_JSON="$(make_envelope "$(make_statement "$DIGEST" "$BUILDER")")"
MOCK_FAIL_SIGNED_TIMESTAMP=1
export MOCK_SIGNATURES_JSON MOCK_ATTESTATIONS_JSON MOCK_FAIL_SIGNED_TIMESTAMP

# Off: unset, empty, false, and values that only look like true. A digest with
# no annotation -- every one signed before core #207 -- still verifies.
unset REQUIRE_SIGNED_IMAGE_ROLE MOCK_SIGNED_ROLE
expect_success "an unannotated digest with the variable unset" api "$PINNED_REF"
assert_no_annotation_anywhere "variable unset"
for value in "" false True TRUE yes 1; do
  export REQUIRE_SIGNED_IMAGE_ROLE="$value"
  expect_success "an unannotated digest with REQUIRE_SIGNED_IMAGE_ROLE='${value}'" api "$PINNED_REF"
  assert_no_annotation_anywhere "REQUIRE_SIGNED_IMAGE_ROLE='${value}'"
done
export REQUIRE_SIGNED_IMAGE_ROLE=True
expect_success "REQUIRE_SIGNED_IMAGE_ROLE=True" api "$PINNED_REF"
grep -Fq "is not the literal 'true'" "$WORK/stderr"

# On, and the digest is signed as this role: both timestamp paths of verify
# carry the annotation (the TSA path fails in this mock, so both run), and
# verify-attestation carries none.
export REQUIRE_SIGNED_IMAGE_ROLE=true MOCK_SIGNED_ROLE=api
expect_success "a digest signed as role api, required" api "$PINNED_REF"
VERIFY_CALLS="$(grep -Ec '^verify ' "$MOCK_COSIGN_ARGS_LOG")"
ANNOTATED_VERIFY_CALLS="$(grep -E '^verify ' "$MOCK_COSIGN_ARGS_LOG" | grep -Fc -- '-a role=api')"
if [[ "$VERIFY_CALLS" -ne 2 || "$ANNOTATED_VERIFY_CALLS" -ne 2 ]]; then
  echo "FAIL: expected both timestamp paths of cosign verify to carry -a role=api" >&2
  cat "$MOCK_COSIGN_ARGS_LOG" >&2
  exit 1
fi
if ! grep -Eq '^verify .*--use-signed-timestamps' "$MOCK_COSIGN_ARGS_LOG"; then
  echo "FAIL: the signed-timestamp path of cosign verify did not run" >&2
  exit 1
fi
if ! grep -Eq '^verify-attestation ' "$MOCK_COSIGN_ARGS_LOG"; then
  echo "FAIL: verify-attestation did not run, so its arguments prove nothing" >&2
  exit 1
fi
assert_attestation_never_annotated "role required"

MOCK_SIGNED_ROLE=web
export MOCK_SIGNED_ROLE
expect_success "a digest signed as role web, required, under role web" web "$WEB_REF"
assert_attestation_never_annotated "role web required"
MOCK_SIGNED_ROLE=
export MOCK_SIGNED_ROLE
expect_failure "cli reference whose digest has no annotation" "signed, but not as role 'cli'" cli "$CLI_REF"

# On, and the digest is genuinely signed but carries no annotation (signed
# before core #207): the error names the role, not the timestamp.
expect_failure "an unannotated digest with the role required" "signed, but not as role 'api'" api "$PINNED_REF"
if grep -Fq "no signature from the expected identity" "$WORK/stderr"; then
  echo "FAIL: a genuine but unannotated signature was reported as no signature" >&2
  exit 1
fi

# On, and the digest is signed for a different role.
MOCK_SIGNED_ROLE=web
export MOCK_SIGNED_ROLE
expect_failure "a web-annotated digest under role api" "signed, but not as role 'api'" api "$PINNED_REF"

# On, and there is no signature from the identity at all: the other failure.
MOCK_SIGNED_ROLE=api MOCK_NO_IDENTITY_SIGNATURE=1
export MOCK_SIGNED_ROLE MOCK_NO_IDENTITY_SIGNATURE
expect_failure "no identity signature, role required" "no signature from the expected identity" api "$PINNED_REF"
if grep -Fq "but not as role" "$WORK/stderr"; then
  echo "FAIL: a missing signature was reported as a role mismatch" >&2
  exit 1
fi

# Off, and there is no signature from the identity: the same plain message,
# and no re-run without an annotation that was never asked for.
unset REQUIRE_SIGNED_IMAGE_ROLE
: > "$MOCK_COSIGN_ARGS_LOG"
expect_failure "no identity signature, role not required" "no signature from the expected identity" api "$PINNED_REF"
if [[ "$(grep -Ec '^verify ' "$MOCK_COSIGN_ARGS_LOG")" -ne 2 ]]; then
  echo "FAIL: with the role off, cosign verify must run once per timestamp policy" >&2
  cat "$MOCK_COSIGN_ARGS_LOG" >&2
  exit 1
fi
unset MOCK_NO_IDENTITY_SIGNATURE

# The tag-prefix check stays on when the signed role is required, and still
# runs before cosign.
export REQUIRE_SIGNED_IMAGE_ROLE=true MOCK_SIGNED_ROLE=web
rm -f "$MOCK_COSIGN_MARKER"
expect_failure "web reference under role cli, role required" "does not begin with 'sha-'" cli "$WEB_REF"
if [[ -e "$MOCK_COSIGN_MARKER" ]]; then
  echo "FAIL: cosign ran before the tag prefix was checked, with the role required" >&2
  exit 1
fi
unset REQUIRE_SIGNED_IMAGE_ROLE MOCK_SIGNED_ROLE

echo "Image-signature verifier regression tests passed."
