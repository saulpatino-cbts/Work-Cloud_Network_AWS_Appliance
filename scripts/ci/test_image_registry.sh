#!/usr/bin/env bash
# Offline regression cases for image_registry.sh (AWS #174). docker, aws and
# the signature verifier are mocks; nothing reaches a registry.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SUT="${SCRIPT_DIR}/image_registry.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

for command in jq sha256sum od; do
  command -v "$command" > /dev/null || { echo "Missing required test command: ${command}" >&2; exit 1; }
done

REPO="123456789012.dkr.ecr.us-east-1.amazonaws.com/cna-vendor/cna"
FAILURES=0
pass() { echo "ok - $1"; }
bad() { echo "FAIL - $1" >&2; FAILURES=$((FAILURES + 1)); }

# Registry fixtures: an index whose attestation manifest carries an SPDX layer.
mkdir -p "$WORK/registry" "$WORK/bin"
printf '%s' '{"layers":[{"annotations":{"in-toto.io/predicate-type":"https://spdx.dev/Document"}},{"annotations":{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v0.2"}}]}' > "$WORK/registry/att-sbom"
printf '%s' '{"layers":[{"annotations":{"in-toto.io/predicate-type":"https://slsa.dev/provenance/v0.2"}}]}' > "$WORK/registry/att-nosbom"
digest_of() { echo "sha256:$(sha256sum < "$1" | cut -d' ' -f1)"; }
ATT_SBOM="$(digest_of "$WORK/registry/att-sbom")"
ATT_NOSBOM="$(digest_of "$WORK/registry/att-nosbom")"
AMD64="sha256:$(printf '%064d' 0)" ARM64="sha256:$(printf '%064d' 1)"
runnable() { printf '{"digest":"%s","platform":{"os":"linux","architecture":"%s"}}' "$1" "$2"; }
attests() { printf '{"digest":"%s","annotations":{"vnd.docker.reference.type":"attestation-manifest","vnd.docker.reference.digest":"%s"}}' "$1" "$2"; }
make_index() { # <name> <manifest descriptor>...
  local name="$1"
  shift
  printf '{"manifests":[%s]}' "$(IFS=,; echo "$*")" > "$WORK/registry/$name"
}
make_index good "$(runnable "$AMD64" amd64)" "$(attests "$ATT_SBOM" "$AMD64")"
make_index nosbom "$(runnable "$AMD64" amd64)" "$(attests "$ATT_NOSBOM" "$AMD64")"
make_index noatt "$(runnable "$AMD64" amd64)"
# Two platforms: both covered; only arm64 covered; a runnable entry with no platform.
make_index multi "$(runnable "$AMD64" amd64)" "$(runnable "$ARM64" arm64)" "$(attests "$ATT_SBOM" "$AMD64")" "$(attests "$ATT_SBOM" "$ARM64")"
make_index partial "$(runnable "$AMD64" amd64)" "$(runnable "$ARM64" arm64)" "$(attests "$ATT_NOSBOM" "$AMD64")" "$(attests "$ATT_SBOM" "$ARM64")"
make_index noplatform '{"digest":"'"$AMD64"'"}' "$(attests "$ATT_SBOM" "$AMD64")"
GOOD="$(digest_of "$WORK/registry/good")"
NOSBOM="$(digest_of "$WORK/registry/nosbom")"
NOATT="$(digest_of "$WORK/registry/noatt")"
MULTI="$(digest_of "$WORK/registry/multi")"
PARTIAL="$(digest_of "$WORK/registry/partial")"
NOPLATFORM="$(digest_of "$WORK/registry/noplatform")"
for name in good nosbom noatt multi partial noplatform; do
  cp "$WORK/registry/$name" "$WORK/registry/$(digest_of "$WORK/registry/$name")"
done
cp "$WORK/registry/att-sbom" "$WORK/registry/$ATT_SBOM"
cp "$WORK/registry/att-nosbom" "$WORK/registry/$ATT_NOSBOM"
# The decoded SBOM payload `imagetools inspect --format '{{json .SBOM}}'`
# returns for an index; MOCK_SBOM overrides it (`missing` = unreadable).
SPDX_DOC='{"spdxVersion":"SPDX-2.3","dataLicense":"CC0-1.0","SPDXID":"SPDXRef-DOCUMENT","name":"cna","documentNamespace":"https://example.com/spdx/cna","creationInfo":{"created":"2026-01-01T00:00:00Z","creators":["Tool: buildkit"]}}'
printf '{"SPDX":%s}' "$SPDX_DOC" > "$WORK/registry/$GOOD.sbom"
printf '{"linux/amd64":{"SPDX":%s},"linux/arm64":{"SPDX":%s}}' "$SPDX_DOC" "$SPDX_DOC" > "$WORK/registry/$MULTI.sbom"
cp "$WORK/registry/$MULTI.sbom" "$WORK/registry/$PARTIAL.sbom"
cp "$WORK/registry/$GOOD.sbom" "$WORK/registry/$NOPLATFORM.sbom"

# The mock registry serves by digest; MOCK_SERVE_AS swaps in other bytes (a
# registry returning content that does not match the pinned digest) and
# MOCK_NEWLINE appends the newline `imagetools --raw` may add.
cat > "$WORK/bin/docker" <<'MOCK'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$MOCK_LOG"
if [ "$1 $2 $3 $4" = "buildx imagetools inspect --raw" ]; then
  digest="${5##*@}"
  [ -n "${MOCK_SERVE_AS:-}" ] && digest="$MOCK_SERVE_AS"
  [ -f "$MOCK_REGISTRY/$digest" ] || exit 1
  cat "$MOCK_REGISTRY/$digest"
  [ "${MOCK_NEWLINE:-0}" = 1 ] && echo
  exit 0
fi
if [ "$1 ${2:-} ${3:-} ${5:-} ${6:-}" = "buildx imagetools inspect --format {{json .SBOM}}" ]; then
  [ "${MOCK_SBOM:-}" = missing ] && exit 1
  [ -n "${MOCK_SBOM:-}" ] && { printf '%s' "$MOCK_SBOM"; exit 0; }
  digest="${4##*@}"
  [ -f "$MOCK_REGISTRY/$digest.sbom" ] || exit 1
  cat "$MOCK_REGISTRY/$digest.sbom"
  exit 0
fi
[ "$1" = login ] && { cat > /dev/null; exit 0; }
exit 9
MOCK
cat > "$WORK/bin/aws" <<'MOCK'
#!/usr/bin/env bash
printf 'aws %s\n' "$*" >> "$MOCK_LOG"
echo token
MOCK
cat > "$WORK/bin/verify" <<'MOCK'
#!/usr/bin/env bash
printf 'verify %s\n' "$*" >> "$MOCK_LOG"
MOCK
chmod +x "$WORK/bin/"*

export DOCKER_BIN="$WORK/bin/docker" AWS_BIN="$WORK/bin/aws" VERIFY_SIGNATURE_BIN="$WORK/bin/verify"
export MOCK_REGISTRY="$WORK/registry" MOCK_LOG="$WORK/log"
unset VENDOR_ECR_REPOSITORY IMAGE_REGISTRY_FALLBACK REGISTRY_FALLBACK_INPUT SBOM_POLICY_BIN DEPLOY_MODE CATALOG_DIR EFFECTIVE_API_IMAGE EFFECTIVE_WEB_IMAGE MOCK_SERVE_AS MOCK_NEWLINE MOCK_SBOM

canonical() { echo "docker.io/acme/cna:$1-sha-abc1234@$2"; }
run() { : > "$MOCK_LOG"; bash "$SUT" "$@" 2> "$WORK/err"; }

# --- resolve-repository ---
[ "$(run resolve-repository)" = "" ] && pass "unset means Docker Hub" || bad "unset means Docker Hub"
[ "$(VENDOR_ECR_REPOSITORY="$REPO" run resolve-repository)" = "$REPO" ] && pass "configured ECR repository" || bad "configured ECR repository"
[ "$(VENDOR_ECR_REPOSITORY="$REPO" IMAGE_REGISTRY_FALLBACK=dockerhub run resolve-repository)" = "" ] && pass "explicit fallback selects Docker Hub" || bad "explicit fallback"
VENDOR_ECR_REPOSITORY="$REPO" IMAGE_REGISTRY_FALLBACK=true run resolve-repository > /dev/null && bad "unknown fallback value accepted" || pass "unknown fallback value refused"
[ "$(VENDOR_ECR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=dockerhub run resolve-repository)" = "" ] && pass "per-run fallback input selects Docker Hub" || bad "per-run fallback input"
[ "$(VENDOR_ECR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=none run resolve-repository)" = "$REPO" ] && pass "fallback input 'none' keeps ECR" || bad "fallback input none"
VENDOR_ECR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=ecr run resolve-repository > /dev/null && bad "unknown fallback input accepted" || pass "unknown fallback input refused"
[ "$(VENDOR_ECR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=none IMAGE_REGISTRY_FALLBACK=dockerhub run resolve-repository)" = "" ] && pass "fallback input 'none' defers to the standing variable" || bad "fallback input none defers"
VENDOR_ECR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=ecr IMAGE_REGISTRY_FALLBACK=dockerhub run resolve-repository > /dev/null && bad "unknown fallback input masked by the variable" || pass "unknown fallback input refused even with the variable set"
VENDOR_ECR_REPOSITORY="docker.io/acme/cna" run resolve-repository > /dev/null && bad "non-ECR repository accepted" || pass "non-ECR repository refused"
VENDOR_ECR_REPOSITORY="$REPO" REGISTRY_FALLBACK_INPUT=dockerhub IMAGE_REGISTRY_FALLBACK=true run resolve-repository > /dev/null \
  && bad "invalid standing fallback hidden by the per-run input" || pass "invalid standing fallback refused even with the input set"
[ "$(VENDOR_ECR_REPOSITORY="docker.io/acme/cna" REGISTRY_FALLBACK_INPUT=dockerhub run resolve-repository)" = "" ] \
  && pass "forced fallback works while the repository variable is misconfigured" || bad "forced fallback with a bad repository"

mkdir -p "$WORK/catalog"
API="$(canonical api "$GOOD")" WEB="$(canonical web "$GOOD")"
printf '{"api_image":"%s","web_image":"%s"}' "$API" "$WEB" > "$WORK/catalog/old-v1.json"
echo 'not json' > "$WORK/catalog/broken.json"
rollback() { DEPLOY_MODE=rollback CATALOG_DIR="$WORK/catalog" EFFECTIVE_API_IMAGE="$API" EFFECTIVE_WEB_IMAGE="$WEB" VENDOR_ECR_REPOSITORY="$REPO" run resolve-repository; }
[ "$(rollback)" = "" ] && pass "rollback to a v1-era release uses Docker Hub" || bad "rollback to v1-era release"
printf '{"api_image":"%s","web_image":"%s","image_repository":"%s"}' "$API" "$WEB" "$REPO" > "$WORK/catalog/old-v1.json"
[ "$(rollback)" = "$REPO" ] && pass "rollback uses the recorded registry" || bad "rollback recorded registry"
printf '{"api_image":"%s","web_image":"%s"}' "$API" "$WEB" > "$WORK/catalog/other.json"
rollback > /dev/null && bad "conflicting rollback registries accepted" || pass "conflicting rollback registries refused"

# --- effective-ref ---
[ "$(run effective-ref "$API" "$REPO")" = "$REPO:api-sha-abc1234@$GOOD" ] && pass "ECR reference keeps tag and digest" || bad "effective-ref ECR"
[ "$(run effective-ref "$API" "")" = "$API" ] && pass "Docker Hub reference unchanged" || bad "effective-ref Docker Hub"
run effective-ref "docker.io/acme/cna:api-sha-abc1234" "$REPO" > /dev/null && bad "tag-only reference accepted" || pass "tag-only reference refused"

# --- verify ---
run verify api "$API" "$REPO" > /dev/null && grep -qx "verify api $REPO:api-sha-abc1234@$GOOD" "$MOCK_LOG" \
  && pass "verified ECR copy goes to the signature verifier by its ECR reference" || bad "verify good ECR copy"
MOCK_NEWLINE=1 run verify api "$API" "$REPO" > /dev/null && pass "one trailing newline from imagetools tolerated" || bad "trailing newline"
MOCK_SERVE_AS="$NOSBOM" run verify api "$API" "$REPO" > /dev/null && bad "digest mismatch accepted" || pass "digest mismatch refused"
grep -q '^verify ' "$MOCK_LOG" && bad "signature checked after digest mismatch" || pass "nothing verified after a digest mismatch"
run verify api "$(canonical api "$NOSBOM")" "$REPO" > /dev/null && bad "missing SBOM accepted" || pass "missing SBOM refused"
run verify api "$(canonical api "$NOATT")" "$REPO" > /dev/null && bad "missing attestation accepted" || pass "missing attestation refused"
run verify api "$(canonical api "sha256:$(printf '%064d' 7)")" "$REPO" > /dev/null && bad "unreachable digest accepted" || pass "unreachable digest refused, no Docker Hub retry"
grep -q 'docker.io' "$MOCK_LOG" && bad "Docker Hub contacted in ECR mode" || pass "Docker Hub never contacted in ECR mode"
run verify api "$API" "" > /dev/null && [ "$(cat "$MOCK_LOG")" = "verify api $API" ] \
  && pass "Docker Hub mode goes straight to the signature verifier" || bad "verify Docker Hub mode"

# --- verify-sbom (any registry) ---
run verify-sbom api "$API" > /dev/null && grep -qx "buildx imagetools inspect --raw docker.io/acme/cna@$ATT_SBOM" "$MOCK_LOG" \
  && pass "Docker Hub SBOM read from the same repository" || bad "verify-sbom Docker Hub good"
grep -q '^verify ' "$MOCK_LOG" && bad "verify-sbom ran the signature verifier" || pass "verify-sbom checks only the SBOM"
run verify-sbom api "$(canonical api "$NOSBOM")" > /dev/null && bad "Docker Hub missing SBOM accepted" || pass "Docker Hub missing SBOM refused"
run verify-sbom api "$(canonical api "$NOATT")" > /dev/null && bad "Docker Hub missing attestation accepted" || pass "Docker Hub missing attestation refused"
run verify-sbom api "$REPO:api-sha-abc1234@$GOOD" > /dev/null && pass "ECR reference accepted by verify-sbom" || bad "verify-sbom ECR"
run verify-sbom api "docker.io/acme/cna:api-sha-abc1234" > /dev/null && bad "unpinned reference accepted" || pass "unpinned reference refused"
MOCK_SBOM=missing run verify-sbom api "$API" > /dev/null && bad "unreadable SBOM payload accepted" || pass "unreadable SBOM payload refused"
MOCK_SBOM='{"SPDX":{"name":"not spdx"}}' run verify-sbom api "$API" > /dev/null && bad "non-SPDX SBOM payload accepted" || pass "non-SPDX SBOM payload refused"
MOCK_SBOM='{"SPDX":{"spdxVersion":"SPDX-"}}' run verify-sbom api "$API" > /dev/null && bad "incomplete SPDX document accepted" || pass "incomplete SPDX document refused"
MOCK_SBOM="{\"SPDX\":$(jq -c 'del(.creationInfo.creators)' <<< "$SPDX_DOC")}" run verify-sbom api "$API" > /dev/null && bad "SPDX document without creators accepted" || pass "SPDX document without creators refused"
MOCK_SBOM="{\"linux/amd64\":{\"SPDX\":${SPDX_DOC}},\"linux/arm64\":{\"SPDX\":{\"spdxVersion\":\"SPDX-2.3\"}}}" run verify-sbom api "$API" > /dev/null && bad "one incomplete platform SBOM accepted" || pass "one incomplete platform SBOM refused"
MOCK_SBOM="{\"linux/amd64\":{\"SPDX\":${SPDX_DOC}}}" run verify-sbom api "$API" > /dev/null && pass "per-platform SPDX document accepted" || bad "per-platform SPDX document refused"
run verify-sbom api "$(canonical api "$MULTI")" > /dev/null && pass "two-platform index with an SBOM per platform accepted" || bad "two-platform index refused"
run verify-sbom api "$(canonical api "$PARTIAL")" > /dev/null && bad "platform without an SBOM attestation accepted" || pass "platform without an SBOM attestation refused"
MOCK_SBOM="{\"linux/arm64\":{\"SPDX\":${SPDX_DOC}}}" run verify-sbom api "$(canonical api "$MULTI")" > /dev/null \
  && bad "SBOM payload missing a platform accepted" || pass "SBOM payload missing a platform refused"
MOCK_SBOM="{\"linux/amd64\":{},\"linux/arm64\":{\"SPDX\":${SPDX_DOC}}}" run verify-sbom api "$(canonical api "$MULTI")" > /dev/null \
  && bad "empty platform SBOM accepted" || pass "empty platform SBOM refused"
MOCK_SBOM="{\"SPDX\":${SPDX_DOC}}" run verify-sbom api "$(canonical api "$MULTI")" > /dev/null \
  && bad "one unkeyed SBOM accepted for two platforms" || pass "one unkeyed SBOM refused for two platforms"
run verify-sbom api "$(canonical api "$NOPLATFORM")" > /dev/null && bad "runnable manifest without a platform accepted" || pass "runnable manifest without a platform refused"
MOCK_SBOM='not json' run verify-sbom api "$API" > /dev/null && bad "corrupt SBOM payload accepted" || pass "corrupt SBOM payload refused"
MOCK_SBOM=missing run verify api "$API" "$REPO" > /dev/null && bad "ECR copy with unreadable SBOM accepted" || pass "ECR copy with unreadable SBOM refused"
grep -q '^verify ' "$MOCK_LOG" && bad "signature checked after an SBOM payload failure" || pass "nothing verified after an SBOM payload failure"

# --- sbom-check (Docker Hub mode, catalog policy) ---
printf '#!/usr/bin/env bash\nprintf "policy %%s\\n" "$*" >> "$MOCK_LOG"\necho "$MOCK_POLICY"\n' > "$WORK/bin/policy"
chmod +x "$WORK/bin/policy"
[ "$(SBOM_POLICY_BIN="$WORK/bin/policy" MOCK_POLICY=true run sbom-check api "$API" | tail -n1)" = required ] \
  && grep -qx "policy $API" "$MOCK_LOG" && grep -q "inspect --raw docker.io/acme/cna@$ATT_SBOM" "$MOCK_LOG" \
  && pass "catalog v2 image: SBOM required and found" || bad "sbom-check v2 good"
SBOM_POLICY_BIN="$WORK/bin/policy" MOCK_POLICY=true run sbom-check api "$(canonical api "$NOSBOM")" > /dev/null \
  && bad "catalog v2 image without SBOM accepted" || pass "catalog v2 image without SBOM refused"
[ "$(SBOM_POLICY_BIN="$WORK/bin/policy" MOCK_POLICY=false run sbom-check api "$(canonical api "$NOATT")")" = not-required ] \
  && ! grep -q imagetools "$MOCK_LOG" && pass "catalog v1 (rollback) image: SBOM not required" || bad "sbom-check v1"
SBOM_POLICY_BIN="$WORK/bin/policy" MOCK_POLICY=maybe run sbom-check api "$API" > /dev/null && bad "odd policy answer accepted" || pass "odd policy answer refused"
SBOM_POLICY_BIN=false run sbom-check api "$API" > /dev/null && bad "policy failure accepted" || pass "policy failure refused"

# --- login ---
run login "$REPO" > /dev/null && grep -qx "aws ecr get-login-password --region us-east-1" "$MOCK_LOG" \
  && grep -qx "login --username AWS --password-stdin 123456789012.dkr.ecr.us-east-1.amazonaws.com" "$MOCK_LOG" \
  && pass "ECR login uses the repository's region and host" || bad "login"

if [ "$FAILURES" -ne 0 ]; then
  echo "${FAILURES} image_registry.sh case(s) failed" >&2
  exit 1
fi
echo "All image_registry.sh cases passed"
