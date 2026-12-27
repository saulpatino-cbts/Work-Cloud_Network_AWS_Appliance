#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
source "$SCRIPT_DIR/resolve_byo_ai_config.sh"

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

resolve_byo_ai_config saas "" "" || fail "saas config was rejected"
[[ "$AI_ENGINE_DEFAULT" == "bedrock" && "$BYO_AI_PROVIDERS_JSON" == "[]" ]] || fail "saas config changed"

for valid in "[]" '["openai"]' '["anthropic","openai"]'; do
  resolve_byo_ai_config saas "" "$valid" || fail "well-formed saas provider list was rejected: $valid"
  [[ "$AI_ENGINE_DEFAULT" == "bedrock" && "$BYO_AI_PROVIDERS_JSON" == "[]" ]] || fail "saas config changed for: $valid"
done

for invalid in \
  "{}" \
  '["aws"]' \
  '["*"]' \
  '["openai","openai"]' \
  '["anthropic",1]' \
  '[] []' \
  'not-json'; do
  if resolve_byo_ai_config saas "" "$invalid" >/dev/null 2>&1; then
    fail "malformed saas provider list was accepted: $invalid"
  fi
done

resolve_byo_ai_config byo-api anthropic '["anthropic"]' true || fail "anthropic config was rejected"
[[ "$AI_ENGINE_DEFAULT" == "anthropic" && "$BYO_AI_PROVIDERS_JSON" == '["anthropic"]' ]] || fail "anthropic config was not normalized"

resolve_byo_ai_config byo-api openai '["anthropic","openai"]' true || fail "multi-provider config was rejected"
[[ "$AI_ENGINE_DEFAULT" == "openai" && "$BYO_AI_PROVIDERS_JSON" == '["anthropic","openai"]' ]] || fail "multi-provider config changed"

for invalid in \
  "" \
  "[]" \
  "{}" \
  '["aws"]' \
  '["anthropic","anthropic"]' \
  '["anthropic",1]' \
  '["anthropic"] ["anthropic"]' \
  'not-json'; do
  if resolve_byo_ai_config byo-api anthropic "$invalid" true >/dev/null 2>&1; then
    fail "invalid provider list was accepted: $invalid"
  fi
done

if resolve_byo_ai_config byo-api "" '["anthropic"]' true >/dev/null 2>&1; then
  fail "missing default engine was accepted"
fi
if resolve_byo_ai_config byo-api openai '["anthropic"]' true >/dev/null 2>&1; then
  fail "default engine outside allowlist was accepted"
fi
if resolve_byo_ai_config invalid bedrock '[]' true >/dev/null 2>&1; then
  fail "invalid ai_mode was accepted"
fi

# AWS #217: CNA_ENABLE_BYO_API is exactly true or false; unset means false.
resolve_byo_ai_config saas "" "" || fail "saas with the gate unset was rejected"
[[ "$ENABLE_BYO_API" == "false" ]] || fail "unset gate did not resolve to false"
resolve_byo_ai_config saas "" "" false || fail "saas with the gate false was rejected"
[[ "$ENABLE_BYO_API" == "false" ]] || fail "false gate did not resolve to false"
resolve_byo_ai_config saas "" "" true || fail "saas with the gate true was rejected"
[[ "$ENABLE_BYO_API" == "true" && "$BYO_AI_PROVIDERS_JSON" == "[]" ]] || fail "saas with the gate true changed"
resolve_byo_ai_config byo-api anthropic '["anthropic"]' true || fail "byo-api with the gate true was rejected"
[[ "$ENABLE_BYO_API" == "true" ]] || fail "byo-api did not export the gate"

for gate in "" false; do
  if resolve_byo_ai_config byo-api anthropic '["anthropic"]' "$gate" >/dev/null 2>&1; then
    fail "byo-api was accepted with CNA_ENABLE_BYO_API='$gate'"
  fi
done
if resolve_byo_ai_config byo-api anthropic '["anthropic"]' >/dev/null 2>&1; then
  fail "byo-api was accepted with CNA_ENABLE_BYO_API unset"
fi
for gate in True TRUE yes 1 " true" "true " False no 0; do
  for mode in saas byo-api; do
    if resolve_byo_ai_config "$mode" anthropic '["anthropic"]' "$gate" >/dev/null 2>&1; then
      fail "look-alike CNA_ENABLE_BYO_API='$gate' was accepted in $mode"
    fi
  done
done

echo "All BYO AI configuration regression checks passed."
