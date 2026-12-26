#!/usr/bin/env bash
set -euo pipefail

resolve_byo_ai_config() {
  local mode="${1:-}"
  local configured_default="${2:-}"
  local configured_providers="${3:-}"
  local providers_json

  case "$mode" in
    saas)
      # AWS #52: the provider list is unused in saas mode but must still be
      # well formed (unset/empty counts as []), matching the Azure appliance's
      # validate_client_config.sh rule, so a malformed value fails closed.
      if ! printf '%s' "${configured_providers:-[]}" | jq -se '
        length == 1 and (.[0] | type == "array" and length == (unique | length)
        and all(.[]; . == "anthropic" or . == "openai"))
      ' >/dev/null 2>&1; then
        echo "::error::CNA_BYO_AI_PROVIDERS must be one JSON array of unique anthropic/openai providers."
        return 1
      fi
      export AI_ENGINE_DEFAULT="bedrock"
      export BYO_AI_PROVIDERS_JSON="[]"
      return 0
      ;;
    byo-api)
      if [[ "$configured_default" != "anthropic" && "$configured_default" != "openai" ]]; then
        echo "::error::CNA_AI_ENGINE_DEFAULT must be anthropic or openai when ai_mode is byo-api."
        return 1
      fi
      if ! providers_json=$(jq -sce '
        if length == 1
          and (.[0] | type == "array"
            and length > 0
            and all(.[]; . == "anthropic" or . == "openai")
            and (unique | length) == length)
        then .[0]
        else error("expected a non-empty array of unique anthropic/openai providers")
        end
      ' <<<"$configured_providers"); then
        echo "::error::CNA_BYO_AI_PROVIDERS must be a non-empty JSON array containing only unique values from anthropic and openai."
        return 1
      fi
      if ! jq -e --arg engine "$configured_default" 'index($engine) != null' <<<"$providers_json" >/dev/null; then
        echo "::error::CNA_BYO_AI_PROVIDERS must include CNA_AI_ENGINE_DEFAULT."
        return 1
      fi
      export AI_ENGINE_DEFAULT="$configured_default"
      export BYO_AI_PROVIDERS_JSON="$providers_json"
      return 0
      ;;
    *)
      echo "::error::ai_mode must be saas or byo-api."
      return 1
      ;;
  esac
}
