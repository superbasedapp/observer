#!/usr/bin/env bash
# up.sh PROFILE: bare | bare-rust | governed. Writes $GWB_STATE/litellm.target.
source "$(dirname "$0")/../lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
profile=${1:-bare}
st="$GWB_STATE/litellm"; mkdir -p "$st"
LITELLM_MASTER_KEY="sk-gwbench-$(openssl rand -hex 12)"; export LITELLM_MASTER_KEY
export LITELLM_RUST_FIRST=false
[[ $profile == bare-rust ]] && export LITELLM_RUST_FIRST=true
cat > "$st/config.yaml" <<YAML
model_list:
  - model_name: gpt-4o-mini
    litellm_params:
      model: openai/gpt-4o-mini
      api_base: ${GWB_MOCK_URL}/v1
      api_key: gwbench-mock-placeholder
litellm_settings:
  telemetry: false
  drop_params: true
  request_timeout: 120
general_settings:
  master_key: os.environ/LITELLM_MASTER_KEY
YAML
: > "$st/db.env"
dc() { docker compose -f "$here/compose.yaml" "$@"; }
if [[ $profile == governed ]]; then
  echo "DATABASE_URL=postgresql://postgres:pg@127.0.0.1:55433/litellm" > "$st/db.env"
  export LITELLM_DISABLE_SCHEMA_UPDATE=false
  cat >> "$st/config.yaml" <<YAML
  database_url: os.environ/DATABASE_URL
router_settings:
  redis_host: 127.0.0.1
  redis_port: 16380
YAML
  dc --profile governed up -d pg redis
  sleep 5
fi
dc up -d litellm
wait_http http://127.0.0.1:18400/health/liveliness 300
key=$LITELLM_MASTER_KEY
if [[ $profile == governed ]]; then
  m() { curl -sf -H "Authorization: Bearer $LITELLM_MASTER_KEY" -H 'Content-Type: application/json' "$@"; }
  m -d '{"team_id":"gwbench-team","max_budget":1000000}' http://127.0.0.1:18400/team/new >/dev/null
  m -d '{"user_id":"gwbench-user","max_budget":1000000}' http://127.0.0.1:18400/user/new >/dev/null
  key=$(m -d '{"user_id":"gwbench-user","team_id":"gwbench-team","max_budget":1000000,"models":["gpt-4o-mini"]}' http://127.0.0.1:18400/key/generate | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
fi
write_key LITELLM_KEY "$key"
cont="gwb-litellm-litellm-1"
[[ $profile == governed ]] && cont="$cont|gwb-litellm-pg-1|gwb-litellm-redis-1"
write_target litellm "name=litellm-$profile,url=http://127.0.0.1:18400/v1/chat/completions,model=gpt-4o-mini,key-env=LITELLM_KEY,container=$cont"
echo "litellm up ($profile)"
