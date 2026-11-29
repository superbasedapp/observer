#!/usr/bin/env bash
# up.sh [bare]: Kong OSS + key-auth + ai-proxy. Writes $GWB_STATE/kong.target.
source "$(dirname "$0")/../lib.sh"
st="$GWB_STATE/kong"; mkdir -p "$st"
key="gwbench-kong-$(openssl rand -hex 12)"
cat > "$st/kong.yml" <<YAML
_format_version: "3.0"
services:
  - name: mock
    url: ${GWB_MOCK_URL}
    routes:
      - name: chat
        paths: ["/v1/chat/completions"]
        strip_path: false
        plugins:
          - name: key-auth
            config: {key_names: ["apikey"], hide_credentials: true}
          - name: ai-proxy
            config:
              route_type: llm/v1/chat
              auth: {header_name: Authorization, header_value: "Bearer gwbench-mock-placeholder"}
              model:
                provider: openai
                name: gpt-4o-mini
                options:
                  upstream_url: ${GWB_MOCK_URL}/v1/chat/completions
consumers:
  - username: gwbench
    keyauth_credentials:
      - key: ${key}
YAML
chmod 644 "$st/kong.yml"
export KONG_WORKERS=${KONG_WORKERS:-$GWB_SUT_CPUS}
docker compose -f "$(cd "$(dirname "$0")" && pwd)/compose.yaml" up -d
wait_http http://127.0.0.1:18001/status 120
write_key KONG_KEY "$key"
write_target kong "name=kong-bare,url=http://127.0.0.1:18000/v1/chat/completions,model=gpt-4o-mini,key-env=KONG_KEY,key-header=apikey,container=gwb-kong-kong-1"
echo "kong up (bare)"
