#!/usr/bin/env bash
# up.sh [bare]: Portkey OSS, forward-only. Writes $GWB_STATE/portkey.target.
source "$(dirname "$0")/../lib.sh"
docker compose -f "$(cd "$(dirname "$0")" && pwd)/compose.yaml" up -d
wait_http http://127.0.0.1:18787/ 120
write_key PORTKEY_PROVIDER_KEY "gwbench-mock-placeholder"
write_target portkey "name=portkey-bare,url=http://127.0.0.1:18787/v1/chat/completions,model=gpt-4o-mini,key-env=PORTKEY_PROVIDER_KEY,header=x-portkey-provider:openai,header=x-portkey-custom-host:${GWB_MOCK_URL}/v1,container=gwb-portkey-portkey-1"
echo "portkey up (bare, no auth)"
