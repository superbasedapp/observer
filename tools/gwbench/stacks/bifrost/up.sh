#!/usr/bin/env bash
# up.sh PROFILE: bare | governed. Writes $GWB_STATE/bifrost.target.
source "$(dirname "$0")/../lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
profile=${1:-bare}
st="$GWB_STATE/bifrost"; rm -rf "$st"; mkdir -p "$st/data"; chmod 777 "$st/data"
python3 - "$st/data/config.json" "$profile" "$GWB_MOCK_URL" <<'PY'
import json, sys
path, profile, mock = sys.argv[1:4]
c = {
  "client": {"drop_excess_requests": False, "initial_pool_size": 1000, "enable_logging": False,
             "enable_governance": profile == "governed", "allow_direct_keys": False, "max_request_body_size_mb": 100},
  "framework": {"pricing": {"pricing_url": mock + "/_gwbench/empty.json", "model_parameters_url": mock + "/_gwbench/empty.json", "pricing_sync_interval": 86400}},
  "providers": {"openai": {
      "keys": [{"name": "mock", "value": "gwbench-mock-placeholder", "models": ["gpt-4o-mini"], "weight": 1.0}],
      "network_config": {"base_url": mock, "default_request_timeout_in_seconds": 120},
      "concurrency_and_buffer_size": {"concurrency": 2000, "buffer_size": 10000}}},
  "logs_store": {"enabled": False},
  "config_store": {"enabled": False},
}
if profile == "governed":
    c["config_store"] = {"enabled": True, "type": "sqlite", "config": {"path": "/app/data/config.db"}}
    c["client"]["enforce_governance_header"] = True
    c["governance"] = {
      "budgets": [{"id": "gwbench-budget", "max_limit": 1000000, "reset_duration": "1M"}],
      "virtual_keys": [{"id": "gwbench-vk", "name": "gwbench", "value": "sk-bf-gwbench-" + "0"*24, "is_active": True,
                        "budget_id": "gwbench-budget", "provider_configs": [{"provider": "openai", "allowed_models": ["gpt-4o-mini"]}]}],
    }
json.dump(c, open(path, "w"), indent=1)
PY
docker compose -f "$here/compose.yaml" up -d
wait_http http://127.0.0.1:18090/health 120
spec="name=bifrost-$profile,url=http://127.0.0.1:18090/v1/chat/completions,model=openai/gpt-4o-mini,container=gwb-bifrost-bifrost-1"
if [[ $profile == governed ]]; then
  write_key BIFROST_VK "sk-bf-gwbench-000000000000000000000000"
  spec="$spec,key-env=BIFROST_VK,key-header=x-bf-vk"
fi
write_target bifrost "$spec"
echo "bifrost up ($profile)"
