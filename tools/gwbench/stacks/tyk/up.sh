#!/usr/bin/env bash
# up.sh [bare]: Tyk OSS. Writes $GWB_STATE/tyk.target.
source "$(dirname "$0")/../lib.sh"
st="$GWB_STATE/tyk"; rm -rf "$st"; mkdir -p "$st/apps"
secret=$(openssl rand -hex 16)
printf '%s' "$secret" > "$st/secret"; chmod 600 "$st/secret"
cat > "$st/tyk.conf" <<JSON
{"listen_address":"127.0.0.1","listen_port":18070,"secret":"$secret","template_path":"/opt/tyk-gateway/templates",
 "use_db_app_configs":false,"app_path":"/opt/tyk-gateway/apps","enable_analytics":false,"hash_keys":true,
 "storage":{"type":"redis","host":"127.0.0.1","port":16381},
 "policies":{"policy_source":"file","policy_record_name":"/opt/tyk-gateway/policies/policies.json"},
 "enable_jsvm":false,"proxy_default_timeout":120,"max_idle_connections_per_host":2048}
JSON
cat > "$st/apps/mock.json" <<JSON
{"name":"mock","api_id":"mock","org_id":"gwbench","use_keyless":false,"active":true,
 "auth":{"auth_header_name":"Authorization"},
 "disable_rate_limit":true,"disable_quota":true,"do_not_track":true,
 "definition":{"location":"header","key":"x-api-version"},
 "version_data":{"not_versioned":true,"versions":{"Default":{"name":"Default","use_extended_paths":true}}},
 "proxy":{"listen_path":"/v1/","target_url":"${GWB_MOCK_URL}/v1/","strip_listen_path":true}}
JSON
chmod -R a+r "$st"
docker compose -f "$(cd "$(dirname "$0")" && pwd)/compose.yaml" up -d
wait_http http://127.0.0.1:18070/hello 120
key=$(curl -sf -H "x-tyk-authorization: $secret" -H 'Content-Type: application/json' -d '{"allowance":1000000,"rate":1000000,"per":1,"expires":0,"quota_max":-1,"org_id":"gwbench","access_rights":{"mock":{"api_id":"mock","api_name":"mock","versions":["Default"]}}}' http://127.0.0.1:18070/tyk/keys/create | python3 -c 'import json,sys; print(json.load(sys.stdin)["key"])')
write_key TYK_KEY "$key"
write_target tyk "name=tyk-bare,url=http://127.0.0.1:18070/v1/chat/completions,model=gpt-4o-mini,key-env=TYK_KEY,container=gwb-tyk-tyk-1|gwb-tyk-redis-1"
echo "tyk up (bare)"
