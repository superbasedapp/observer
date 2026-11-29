#!/usr/bin/env bash
# config-dump.sh: the effective runtime configuration of the running stack,
# from the running processes and the admin API (never the config file alone,
# rule 4). Prints no secret: upstream credentials are sealed and the admin
# API never returns them; key plaintexts are not listed.
source "$(dirname "$0")/../lib.sh"
st="$GWB_STATE/superbased"
B=http://127.0.0.1:18443
jar="$st/jar"
get() { curl -sf -b "$jar" -H "Origin: $B" "$B$1"; }
echo "## build"; cat "${SB_BIN:-$GWB_STATE/sbbin}/build.json"
echo "## images"; for c in gwb-superbased-pg-1 gwb-superbased-api-1 gwb-superbased-gw1-1 gwb-superbased-gw2-1; do
  docker inspect "$c" --format '{{.Name}} {{.Config.Image}} {{.Args}}' 2>/dev/null || continue; container_cpus "$c"; done
echo "## postgres durability"; docker exec gwb-superbased-pg-1 psql -U postgres -h 127.0.0.1 -p 55432 -Atc "select name||'='||setting from pg_settings where name in ('fsync','synchronous_commit','full_page_writes','wal_level','max_connections','server_version')"
echo "## gateway process config ([aigateway] of the gateway's config.toml)"; sed -n '/^\[aigateway\]/,$p' "$st/config-gw1.toml"
echo "## gateway settings (admin API)"; get /api/org/ai-gateway/settings; echo
echo "## upstreams (admin API)"; get /api/org/ai-gateway/upstreams | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps([{k:u[k] for k in ("name","kind","base_url","allow_private_network","enabled","has_secret")} for u in d["upstreams"]]))'
echo "## model policy"; get /api/org/ai-gateway/model-policy; echo
echo "## rate card version"; get /api/org/ai-gateway/rate-card | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["rate_card"].get("version"), "stored=", d.get("stored"))'
echo "## budgets projected to the gateway"; get /api/org/ai-gateway/budgets | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps([{k:b.get(k) for k in ("level","window","cap_tokens","cap_usd","enforcement")} for b in d["budgets"]]))'
echo "## keys"; get /api/org/ai-gateway/keys | python3 -c 'import json,sys; d=json.load(sys.stdin); print(len(d["keys"]), "keys")'
