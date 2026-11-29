#!/usr/bin/env bash
# up.sh PROFILE [two-handlers]: start the superbased stack and provision it
# over the admin HTTP API (dev-auth on loopback).
#
#   nocap     a key with no caps; admission off; no egress markers; no model
#             policy document (the default allows every model); the gateway's
#             concurrency limits raised above any offered load. NOT "bare":
#             every request still inserts a durable reservation row.
#   governed  as nocap plus three intersecting token caps on the key's member
#             (org monthly, member monthly, member daily), set far above the
#             run's spend so nothing is refused: the cost of reserving
#             against three scopes, settling and auditing, not of refusing.
#
# SB_TLS=1 terminates TLS at the gateway (a throwaway self-signed
# certificate in GWB_STATE): the "TLS on" cell. SB_KEYS=N mints N keys for
# the same member into $GWB_STATE/superbased.keys (the many-keys cell).
#
# Writes $GWB_STATE/superbased.target and appends SB_KEY to keys.env.
source "$(dirname "$0")/../lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
profile=${1:-nocap}
handlers=${2:-}
: "${SB_BIN:=$GWB_STATE/sbbin}"
export SB_BIN
st="$GWB_STATE/superbased"
mkdir -p "$st/state"
cd "$st"
[[ -f bearer.key ]] || openssl genpkey -algorithm ed25519 -out bearer.key 2>/dev/null
[[ -f session.key ]] || head -c 32 /dev/urandom > session.key
[[ -f scim.token ]] || openssl rand -hex 32 > scim.token
chmod 600 bearer.key session.key scim.token
gwconf() { # listen-port server-port
  cat <<TOML
[server]
listen = "127.0.0.1:$2"
external_url = "http://127.0.0.1:18443"
state_dir = "/state/state"
session_key_path = "/state/session.key"
dev_auth = true

[auth]
providers = ["local"]

[scim]
auth_token_path = "/state/scim.token"

[bearer]
signing_key_path = "/state/bearer.key"

[dashboard]
admin_emails = ["admin@example.com"]

[aigateway]
enabled = true
listen = "127.0.0.1:$1"
per_key_concurrency = 8192
global_concurrency = 16384
TOML
}
gwconf 18840 18443 > config.toml
gwconf 18840 18444 > config-gw1.toml
gwconf 18841 18445 > config-gw2.toml
scheme=http
if [[ ${SB_TLS:-0} == 1 ]]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=IP:127.0.0.1,DNS:localhost -keyout tls.key -out tls.crt 2>/dev/null
  chmod 644 tls.key tls.crt
  for f in config-gw1.toml config-gw2.toml; do printf 'tls_cert_path = "/state/tls.crt"\ntls_key_path = "/state/tls.key"\n' >> "$f"; done
  scheme=https
fi
dc() { docker compose -f "$here/compose.yaml" "$@"; }
dc up -d pg
for i in $(seq 60); do docker exec gwb-superbased-pg-1 pg_isready -h 127.0.0.1 -p 55432 -q && break; sleep 1; done
for d in sb_control sb_data; do
  docker exec gwb-superbased-pg-1 psql -U postgres -h 127.0.0.1 -p 55432 -qc "create database $d" 2>/dev/null || true
done
dc run --rm -T api /opt/sb/observer-org migrate --config /state/config.toml >/dev/null
dc run --rm -T api /opt/sb/observer-org users create admin@example.com --kind dashboard --role admin --config /state/config.toml >/dev/null 2>&1 || true
if [[ $handlers == two-handlers ]]; then dc --profile two-handlers up -d api gw1 gw2; else dc up -d api gw1; fi
wait_http http://127.0.0.1:18443/readyz 120
for i in $(seq 240); do curl -sk -o /dev/null "$scheme://127.0.0.1:18840/healthz" && break; sleep 0.5; done
[[ $handlers == two-handlers ]] && wait_http http://127.0.0.1:18841/healthz 120

B=http://127.0.0.1:18443
jar="$st/jar"
rm -f "$jar"
tok=$(curl -s -c "$jar" -b "$jar" $B/auth/dev/login | grep -o 'name="csrf_token" value="[^"]*"' | sed 's/.*value="//;s/"//')
curl -s -o /dev/null -c "$jar" -b "$jar" -H "Origin: $B" --data-urlencode email=admin@example.com --data-urlencode csrf_token="$tok" $B/auth/dev/login
api() { curl -sf -b "$jar" -H "Origin: $B" -H 'Content-Type: application/json' "$@"; }
admin_id=$(api $B/api/org/members | python3 -c 'import json,sys; print([m["user_id"] for m in json.load(sys.stdin)["members"] if m["email"]=="admin@example.com"][0])')
if ! api $B/api/org/ai-gateway/upstreams | grep -q gwbench-mock; then
  api -d '{"name":"gwbench-mock","kind":"local","base_url":"'"$GWB_MOCK_URL"'","allow_private_network":true,"enabled":true,"secret":"gwbench-mock-placeholder"}' $B/api/org/ai-gateway/upstreams >/dev/null
fi
api -X PUT -d '{"on_store_error":"closed","admission":"off","egress_markers":[]}' $B/api/org/ai-gateway/settings >/dev/null
if [[ $profile == governed ]]; then
  for b in '{"scope":"org","scope_id":"","cap_tokens":100000000000,"enforcement":"hard","period":"calendar_month"}' \
           '{"scope":"member","scope_id":"'"$admin_id"'","cap_tokens":100000000000,"enforcement":"hard","period":"calendar_month"}' \
           '{"scope":"member","scope_id":"'"$admin_id"'","cap_tokens":100000000000,"enforcement":"hard","period":"calendar_day"}'; do
    api -d "$b" $B/api/org/budgets >/dev/null || true
  done
fi
key=$(api -d '{"user_id":"'"$admin_id"'","label":"gwbench-'"$profile"'"}' $B/api/org/ai-gateway/keys | python3 -c 'import json,sys; print(json.load(sys.stdin)["plaintext"])')
write_key SB_KEY "$key"
if [[ -n ${SB_KEYS:-} ]]; then
  umask 077; : > "$GWB_STATE/superbased.keys"
  for i in $(seq "$SB_KEYS"); do
    api -d '{"user_id":"'"$admin_id"'","label":"gwbench-many-'"$i"'"}' $B/api/org/ai-gateway/keys | python3 -c 'import json,sys; print(json.load(sys.stdin)["plaintext"])' >> "$GWB_STATE/superbased.keys"
  done
fi
name="superbased-$profile"; tls=""
[[ $scheme == https ]] && { name="$name-tls"; tls=",insecure=1"; }
write_target superbased "name=$name,url=$scheme://127.0.0.1:18840/v1/chat/completions,model=gpt-4o-mini,key-env=SB_KEY,container=gwb-superbased-gw1-1|gwb-superbased-pg-1$tls"
echo "superbased up ($profile${handlers:+, $handlers}): gateway http://127.0.0.1:18840"
