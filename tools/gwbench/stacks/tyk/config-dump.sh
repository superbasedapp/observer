#!/usr/bin/env bash
# config-dump.sh: Tyk's loaded API definition (from its gateway API) and the
# gateway config file (secret redacted).
source "$(dirname "$0")/../lib.sh"
for c in gwb-tyk-tyk-1 gwb-tyk-redis-1; do docker inspect "$c" --format '{{.Name}} {{.Config.Image}}'; container_cpus "$c"; done
curl -s http://127.0.0.1:18070/hello; echo
curl -s -H "x-tyk-authorization: $(cat "$GWB_STATE/tyk/secret")" http://127.0.0.1:18070/tyk/apis/mock | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps({k:d.get(k) for k in ("api_id","use_keyless","disable_rate_limit","disable_quota","do_not_track","proxy","enable_detailed_recording")}))'
sed 's/"secret":"[^"]*"/"secret":"REDACTED"/' "$GWB_STATE/tyk/tyk.conf"
