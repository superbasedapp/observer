#!/usr/bin/env bash
# config-dump.sh: effective Kong config from its admin API (version, worker
# count, the loaded plugins with their effective settings, keys redacted).
source "$(dirname "$0")/../lib.sh"
c=gwb-kong-kong-1
docker inspect "$c" --format '{{.Name}} {{.Config.Image}}'; container_cpus "$c"
curl -s http://127.0.0.1:18001/ | python3 -c 'import json,sys; d=json.load(sys.stdin); print("version", d["version"], "workers", d["configuration"].get("nginx_worker_processes"), "database", d["configuration"].get("database"), "proxy_access_log", d["configuration"].get("proxy_access_log"))'
curl -s http://127.0.0.1:18001/plugins | python3 -c '
import json,sys
for p in json.load(sys.stdin)["data"]:
    c=p["config"]
    if "auth" in c and isinstance(c["auth"],dict): c["auth"]["header_value"]="REDACTED"
    print(p["name"], json.dumps(c, sort_keys=True)[:900])'
