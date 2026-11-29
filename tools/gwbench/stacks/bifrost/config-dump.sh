#!/usr/bin/env bash
# config-dump.sh: effective Bifrost config: the running container, the
# config.json it loaded, and the plugin status lines it logged at boot.
source "$(dirname "$0")/../lib.sh"
c=gwb-bifrost-bifrost-1
docker inspect "$c" --format '{{.Name}} {{.Config.Image}}'; container_cpus "$c"
echo "## config.json (virtual key value redacted)"; sed 's/sk-bf-[A-Za-z0-9-]*/sk-bf-REDACTED/' "$GWB_STATE/bifrost/data/config.json"
echo "## boot log: plugins, stores, auth"; docker logs "$c" 2>&1 | grep -iE 'plugin status|store|auth middleware|logging|governance|started bifrost' | cut -c1-240
echo "## /api/config (if exposed)"; curl -s http://127.0.0.1:18090/api/config | head -c 2000; echo
