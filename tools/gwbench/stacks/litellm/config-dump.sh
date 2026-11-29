#!/usr/bin/env bash
# config-dump.sh: effective LiteLLM runtime config. /health/readiness reports
# the version, the DB and the cache the running proxy actually uses; the
# config file is printed with the master key reference only.
source "$(dirname "$0")/../lib.sh"
for c in gwb-litellm-litellm-1 gwb-litellm-pg-1 gwb-litellm-redis-1; do
  docker inspect "$c" --format '{{.Name}} {{.Config.Image}} {{.Args}}' 2>/dev/null || continue
  container_cpus "$c"
  docker inspect "$c" --format '{{range .Config.Env}}{{println .}}{{end}}' | grep -E '^(LITELLM_RUST_FIRST|LITELLM_RELEASE_TAG|STORE_MODEL_IN_DB|LITELLM_LOCAL_MODEL_COST_MAP)=' || true
done
echo "## /health/readiness"; curl -s http://127.0.0.1:18400/health/readiness; echo
echo "## config.yaml"; sed 's/sk-[A-Za-z0-9-]*/sk-REDACTED/g' "$GWB_STATE/litellm/config.yaml"
docker exec gwb-litellm-pg-1 psql -U postgres -h 127.0.0.1 -p 55433 -Atc "select name||'='||setting from pg_settings where name in ('fsync','synchronous_commit')" 2>/dev/null || true
