#!/usr/bin/env bash
source "$(dirname "$0")/../lib.sh"
docker compose -f "$(cd "$(dirname "$0")" && pwd)/compose.yaml" down -v --remove-orphans
rm -rf "$GWB_STATE/bifrost"
