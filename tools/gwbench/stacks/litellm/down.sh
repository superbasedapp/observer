#!/usr/bin/env bash
source "$(dirname "$0")/../lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
LITELLM_MASTER_KEY=x docker compose -f "$here/compose.yaml" --profile governed down -v --remove-orphans
rm -rf "$GWB_STATE/litellm"
