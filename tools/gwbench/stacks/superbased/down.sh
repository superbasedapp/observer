#!/usr/bin/env bash
# down.sh: stop the stack and drop its state (databases, keys).
source "$(dirname "$0")/../lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
SB_BIN=${SB_BIN:-$GWB_STATE/sbbin} docker compose -f "$here/compose.yaml" --profile two-handlers down -v --remove-orphans
rm -rf "$GWB_STATE/superbased"
