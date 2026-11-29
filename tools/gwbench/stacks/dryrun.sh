#!/usr/bin/env bash
# dryrun.sh [STACK PROFILE]...: the stack dry run (W1-BENCH acceptance): for
# every stack, up, a health probe (inside up.sh), ONE request through gwbench
# load, the effective config dump, down. Needs the mock running at
# $GWB_MOCK_URL and gwbench on PATH (or GWBENCH=path). Writes
# $GWB_STATE/dryrun/<stack>.{load,config}.txt and prints one line per stack.
source "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
: "${GWBENCH:=gwbench}"
pairs=("$@")
[[ ${#pairs[@]} -eq 0 ]] && pairs=(superbased nocap litellm bare bifrost bare portkey bare kong bare tyk bare)
out="$GWB_STATE/dryrun"; mkdir -p "$out"
for ((i = 0; i < ${#pairs[@]}; i += 2)); do
  s=${pairs[i]} p=${pairs[i+1]}
  : > "$GWB_STATE/keys.env"
  if ! "$here/$s/up.sh" "$p" > "$out/$s.up.txt" 2>&1; then echo "$s: UP FAILED (see $out/$s.up.txt)"; "$here/$s/down.sh" >/dev/null 2>&1 || true; continue; fi
  source "$GWB_STATE/keys.env"
  "$GWBENCH" load -out "$out/load-$s" -cell DRY -prompt 200 -rates 1 -warmup 0s -duration 1s -repeats 1 -raw=false -target "$(cat "$GWB_STATE/$s.target")" > "$out/$s.load.txt" 2>&1 || true
  "$here/$s/config-dump.sh" > "$out/$s.config.txt" 2>&1 || true
  "$here/$s/down.sh" >/dev/null 2>&1 || true
  echo "$s ($p): $(tail -1 "$out/$s.load.txt")"
done
