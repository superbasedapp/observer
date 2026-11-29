#!/usr/bin/env bash
# h2h.sh OUT [stack profile]...: the interleaved head-to-head (benchmark plan
# A1, relative only). Brings every listed stack up AT ONCE (so each repeat
# interleaves direct, A, B, ... back to back), then runs gwbench load for
# each mode and rate with the driver pinned to the non-SUT cores. Defaults
# are the W1 cloud-session cell: 1k-token prompt, non-streaming and
# streaming, three rates, 5 repeats of 10 s warm-up + 20 s run (shorter than
# section 6.1's 60 s + 5 min, which the report states as a deviation).
#
#   H2H_RATES (50,100,200)  H2H_REPEATS (5)  H2H_WARMUP (10s)  H2H_DURATION (20s)
#   H2H_MODES ("nonstream stream")  H2H_PROMPT (1k)  GWB_DRIVER_CPUSET (0,1)
source "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
: "${GWBENCH:=gwbench}"
out=${1:?output dir}; shift
pairs=("$@")
[[ ${#pairs[@]} -eq 0 ]] && pairs=(superbased nocap litellm bare bifrost bare portkey bare kong bare tyk bare)
: "${H2H_RATES:=50,100,200}" "${H2H_REPEATS:=5}" "${H2H_WARMUP:=10s}" "${H2H_DURATION:=20s}"
: "${H2H_MODES:=nonstream stream}" "${H2H_PROMPT:=1k}" "${GWB_DRIVER_CPUSET:=0,1}"
mkdir -p "$out/config"
: > "$GWB_STATE/keys.env"
targets=(-target "name=direct,url=$GWB_MOCK_URL/v1/chat/completions,model=gpt-4o-mini")
for ((i = 0; i < ${#pairs[@]}; i += 2)); do
  s=${pairs[i]} p=${pairs[i+1]}
  "$here/$s/up.sh" "$p" > "$out/config/$s.up.txt" 2>&1
  targets+=(-target "$(cat "$GWB_STATE/$s.target")")
done
source "$GWB_STATE/keys.env"
sleep 5
for ((i = 0; i < ${#pairs[@]}; i += 2)); do
  "$here/${pairs[i]}/config-dump.sh" > "$out/config/${pairs[i]}.config.txt" 2>&1 || true
done
for m in $H2H_MODES; do
  stream=false; [[ $m == stream ]] && stream=true
  taskset -c "$GWB_DRIVER_CPUSET" "$GWBENCH" load -out "$out/load" -cell A1 -label "${H2H_LABEL:-}" -prompt "$H2H_PROMPT" -stream=$stream \
    -rates "$H2H_RATES" -repeats "$H2H_REPEATS" -warmup "$H2H_WARMUP" -duration "$H2H_DURATION" "${targets[@]}"
done
