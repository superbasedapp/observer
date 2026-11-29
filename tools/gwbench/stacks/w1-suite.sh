#!/usr/bin/env bash
# w1-suite.sh OUT [step...]: the W1 cloud-session cells for our gateway, after
# the head-to-head (h2h.sh). Steps (default: all, in this order):
#
#   b1        governed: three intersecting token caps, strict, fsync on
#   f1        overshoot: 100 concurrent at 95% of a cap, 1 handler, 10 repeats
#   f1two     the same with 2 gateway handlers on one PostgreSQL
#   f4        PostgreSQL stopped mid-run, on_store_error = closed, then open
#   guard     streaming leak test against the org egress-marker scan
#   keys      1 key vs 100 keys (the single-org gateway's stand-in for 100 orgs)
#   tls       TLS terminated at the gateway (the "TLS on" cell)
#   shape1    Kong's published shape: 1 vCPU, Kong bare vs our nocap
#   conform   one cell at the full section 6.1 method (60 s + 5 x 5 min)
#
# Every step brings up exactly the stacks it needs and tears them down after.
source "$(dirname "$0")/lib.sh"
here=$(cd "$(dirname "$0")" && pwd)
: "${GWBENCH:=gwbench}" "${GWB_DRIVER_CPUSET:=0,1}"
out=${1:?output dir}; shift
steps=("$@")
[[ ${#steps[@]} -eq 0 ]] && steps=(b1 f1 f1two f4 guard keys tls shape1 conform)
mkdir -p "$out/config" "$out/load" "$out/results"
direct="name=direct,url=$GWB_MOCK_URL/v1/chat/completions,model=gpt-4o-mini"
drv() { taskset -c "$GWB_DRIVER_CPUSET" "$GWBENCH" "$@"; }
sb() { "$here/superbased/$1" "${@:2}"; }
sbapi() { # METHOD PATH [BODY]: the admin API with the stack's dev-auth session
  local B=http://127.0.0.1:18443
  curl -sf -b "$GWB_STATE/superbased/jar" -H "Origin: $B" -H 'Content-Type: application/json' -X "$1" ${3:+-d "$3"} "$B$2"
}
fresh() { : > "$GWB_STATE/keys.env"; }
f1note="strict reservation (worst case reserved before forwarding), PostgreSQL 16 fsync=on synchronous_commit=on, ONE ledger (per ledger, T9 scope until W2-LEDGER)"

for step in "${steps[@]}"; do
  echo "=== $step $(date -u +%H:%M:%S)"
  case $step in
  b1)
    fresh; sb down.sh >/dev/null 2>&1 || true
    sb up.sh governed > "$out/config/b1.up.txt" 2>&1; source "$GWB_STATE/keys.env"
    sb config-dump.sh > "$out/config/superbased-governed.config.txt" 2>&1 || true
    drv load -out "$out/load" -cell B1 -label "governed: 3 token caps, strict, fsync on" -prompt 1k -rates 50,100 \
      -repeats 5 -warmup 10s -duration 20s -target "$direct" -target "$(cat "$GWB_STATE/superbased.target")"
    sb down.sh >/dev/null 2>&1 ;;
  f1|f1two)
    fresh; sb down.sh >/dev/null 2>&1 || true
    handlers=""; name=F1-1handler; t2=()
    if [[ $step == f1two ]]; then handlers=two-handlers; name=F1-2handlers; fi
    sb up.sh nocap $handlers > "$out/config/$step.up.txt" 2>&1
    t1="name=superbased-gw1,url=http://127.0.0.1:18840/v1/chat/completions,model=gpt-4o-mini"
    [[ -n $handlers ]] && t2=(-target "name=superbased-gw2,url=http://127.0.0.1:18841/v1/chat/completions,model=gpt-4o-mini")
    # 200-token prompt + 10-token id + 256 output = 466 tokens per call; a cap
    # of 100 calls, prefilled to 95.
    drv budget -name "$name" -out "$out/results" -target "$t1" "${t2[@]}" -mock "$GWB_MOCK_URL" \
      -setup-cmd "$here/superbased/budget-setup.sh 46600" -ledger-cmd "$here/superbased/ledger.sh" \
      -concurrency 100 -prefill-pct 95 -repeats 10 -prompt 200 -settle 3s -note "$f1note"
    sb down.sh >/dev/null 2>&1 ;;
  f4)
    for mode in closed open; do
      fresh; sb down.sh >/dev/null 2>&1 || true
      sb up.sh nocap > "$out/config/f4-$mode.up.txt" 2>&1; source "$GWB_STATE/keys.env"
      sbapi PUT /api/org/ai-gateway/settings '{"on_store_error":"'$mode'","admission":"off","egress_markers":[]}' >/dev/null
      sleep 20 # the gateway caches gw_org_settings for 15 s (DefaultConfigSourceTTL)
      drv chaos run -name "F4-$mode" -out "$out/results" -target "$(cat "$GWB_STATE/superbased.target")" -rate 50 -prompt 200 \
        -warmup 10s -duration 60s -fault-at 15s -recover-at 35s \
        -fault-cmd "docker stop -t 0 gwb-superbased-pg-1" -recover-cmd "docker start gwb-superbased-pg-1" \
        -note "PostgreSQL stopped for 20 s, on_store_error=$mode"
      sb down.sh >/dev/null 2>&1
    done ;;
  guard)
    fresh; sb down.sh >/dev/null 2>&1 || true
    sb up.sh nocap > "$out/config/guard.up.txt" 2>&1; source "$GWB_STATE/keys.env"
    sbapi PUT /api/org/ai-gateway/settings '{"on_store_error":"closed","admission":"off","egress_markers":["GWBENCH-CANARY-7731"]}' >/dev/null
    sleep 20
    drv guard leak -name C2-org-egress-markers -out "$out/results" -target "$(cat "$GWB_STATE/superbased.target")" \
      -mock "$GWB_MOCK_URL" -marker GWBENCH-CANARY-7731 -splits 1,2,4,8 -trials 5 \
      -note "org egress_markers=[GWBENCH-CANARY-7731] (the gateway's marker scan at the base commit)"
    drv guard leak -name C2-direct -out "$out/results" -target "$direct" -mock "$GWB_MOCK_URL" -marker GWBENCH-CANARY-7731 \
      -splits 1,4 -trials 2 -note "direct to the mock, no guard (control)"
    sb down.sh >/dev/null 2>&1 ;;
  keys)
    fresh; sb down.sh >/dev/null 2>&1 || true
    SB_KEYS=100 sb up.sh nocap > "$out/config/keys.up.txt" 2>&1; source "$GWB_STATE/keys.env"
    many="name=superbased-nocap-100keys,url=http://127.0.0.1:18840/v1/chat/completions,model=gpt-4o-mini,keys-file=$GWB_STATE/superbased.keys,container=gwb-superbased-gw1-1|gwb-superbased-pg-1"
    drv load -out "$out/load" -cell A1keys -label "1 key vs 100 keys, one org" -prompt 1k -rates 100 -repeats 5 -warmup 10s -duration 20s \
      -target "$direct" -target "$(cat "$GWB_STATE/superbased.target")" -target "$many"
    sb down.sh >/dev/null 2>&1 ;;
  tls)
    fresh; sb down.sh >/dev/null 2>&1 || true
    SB_TLS=1 sb up.sh nocap > "$out/config/tls.up.txt" 2>&1; source "$GWB_STATE/keys.env"
    drv load -out "$out/load" -cell A1tls -label "TLS terminated at the gateway" -prompt 1k -rates 100 -repeats 5 -warmup 10s -duration 20s \
      -target "$direct" -target "$(cat "$GWB_STATE/superbased.target")"
    sb down.sh >/dev/null 2>&1 ;;
  shape1)
    fresh; sb down.sh >/dev/null 2>&1 || true; "$here/kong/down.sh" >/dev/null 2>&1 || true
    export GWB_SUT_CPUS=1 GWB_SUT_CPUSET=3
    sb up.sh nocap > "$out/config/shape1-sb.up.txt" 2>&1
    "$here/kong/up.sh" bare > "$out/config/shape1-kong.up.txt" 2>&1
    source "$GWB_STATE/keys.env"
    "$here/kong/config-dump.sh" > "$out/config/kong-1vcpu.config.txt" 2>&1 || true
    sb config-dump.sh > "$out/config/superbased-1vcpu.config.txt" 2>&1 || true
    drv load -out "$out/load" -cell A2-1vcpu -label "1 vCPU (Kong's published shape)" -prompt 1k -rates 100,200,400 -repeats 5 -warmup 5s -duration 15s \
      -target "$direct" -target "$(cat "$GWB_STATE/kong.target")" -target "$(cat "$GWB_STATE/superbased.target")"
    "$here/kong/down.sh" >/dev/null 2>&1; sb down.sh >/dev/null 2>&1
    export GWB_SUT_CPUS=2 GWB_SUT_CPUSET=2,3 ;;
  conform)
    fresh; sb down.sh >/dev/null 2>&1 || true
    sb up.sh nocap > "$out/config/conform.up.txt" 2>&1; source "$GWB_STATE/keys.env"
    drv load -out "$out/load" -cell A1conform -label "nocap (no-cap governed), full method" -prompt 1k -rates 100 -repeats 5 -warmup 60s -duration 5m \
      -target "$direct" -target "$(cat "$GWB_STATE/superbased.target")"
    sb down.sh >/dev/null 2>&1 ;;
  *) echo "unknown step $step" >&2; exit 2 ;;
  esac
done
echo "=== done $(date -u +%H:%M:%S)"
