#!/usr/bin/env bash
# test-gate-shard.sh: hermetic test for scripts/ci/gate-shard.sh's carried
# shards (--base) and --plan.
#
# Builds a throwaway bare "origin" and a clone of it under a mktemp dir,
# with a stub `go` first on PATH standing in for `go run ./tools/testrunner`
# (it logs its arguments, prints a listing for --list-units, and otherwise
# writes a ledger row of HEAD into --home and prints GATE PASS). No network,
# no Go, a private HOME and git config; nothing outside the temp dir is
# touched.
#
# Cases: a carried shard hands the runner --rerun-failed-from <B> and one
# --base-ledger per testrunner report of B (a host report is skipped), and
# its report.json, summary.md and commit message name the base; a full
# shard is unchanged (--full, no base key); --base refuses a base with no
# report branch, a carried base report, a base report of another omit
# scope or another commit, a base that is not an ancestor, the commit
# itself, a short sha, and --host-only --base with --only; a legacy rerun report of the base
# (no report.json, the layout before this script) is a base ledger, a
# legacy host rerun is skipped, and any other report without report.json is
# refused; --plan lists the selection (carried
# or full), prints its weight and pushes nothing, and refuses an <i>/<n>;
# with --base, --plan and --host-only take each host check's run or carry
# verdict (gatedriver host-carry, stubbed) and a carry with no green base
# row runs.
#
# Usage: scripts/ci/test-gate-shard.sh
#        GATE_SHARD_SCRIPT=/path/to/gate-shard.sh scripts/ci/test-gate-shard.sh
# Needs bash, git, jq and gzip. Exit 0 = all cases pass.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${GATE_SHARD_SCRIPT:-${REPO_ROOT}/scripts/ci/gate-shard.sh}"

for tool in git jq gzip awk; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "SKIP: $tool is not installed"
    exit 0
  }
done

T="$(mktemp -d "${TMPDIR:-/tmp}/gate-shard-test.XXXXXX")"
[[ -n "$T" && -d "$T" ]] || {
  echo "FAIL: mktemp"
  exit 1
}
trap 'rm -rf "$T"' EXIT

pass=0 fail=0
ok() {
  pass=$((pass + 1))
  echo "ok   $*"
}
bad() {
  fail=$((fail + 1))
  echo "FAIL $*"
}

unset GIT_DIR GIT_WORK_TREE GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL
export HOME="$T/home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$T/home/.gitconfig" TMPDIR="$T/tmp"
mkdir -p "$HOME" "$TMPDIR"
cd "$T" || exit 1
git config --global user.name "gate test"
git config --global user.email "gate-test@example.invalid"
git config --global init.defaultBranch main
git config --global advice.detachedHead false
git config --global protocol.file.allow always

# ---------------------------------------------------------------- stub go

mkdir -p "$T/bin" "$T/log"
export STUB_LOG="$T/log"
cat >"$T/bin/go" <<'STUB'
#!/usr/bin/env bash
# stub go: `go version`, and `go run ./tools/testrunner gate ...`.
set -euo pipefail
if [ "${1:-}" = version ]; then echo "go version stub"; exit 0; fi
if [ "$1 $2 $3" = "run ./tools/gatedriver host-carry" ]; then
  # The carry rule's verdicts: $STUB_LOG/host-carry.out, the changed paths
  # logged so a case can check the diff it was given.
  shift 3
  echo "$*" >>"$STUB_LOG/host-carry.log"
  prev=""
  for a in "$@"; do
    [ "$prev" = --changed-paths ] && cp "$a" "$STUB_LOG/changed-paths.seen"
    prev=$a
  done
  cat "$STUB_LOG/host-carry.out"
  exit 0
fi
[ "$1 $2 $3" = "run ./tools/testrunner gate" ] || { echo "stub go: unexpected $*" >&2; exit 2; }
shift 3
echo "$*" >>"$STUB_LOG/go.log"
home="" list=0 prev="" carried=0
for a in "$@"; do
  case $prev in
    --home) home=$a ;;
    --base-ledger) [ -s "$a" ] || { echo "stub go: empty ledger $a" >&2; exit 2; } ;;
    --list-skipped) printf '# skipped\tunit\treason\nskipped\tm/z\tgreen at y; not reached\n' >"$a" ;;
  esac
  [ "$a" = --list-units ] && list=1
  [ "$a" = --rerun-failed-from ] && carried=1
  prev=$a
done
if [ "$carried" = 1 ] && [ -n "${STUB_REFUSE_CARRY:-}" ]; then
  echo "testrunner: a carried gate of x from y is refused: 400 changed files, more than 300" >&2
  exit 1
fi
if [ "$list" = 1 ]; then
  echo "08:00:00 gate --list-units: 3 unit(s), 12 unit-minutes by weight, longest m/a (6.0 min); about 1 shard(s) at 90 unit-minutes each (gate --shard i/1)" >&2
  echo "08:00:00 gate --list-units: commit x, carried from y: 3 of 9 unit(s) run, shard 1/1: 3 unit(s)" >&2
  printf 'm/a\nm/b\nvet:no_obs\n'
  exit 0
fi
# The run's switch state, as the testrunner logs it (units.ModesLinePrefix).
echo "08:00:00 testrunner: gate modes: ${STUB_MODES:-race=module omit_vet=goflags build_path=auto db_clone=auto}" >&2
printf '# unit\tcommit\tresult\tduration_s\tprovider\ttime\trun\tcmd\nm/a\t%s\tpass\t1.0\tlocal\t2026-11-24T08:00:00Z\ttr-20261124-080000-abcdef\tgate\n' \
  "$(git rev-parse HEAD)" >"$home/ledger.tsv"
echo "GATE PASS"
STUB
chmod +x "$T/bin/go"
export PATH="$T/bin:$PATH"

# ---------------------------------------------------------------- fixture

ORIGIN="$T/origin.git"
git init -q --bare "$ORIGIN"
SEED="$T/seed"
git init -q "$SEED"
echo zero >"$SEED/README"
# A stand-in host-check runner: one pass row of HEAD per --only check.
mkdir -p "$SEED/scripts/ci"
printf '# name\tneeds\tweight_s\treads\tcommand\nhost:helm\t-\t1\tcharts/\ttrue\n' >"$SEED/scripts/ci/gate-host-checks.tsv"
cat >"$SEED/scripts/ci/gate-host-checks.sh" <<'HC'
#!/usr/bin/env bash
set -euo pipefail
echo "$*" >>"$STUB_LOG/host-checks.log"
ledger="" only="" run_id=""
while [ $# -gt 0 ]; do
  case $1 in
    --ledger) ledger=$2; shift 2 ;;
    --only) only=$2; shift 2 ;;
    --run-id) run_id=$2; shift 2 ;;
    *) shift ;;
  esac
done
IFS=',' read -r -a cs <<<"$only"
for c in "${cs[@]}"; do
  printf '%s\t%s\tpass\t1.0\thost:cloud\t2026-11-24T08:00:00Z\t%s\thost\n' "$c" "$(git rev-parse HEAD)" "$run_id" >>"$ledger"
done
echo "GATE PASS"
HC
git -C "$SEED" add -A
git -C "$SEED" commit -qm root
A=$(git -C "$SEED" rev-parse HEAD)
echo one >>"$SEED/README"
git -C "$SEED" commit -qam base
B=$(git -C "$SEED" rev-parse HEAD)
echo two >>"$SEED/README"
git -C "$SEED" commit -qam head
H=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" checkout -q -b side "$B"
echo side >"$SEED/side"
git -C "$SEED" add -A
git -C "$SEED" commit -qm side
SIDE=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" push -q "$ORIGIN" main side
CLONE="$T/clone"
git clone -q "$ORIGIN" "$CLONE"

# push_report <sha> <name> <shard> <omit scope> [jq filter]: a report branch.
push_report() {
  local d="$T/rep-$1-$2"
  rm -rf "$d"
  git init -q "$d"
  mkdir -p "$d/gate-results/$2"
  jq -n --arg sha "$1" --arg shard "$3" --arg omit "$4" '{version: 1, purpose: "sbo-gate-shard-report-v1", sha: $sha,
    shard: $shard, scope: "gate", omit_scope: $omit, host_class: "cloud", verdict: "GATE PASS", runs: ["tr-1"], units: 1,
    host_checks: [], started_at: "2026-11-24T06:00:00Z", finished_at: "2026-11-24T07:00:00Z"}' | jq "${5:-.}" >"$d/gate-results/$2/report.json"
  printf 'm/a\t%s\tpass\t1.0\tlocal\t2026-11-24T06:30:00Z\ttr-1\tgate\n' "$1" >"$d/gate-results/$2/ledger.tsv"
  git -C "$d" add -A
  git -C "$d" commit -qm "report $2"
  git -C "$d" push -q -f "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${1:0:10}/$2"
}
drop_report() { git -C "$ORIGIN" update-ref -d "refs/heads/claude/gate-results/${1:0:10}/$2"; }

# push_legacy <sha> <name> <ledger rows> [extra dir]: a report branch in the
# layout before gate-shard.sh: gate-results/<name>/ledger.tsv with
# summary.md and env.txt beside it and no report.json (v1.48.0's
# rerun-host-wsl and rerun-shard-1-of-8). <ledger rows> is printf's format,
# %s the sha. An extra dir adds a second directory under gate-results/.
push_legacy() {
  local d="$T/leg-$1-$2"
  rm -rf "$d"
  git init -q "$d"
  mkdir -p "$d/gate-results/$2"
  printf '# unit\tcommit\tresult\tduration_s\tprovider\ttime\trun\tcmd\n' >"$d/gate-results/$2/ledger.tsv"
  # shellcheck disable=SC2059 # the rows are the caller's printf format
  printf "$3" "$1" "$1" >>"$d/gate-results/$2/ledger.tsv"
  echo "summary" >"$d/gate-results/$2/summary.md"
  echo "Linux" >"$d/gate-results/$2/env.txt"
  if [ -n "${4:-}" ]; then
    mkdir -p "$d/gate-results/$4"
    echo x >"$d/gate-results/$4/ledger.tsv"
  fi
  git -C "$d" add -A
  git -C "$d" commit -qm "gate results $2 for $1"
  git -C "$d" push -q -f "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${1:0:10}/$2"
}

rc=0
run() { # run <sha> <args...>: gate-shard.sh in the clone at <sha>; out/err/rc
  local sha=$1
  shift
  git -C "$CLONE" checkout -q --detach "$sha" 2>/dev/null || git -C "$CLONE" fetch -q origin side main
  git -C "$CLONE" checkout -q --detach "$sha"
  : >"$T/log/go.log"
  (cd "$CLONE" && bash "$SCRIPT" "$@") >"$T/out" 2>"$T/err"
  rc=$?
}
has() { grep -qF -- "$1" "$T/out" "$T/err"; }
show_io() {
  echo "  rc=$rc"
  sed 's/^/  out: /' "$T/out" | tail -20
  sed 's/^/  err: /' "$T/err" | tail -20
}
kept() { sed -n 's/^gate-shard: results kept in //p' "$T/out"; }
clean_refs() { [ -z "$(git -C "$CLONE" for-each-ref refs/gate-shard-tmp)" ]; }

# ---------------------------------------------------------------- cases

push_report "$B" shard-1-of-2 1/2 distro
push_report "$B" shard-2-of-2 2/2 distro
push_report "$B" host-wsl host all '.scope = "release"'

# 1. A carried shard.
run "$H" --base "$B" --omit-scope distro --no-push 1/2
out=$(kept)
if [ $rc -eq 0 ] && [ -n "$out" ] && has "would push it to origin refs/heads/claude/gate-results/${H:0:10}/shard-1-of-2" && clean_refs; then
  ok "a carried shard runs, builds its report and pushes nothing with --no-push"
else
  bad "carried shard"
  show_io
fi
args=$(cat "$T/log/go.log")
if [[ $args == "--home "*" --rerun-failed-from $B --base-ledger "*"/base/shard-1-of-2.tsv --base-ledger "*"/base/shard-2-of-2.tsv --omit-scope distro --shard 1/2 --providers local" ]] &&
  [[ $args != *host-wsl* ]]; then
  ok "the runner gets --rerun-failed-from <base> and one --base-ledger per testrunner report of the base (not the host report)"
else
  bad "the runner call: $args"
fi
if [ -n "$out" ] && [ "$(jq -r '.base + " " + .sha + " " + .shard' "$out/report.json")" = "$B $H 1/2" ] &&
  grep -qF "| base | \`$B\`" "$out/summary.md" && grep -qF -- "--rerun-failed-from $B --base-ledger <the base's 2 report ledgers>" "$out/env.txt"; then
  ok "report.json, summary.md and env.txt name the base"
else
  bad "the carried report"
  jq -c . "$out/report.json" 2>&1 | sed 's/^/  /'
fi

# 2. A full shard is unchanged.
run "$H" --omit-scope distro --no-push 2/2
out=$(kept)
if [ $rc -eq 0 ] && [[ $(cat "$T/log/go.log") == "--home "*" --full --omit-scope distro --shard 2/2 --providers local" ]] &&
  [ "$(jq -r 'has("base")' "$out/report.json")" = false ]; then
  ok "a full shard runs --full and its report.json has no base"
else
  bad "full shard"
  show_io
fi
# B3 (v1.49.0 round 3): the testrunner's modes line lands in report.json
# and summary.md.
if [ -n "$out" ] && [ "$(jq -r '.modes' "$out/report.json")" = "race=module omit_vet=goflags build_path=auto db_clone=auto" ] &&
  grep -qF "| modes | race=module omit_vet=goflags build_path=auto db_clone=auto |" "$out/summary.md"; then
  ok "a shard's report.json and summary.md record the testrunner's modes"
else
  bad "the shard's modes"
  jq -c . "$out/report.json" 2>&1 | sed 's/^/  /'
fi
STUB_MODES="race=everything omit_vet=goflags build_path=auto db_clone=auto" run "$H" --omit-scope distro --no-push 2/2
out=$(kept)
if [ $rc -eq 0 ] && [ "$(jq -r '.modes' "$out/report.json")" = "race=everything omit_vet=goflags build_path=auto db_clone=auto" ]; then
  ok "a shard run with SBO_TESTRUNNER_RACE_SQLITE=1 says race=everything"
else
  bad "the shard's race=everything"
  jq -c . "$out/report.json" 2>&1 | sed 's/^/  /'
fi

# 3. Refusals.
refuse() { # refuse <name> <want exit> <want text> <sha> <args...>
  local name=$1 want=$2 text=$3
  shift 3
  run "$@"
  if [ $rc -eq "$want" ] && has "$text" && [ ! -s "$T/log/go.log" ] && clean_refs; then
    ok "refused: $name"
  else
    bad "refusal: $name"
    show_io
  fi
}
refuse "a base with no report branch" 2 "no testrunner report branch claude/gate-results/${A:0:10}/*" "$H" --base "$A" --omit-scope distro --no-push 1/1
refuse "a base that is not an ancestor" 2 "is not an ancestor of ${SIDE:0:10}" "$SIDE" --base "$H" --omit-scope distro --no-push 1/1
refuse "the commit itself as its base" 2 "is the commit being reported" "$H" --base "$H" --omit-scope distro --no-push 1/1
refuse "a short base" 2 "want a full lowercase 40-hex sha" "$H" --base "${B:0:10}" --omit-scope distro --no-push 1/1
refuse "--host-only --base with --only" 2 "--host-only --base picks the host checks itself; give no --only" "$H" --base "$B" --host-only --only helm --no-push
refuse "a base of another omit scope" 2 "omit scope distro, this gate is all" "$H" --base "$B" --omit-scope all --no-push 1/1
push_report "$B" shard-2-of-2 2/2 distro ".base = \"$SIDE\""
refuse "a carried base report" 2 "a base must be a full gate" "$H" --base "$B" --omit-scope distro --no-push 1/1
push_report "$B" shard-2-of-2 2/2 distro ".sha = \"$SIDE\""
refuse "a base report of another commit" 2 "it is a report of $SIDE" "$H" --base "$B" --omit-scope distro --no-push 1/1
push_report "$B" shard-2-of-2 2/2 distro

# 3b. Legacy rerun report branches of the base (v1.48.2): v1.48.0's
# rerun-shard-1-of-8 (unit rows: a base ledger) and rerun-host-wsl (host
# rows: skipped, as a host report is) have no report.json; anything else
# with no report.json is still refused.
unit_rows='m/b\t%s\tpass\t2.0\tlocal\t2026-11-24T07:30:00Z\ttr-2\tgate\n'
host_rows='host:teams-golden-path\t%s\tpass\t211.1\thost:wsl\t2026-11-24T07:40:00Z\thc-2\thost\n'
push_legacy "$B" rerun-shard-1-of-2 "$unit_rows"
push_legacy "$B" rerun-host-wsl "$host_rows"
run "$H" --base "$B" --omit-scope distro --no-push 1/2
args=$(cat "$T/log/go.log")
if [ $rc -eq 0 ] && [[ $args == *"--base-ledger "*"/base/rerun-shard-1-of-2.tsv"* ]] && [[ $args != *rerun-host-wsl* ]] &&
  has "base report branch rerun-shard-1-of-2: a legacy rerun report of ${B:0:10} (no report.json; units)" &&
  has "base report branch rerun-host-wsl: a legacy rerun report of ${B:0:10} (no report.json; host)" &&
  has "base ${B:0:10}: 3 report ledger(s)" && clean_refs; then
  ok "a legacy rerun report of the base is a base ledger; a legacy host rerun is skipped like a host report"
else
  bad "legacy rerun reports of the base"
  show_io
fi
run "$H" --base "$B" --omit-scope distro --plan
if [ $rc -eq 0 ] && [[ $(cat "$T/log/go.log") == *"/base/rerun-shard-1-of-2.tsv"*"--list-units"* ]]; then
  ok "--plan reads a legacy rerun report of the base too"
else
  bad "--plan with a legacy rerun report"
  show_io
fi
push_legacy "$B" rerun-shard-1-of-2 'm/b\t%s\tpass\t2.0\tlocal\t2026-11-24T07:30:00Z\ttr-2\tgate\nm/c\t'"$SIDE"'\tpass\t1.0\tlocal\t2026-11-24T07:31:00Z\ttr-2\tgate\n'
refuse "a legacy rerun report holding a row of another commit" 2 "is no legacy rerun report of the base: a row of $SIDE" "$H" --base "$B" --omit-scope distro --no-push 1/2
push_legacy "$B" rerun-shard-1-of-2 '# only a header %s %s\n'
refuse "a legacy rerun report with no row of the base" 2 "is no legacy rerun report of the base: no row of the base" "$H" --base "$B" --omit-scope distro --no-push 1/2
push_legacy "$B" rerun-shard-1-of-2 "$unit_rows" other
refuse "a legacy rerun report with two directories" 2 "want exactly gate-results/rerun-shard-1-of-2/" "$H" --base "$B" --omit-scope distro --no-push 1/2
drop_report "$B" rerun-shard-1-of-2
push_legacy "$B" shard-9-of-9 "$unit_rows"
refuse "a shard-<i>-of-<n> report with no report.json" 2 "is no legacy rerun report of the base: not a rerun-<name> report" "$H" --base "$B" --omit-scope distro --no-push 1/2
drop_report "$B" shard-9-of-9
drop_report "$B" rerun-host-wsl

# 4. --plan.
run "$H" --base "$B" --omit-scope distro --plan
if [ $rc -eq 0 ] && has "gate-shard: plan for ${H:0:10} (omit scope distro, carried from ${B:0:10}): 3 unit(s), 12 unit-minutes by weight" &&
  [[ $(cat "$T/log/go.log") == *"--rerun-failed-from $B --base-ledger "*" --omit-scope distro --list-units --list-skipped "* ]] &&
  has "1 unit(s) left out" && has "gate-shard.sh --base $B --omit-scope distro" &&
  ! has "pushed" && clean_refs; then
  ok "--plan lists the carried selection, its weight, suggested shards, the shard commands and the skip record, pushes nothing"
else
  bad "--plan"
  show_io
fi
run "$H" --omit-scope distro --plan
if [ $rc -eq 0 ] && [[ $(cat "$T/log/go.log") == *" --full --omit-scope distro --list-units" ]] && has "no ancestor with a gate record"; then
  ok "--plan without --base and no recorded ancestor lists the full gate"
else
  bad "--plan without --base"
  show_io
fi
# push_record <sha> [jq filter]: a published gate record of <sha> (a full,
# passing record of scope gate unless the filter says otherwise).
push_record() {
  local d="$T/rec-$1"
  rm -rf "$d"
  git init -q "$d"
  jq -n --arg sha "$1" '{version: 1, sha: $sha, mode: "full", verdict: "GATE PASS", gate_run: "", ledger_digest: "x",
    units_pass: 600, units_env_known: 0, driver: "test", gated_at: "2026-11-24T08:00:00Z", images: [], scope: "gate",
    units_expected: 600}' | jq "${2:-.}" >"$d/record.json"
  git -C "$d" add -A
  git -C "$d" commit -qm "record $1"
  git -C "$d" push -q -f "$ORIGIN" "HEAD:refs/gate-records/$1"
}
# S4 (v1.49.0 round 3): a record build --base would refuse is never picked:
# a carried record, one of another scope.
push_record "$B" '.mode = "carried" | .base = "'"$A"'" | .units_carried = 1'
run "$H" --omit-scope distro --plan
if [ $rc -eq 0 ] && has "cannot be a base" && has "no ancestor with a gate record" &&
  [[ $(cat "$T/log/go.log") == *" --full --omit-scope distro --list-units" ]]; then
  ok "--plan never picks a carried record as the base (S4)"
else
  bad "--plan auto base with a carried record"
  show_io
fi
push_record "$B" '.scope = "release"'
run "$H" --omit-scope distro --plan
if [ $rc -eq 0 ] && has "cannot be a base" && has "no ancestor with a gate record"; then
  ok "--plan never picks a record of another scope as the base (S4)"
else
  bad "--plan auto base with a record of another scope"
  show_io
fi
# A gate record of B on the remote: --plan picks B itself; --all plans the
# full gate anyway; a refused carried gate falls back to the full one.
push_record "$B"
run "$H" --omit-scope distro --plan
if [ $rc -eq 0 ] && has "plan: base ${B:0:10}" && has "carried from ${B:0:10}" &&
  [[ $(cat "$T/log/go.log") == *"--rerun-failed-from $B "* ]] && clean_refs; then
  ok "--plan without --base picks the newest recorded ancestor as the base"
else
  bad "--plan auto base"
  show_io
fi
run "$H" --omit-scope distro --plan --all
if [ $rc -eq 0 ] && [[ $(cat "$T/log/go.log") == *" --full --omit-scope distro --list-units" ]] && ! has "carried from ${B:0:10}"; then
  ok "--plan --all plans the full gate even with a recorded ancestor"
else
  bad "--plan --all"
  show_io
fi
STUB_REFUSE_CARRY=1 run "$H" --omit-scope distro --plan
if [ $rc -eq 0 ] && has "full gate: a carried gate from ${B:0:10} is refused" && [[ $(cat "$T/log/go.log") == *" --full --omit-scope distro --list-units" ]]; then
  ok "--plan falls back to the full gate when the base it picked is refused"
else
  bad "--plan auto base refused"
  show_io
fi
git -C "$CLONE" push -q origin ":refs/gate-records/$B"
refuse "--all with --base" 2 "give no --base with it" "$H" --base "$B" --all --omit-scope distro --plan
refuse "--plan with a shard" 2 "give no <i>/<n>" "$H" --base "$B" --omit-scope distro --plan 1/2

# 5. Host checks on a carried record: the carry rule's verdicts (gatedriver
# host-carry, stubbed), a carry the base's host report has no green row of
# shown as run, --plan --base listing them, and --host-only --base running
# only the checks that must run (none: no report).
push_host_report() { # push_host_report <sha> <rows printf format, %s the sha>
  local d="$T/host-$1"
  rm -rf "$d"
  git init -q "$d"
  mkdir -p "$d/gate-results/host-wsl"
  jq -n --arg sha "$1" '{version: 1, purpose: "sbo-gate-shard-report-v1", sha: $sha, shard: "host", scope: "release",
    omit_scope: "all", host_class: "wsl", verdict: "GATE PASS", runs: ["hc-1"], units: 2, host_checks: [],
    started_at: "2026-11-24T06:00:00Z", finished_at: "2026-11-24T07:00:00Z"}' >"$d/gate-results/host-wsl/report.json"
  # shellcheck disable=SC2059 # the rows are the caller's printf format
  printf "$2" "$1" "$1" "$1" >"$d/gate-results/host-wsl/ledger.tsv"
  git -C "$d" add -A
  git -C "$d" commit -qm "host report"
  git -C "$d" push -q -f "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${1:0:10}/host-wsl"
}
push_report "$B" shard-1-of-2 1/2 all '.scope = "release"'
push_report "$B" shard-2-of-2 2/2 all '.scope = "release"'
push_host_report "$B" 'host:helm\t%s\tpass\t1.0\thost:wsl\t2026-11-24T07:10:00Z\thc-1\thost\nhost:tofu\t%s\tfail\t1.0\thost:wsl\t2026-11-24T07:11:00Z\thc-1\thost\nhost:track-build\t%s\tpass\t1.0\thost:wsl\t2026-11-24T07:12:00Z\thc-1\thost\n'
printf 'carry\thost:helm\tno changed path matches what it reads\nrun\thost:teams-golden-path\tdeclares no paths it reads\ncarry\thost:tofu\tno changed path matches what it reads\ncarry\thost:track-build\tno changed path matches what it reads\n' >"$T/log/host-carry.out"
: >"$T/log/host-checks.log"
run "$H" --base "$B" --omit-scope all --plan
if [ $rc -eq 0 ] && has "host check host:helm: carry" && has "host check host:tofu: run (the rule lets it carry, but the base has no green row of it)" &&
  has "host checks to run: host:teams-golden-path,host:tofu (gate-shard.sh --host-only --base $B)" &&
  [ "$(cat "$T/log/changed-paths.seen")" = README ] && clean_refs; then
  ok "--plan --base prints each host check's run or carry, a carry the base has no green row of as run"
else
  bad "--plan --base host checks"
  show_io
fi
run "$H" --base "$B" --host-only --no-push
out=$(kept)
if [ $rc -eq 0 ] && [[ $(cat "$T/log/host-checks.log") == *"--only host:teams-golden-path,host:tofu"* ]] && [ -n "$out" ] &&
  [ "$(jq -r 'has("base")' "$out/report.json")" = false ] &&
  [ "$(awk -F '\t' '!/^#/ { print $1 }' "$out/ledger.tsv" | paste -sd, -)" = host:teams-golden-path,host:tofu ] && clean_refs; then
  ok "--host-only --base runs only the host checks a carried record must run; its report has no base"
else
  bad "--host-only --base"
  show_io
  sed 's/^/  hc: /' "$T/log/host-checks.log"; cat "$(kept)/ledger.tsv" | sed 's/^/  l: /'; jq -c . "$(kept)/report.json"
fi
printf 'carry\thost:helm\tno changed path matches what it reads\ncarry\thost:track-build\tno changed path matches what it reads\n' >"$T/log/host-carry.out"
: >"$T/log/host-checks.log"
run "$H" --base "$B" --host-only --no-push
if [ $rc -eq 0 ] && has "no host check must run for a carried record of ${H:0:10} from ${B:0:10}" && [ ! -s "$T/log/host-checks.log" ] && [ -z "$(kept)" ]; then
  ok "--host-only --base with every host check carried runs nothing and builds no report"
else
  bad "--host-only --base, all carried"
  show_io
fi

echo "gate-shard.sh: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
