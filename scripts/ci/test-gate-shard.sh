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
# itself, a short sha, and --host-only; --plan lists the selection (carried
# or full), prints its weight and pushes nothing, and refuses an <i>/<n>.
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
[ "$1 $2 $3" = "run ./tools/testrunner gate" ] || { echo "stub go: unexpected $*" >&2; exit 2; }
shift 3
echo "$*" >>"$STUB_LOG/go.log"
home="" list=0 prev=""
for a in "$@"; do
  case $prev in
    --home) home=$a ;;
    --base-ledger) [ -s "$a" ] || { echo "stub go: empty ledger $a" >&2; exit 2; } ;;
  esac
  [ "$a" = --list-units ] && list=1
  prev=$a
done
if [ "$list" = 1 ]; then
  echo "08:00:00 gate --list-units: 3 unit(s), 12 unit-minutes by weight, longest m/a (6.0 min); about 1 shard(s) at 90 unit-minutes each (gate --shard i/1)" >&2
  echo "08:00:00 gate --list-units: commit x, carried from y: 3 of 9 unit(s) run, shard 1/1: 3 unit(s)" >&2
  printf 'm/a\nm/b\nvet:no_obs\n'
  exit 0
fi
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
refuse "--host-only with a base" 2 "host checks are never carried" "$H" --base "$B" --host-only --no-push
refuse "a base of another omit scope" 2 "omit scope distro, this gate is all" "$H" --base "$B" --omit-scope all --no-push 1/1
push_report "$B" shard-2-of-2 2/2 distro ".base = \"$SIDE\""
refuse "a carried base report" 2 "a base must be a full gate" "$H" --base "$B" --omit-scope distro --no-push 1/1
push_report "$B" shard-2-of-2 2/2 distro ".sha = \"$SIDE\""
refuse "a base report of another commit" 2 "it is a report of $SIDE" "$H" --base "$B" --omit-scope distro --no-push 1/1
push_report "$B" shard-2-of-2 2/2 distro

# 4. --plan.
run "$H" --base "$B" --omit-scope distro --plan
if [ $rc -eq 0 ] && has "gate-shard: plan for ${H:0:10} (omit scope distro, carried from ${B:0:10}): 3 unit(s), 12 unit-minutes by weight" &&
  [[ $(cat "$T/log/go.log") == *"--rerun-failed-from $B --base-ledger "*" --omit-scope distro --list-units" ]] &&
  ! has "pushed" && clean_refs; then
  ok "--plan lists the carried selection, prints its weight and suggested shards, pushes nothing"
else
  bad "--plan"
  show_io
fi
run "$H" --omit-scope distro --plan
if [ $rc -eq 0 ] && [[ $(cat "$T/log/go.log") == *" --full --omit-scope distro --list-units" ]]; then
  ok "--plan without --base lists the full gate"
else
  bad "--plan without --base"
  show_io
fi
refuse "--plan with a shard" 2 "give no <i>/<n>" "$H" --base "$B" --omit-scope distro --plan 1/2

echo "gate-shard.sh: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
