#!/usr/bin/env bash
# test-gate-record.sh: hermetic test for scripts/ci/gate-record.sh (L-145).
#
# Builds a throwaway bare "origin" and a clone of it under a mktemp dir, with
# stub testrunner and gatedriver scripts standing in for `go run
# ./tools/testrunner` and `go run ./tools/gatedriver` (TESTRUNNER /
# GATEDRIVER), and runs every verb against them. No network, no Go, a private
# HOME and git config; nothing outside the temp dir is touched.
#
# Cases: build refuses without report branches; build --no-push (a
# parentless commit whose tree is exactly the three files, the candidate's
# worktree and fresh --home handed to the runner, the candidate's host-check
# table and every report handed to the verifier, nothing pushed, nothing
# left behind); build publishes; a published record is refused without
# --force and becomes the parent with it; --omit-scope distro (no host
# checks expected); --runner / --gatedriver over TESTRUNNER / GATEDRIVER; a
# failing runner, a failing verifier, a candidate without a host-check
# table, a report branch of another layout; --adopt-legacy (a branch of the
# layout before gate-shard.sh: the ledger copied unchanged, report.json
# derived from it, the adopted branches named in reports.txt; refused
# without the flag, with a name that says no shard, or with two result
# directories); bad arguments, and a runner with
# no git identity. check: true on a good record (a full clone, a shallow
# clone, $GITHUB_SHA) and false on every broken field (another commit, the
# verdict, the scope, version, mode, too few units, pass + env_known short of
# expected, no units expected, non-numeric units, malformed JSON, not an
# object, no record.json, no record, a bad sha, the floor, no jq), always
# exit 0, the answer also in $GITHUB_OUTPUT; --any-scope accepts scope gate.
# build --base (a carried record): the runner lists the base's units in a
# worktree of the base and the head's must-run units from the base's report
# ledgers, cipkgs is asked whether the affected rule answers ALL, the
# verifier gets the base, both listings, the base's reports and the facts
# (ancestor, changed files, ALL), reports.txt names both commits' report
# branches, both worktrees are removed; refused with no base report, when
# the runner refuses the carried listing, and on a bad --base. check:
# a carried record is gated=false for GitHub's question and gated=true with
# --any-scope; a carried record with a bad base, and a full record naming a
# base, are false. L-445 (the kcomp and kcbuild cases): a carried record from
# a base's completed record (refs/gate-records-completed) whose failed units
# are its base_failed units is true; a short base_failed list, a unit not
# passed here, a base that did not complete, a carried base, a completed base
# named as a passing one, no completed record, a base before the last tag and
# a change to scripts/ci are false; a completed record is never a passing
# one; build --completed publishes only to refs/gate-records-completed, and
# build --base takes the completed record when there is no passing one.
# add-images: a child commit carrying the other two files unchanged, a
# repeat is a no-op, no record and a bad image spec are refused, an image
# with no registry copy needs --source ops-vm-build and is recorded with it,
# and a
# record that moved meanwhile is refused (non-fast-forward, never forced).
# show: the record, and a refusal without one.
#
# Usage: scripts/ci/test-gate-record.sh
#        GATE_RECORD_SCRIPT=/path/to/gate-record.sh scripts/ci/test-gate-record.sh
# Needs bash, git, jq and tar. Exit 0 = all cases pass.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SCRIPT="${GATE_RECORD_SCRIPT:-${REPO_ROOT}/scripts/ci/gate-record.sh}"

for tool in git jq tar; do
  command -v "$tool" >/dev/null 2>&1 || {
    echo "SKIP: $tool is not installed"
    exit 0
  }
done

T="$(mktemp -d "${TMPDIR:-/tmp}/gate-record-test.XXXXXX")"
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

# A private git: no user or system config, no hooks, a known identity.
unset GITHUB_OUTPUT GITHUB_SHA TESTRUNNER GATEDRIVER CIPKGS GATE_RECORD_MIN_UNITS SBO_OPS_TEST GIT_DIR GIT_WORK_TREE \
  GIT_AUTHOR_NAME GIT_AUTHOR_EMAIL GIT_COMMITTER_NAME GIT_COMMITTER_EMAIL STUB_TR_FAIL STUB_GD_FAIL STUB_RACE STUB_SCOPE \
  STUB_TR_CARRY_FAIL STUB_ALL
export HOME="$T/home" GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL="$T/home/.gitconfig"
mkdir -p "$HOME"
# Outside every repository: this script's own checkout is not the fixture.
cd "$T" || exit 1
git config --global user.name "gate test"
git config --global user.email "gate-test@example.invalid"
git config --global init.defaultBranch main
git config --global advice.detachedHead false
git config --global protocol.file.allow always

# ---------------------------------------------------------------- stubs

mkdir -p "$T/bin" "$T/log"
export STUB_LOG="$T/log"

cat >"$T/bin/testrunner" <<'EOF'
#!/usr/bin/env bash
# stub testrunner: gate --full --omit-scope <s> --list-units --home <dir>
set -euo pipefail
if [ "$1 ${2:-}" = "gate -h" ]; then
  # The flag probe (not logged): a runner with the skip record names
  # -list-skipped (STUB_SKIP=1), an older one does not.
  echo "Usage of gate:" >&2
  [ "${STUB_SKIP:-}" = 1 ] && echo "  -list-skipped string" >&2
  # A long help after the flag: a reader that stops at the first match
  # (grep -q in a pipe) makes this write fail with SIGPIPE.
  if [ "${STUB_HELP_BIG:-}" = 1 ]; then head -c 2000000 /dev/zero | tr '\0' 'x' >&2; echo >&2; fi
  exit 0
fi
echo "cwd=$(pwd) head=$(git rev-parse HEAD) args=$*" >>"$STUB_LOG/testrunner.log"
if [ "${STUB_TR_FAIL:-}" = 1 ]; then
  echo "flag provided but not defined: -list-units" >&2
  exit 2
fi
if [ "$1 $2" = "gate --rerun-failed-from" ]; then
  # The carried listing: every --base-ledger must be a file.
  prev=""
  for a in "$@"; do
    if [ "$prev" = --base-ledger ] && [ ! -f "$a" ]; then echo "stub testrunner: no ledger $a" >&2; exit 2; fi
    if [ "$prev" = --list-skipped ] && [ "${STUB_SKIP_NOWRITE:-}" != 1 ]; then
      printf '# skipped\tunit\treason (a carried gate: the unit'"'"'s green result at the base is carried)\nskipped\tgo:internal/a\tgreen at base; the change reaches no package of its test closure\n' >"$a"
    fi
    prev=$a
  done
  if [ "${STUB_TR_CARRY_FAIL:-}" = 1 ]; then
    echo "a carried gate of x from y is refused: the affected rule answers ALL for this diff" >&2
    exit 1
  fi
  printf 'go:internal/b\nvet:no_obs\n'
  exit 0
fi
[ "$1 $2" = "gate --full" ] || { echo "stub testrunner: unexpected $*" >&2; exit 2; }
home=""
while [ $# -gt 0 ]; do
  case $1 in --home) home=$2; shift ;; esac
  shift
done
if [ ! -d "$home" ] || [ -n "$(ls -A "$home")" ]; then
  echo "stub testrunner: --home '$home' is not a fresh directory" >&2
  exit 2
fi
printf '# the units\ngo:internal/a\ngo:internal/b\n\nvet:no_obs\n'
EOF

cat >"$T/bin/gatedriver" <<'EOF'
#!/usr/bin/env bash
# stub gatedriver: reports and add-images, writing what the real verbs do.
set -euo pipefail
verb=$1
shift
echo "cwd=$(pwd) verb=$verb args=$*" >>"$STUB_LOG/gatedriver.log"
declare -A f=()
images=()
while [ $# -gt 0 ]; do
  case $1 in
    --base-is-ancestor | --affected-all | --completed)
      f[${1#--}]=1
      shift
      continue
      ;;
    --image) images+=("$2") ;;
    --*) f[${1#--}]=$2 ;;
  esac
  shift 2
done
case $verb in
  reports)
    if [ "${STUB_GD_FAIL:-}" = 1 ]; then
      echo "reports.Verify: rule 4 (every unit's latest row in every report is pass or env_known): 1 unit row(s) not green" >&2
      exit 1
    fi
    for d in "${f[reports]}"/*/; do
      [ -f "$d/report.json" ] && [ -f "$d/ledger.tsv" ] || { echo "stub gatedriver: $d is not a report" >&2; exit 9; }
    done
    (cd "${f[reports]}" && ls | paste -sd, -) >"$STUB_LOG/reports.seen"
    rm -rf "$STUB_LOG/reports.copy"
    cp -r "${f[reports]}" "$STUB_LOG/reports.copy"
    cp "${f[host-checks]}" "$STUB_LOG/host-checks.seen"
    cp "${f[expected]}" "$STUB_LOG/expected.seen"
    printf '%s\n' "${f[driver]}" >"$STUB_LOG/driver.seen"
    rm -rf "$STUB_LOG/base-reports.copy" "$STUB_LOG/carry.seen"
    if [ -n "${f[base]:-}" ]; then
      cp -r "${f[base-reports]}" "$STUB_LOG/base-reports.copy"
      cp "${f[base-expected]}" "$STUB_LOG/base-expected.seen"
      cp "${f[must-run]}" "$STUB_LOG/must-run.seen"
      printf 'base=%s changed=%s paths=%s ancestor=%s all=%s baserec=%s\n' "${f[base]}" "${f[changed-files]}" "$(grep -c . "${f[changed-paths]}")" "${f[base-is-ancestor]:-0}" "${f[affected-all]:-0}" "$(jq -r .sha "${f[base-record]}")" >"$STUB_LOG/carry.seen"
    fi
    mkdir -p "${f[out-dir]}"
    jq -n --arg sha "${f[sha]}" --arg driver "${f[driver]}" --arg scope "${STUB_SCOPE:-release}" --arg base "${f[base]:-}" '{
      version: 1, sha: $sha, mode: "full", verdict: "GATE PASS", gate_run: "tr-20261121-000000-abcdef",
      ledger_digest: "sha256:00", units_pass: 600, units_env_known: 2, driver: $driver,
      gated_at: "2026-11-21T00:00:00Z", images: null, scope: $scope, source: "shard-reports",
      units_expected: 602} + (if $base == "" then {} else {mode: "carried", base: $base, units_carried: 590} end)' >"${f[out-dir]}/record.json"
    if [ "${f[completed]:-}" = 1 ]; then
      : >"$STUB_LOG/completed.seen"
      jq '.verdict = "GATE FAIL" | .images = [] | .units_failed = 2 | .units_expected = 604
        | .failed = [{unit: "go:internal/a", result: "fail"}, {unit: "go:internal/b", result: "fail"}]' \
        "${f[out-dir]}/record.json" >"${f[out-dir]}/r.tmp" && mv "${f[out-dir]}/r.tmp" "${f[out-dir]}/record.json"
    fi
    printf 'unit\tcommit\tresult\n' >"${f[out-dir]}/ledger.snapshot.tsv"
    paste -sd' ' "$STUB_LOG/reports.seen" >"${f[out-dir]}/reports.txt"
    printf 'modes\trace=module omit_vet=goflags build_path=auto db_clone=auto\n' >>"${f[out-dir]}/reports.txt"
    ;;
  add-images)
    if [ "${STUB_RACE:-}" = 1 ]; then
      # Another writer publishes the record while this one works.
      sha=$(jq -r .sha "${f[record]}")
      c=$(git commit-tree "$(git mktree </dev/null)" -m "a concurrent writer")
      git push -q -f origin "$c:refs/gate-records/$sha"
      echo "$c" >"$STUB_LOG/race.commit"
    fi
    out=$(cat "${f[record]}")
    for s in "${images[@]}"; do
      name=${s%%=*} rest=${s#*=}
      if [[ $rest == *@* ]]; then
        out=$(jq --arg n "$name" --arg d "${rest%%@*}" --arg r "${rest#*@}" \
          '.images = (((.images // []) | map(select(.name != $n))) + [{name: $n, digest: $d, ref: $r}] | sort_by(.name))' <<<"$out")
      else
        out=$(jq --arg n "$name" --arg d "$rest" --arg s "${f[image-source]}" \
          '.images = (((.images // []) | map(select(.name != $n))) + [{name: $n, digest: $d, source: $s}] | sort_by(.name))' <<<"$out")
      fi
    done
    printf '%s\n' "$out" >"${f[out]}"
    ;;
  *)
    echo "stub gatedriver: unknown verb $verb" >&2
    exit 2
    ;;
esac
EOF
cat >"$T/bin/cipkgs" <<'STUB'
#!/usr/bin/env bash
# stub cipkgs: affected --carry <base> <head>
echo "cwd=$(pwd) head=$(git rev-parse HEAD) args=$*" >>"$STUB_LOG/cipkgs.log"
[ "$1 $2" = "affected --carry" ] || { echo "stub cipkgs: unexpected $*" >&2; exit 2; }
if [ "${STUB_ALL:-}" = 1 ]; then echo ALL; else printf 'internal/b\ntests/invariant\n'; fi
STUB
chmod +x "$T/bin/testrunner" "$T/bin/gatedriver" "$T/bin/cipkgs"
export TESTRUNNER="$T/bin/testrunner" GATEDRIVER="$T/bin/gatedriver" CIPKGS="$T/bin/cipkgs"

# ---------------------------------------------------------------- fixture

ORIGIN="$T/origin.git"
git init -q --bare "$ORIGIN"
SEED="$T/seed"
git init -q "$SEED"
mkdir -p "$SEED/scripts/ci"
printf '# check\tcommand\ntrack-build\tmake verify-track-build\nhelm\tbash scripts/ci/helm.sh\n' >"$SEED/scripts/ci/gate-host-checks.tsv"
echo one >"$SEED/README"
git -C "$SEED" add -A
git -C "$SEED" commit -qm one
CAND=$(git -C "$SEED" rev-parse HEAD)
# CAND2 stands in for a commit older than the host-check table.
git -C "$SEED" rm -q scripts/ci/gate-host-checks.tsv
git -C "$SEED" commit -qm two
CAND2=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" push -q "$ORIGIN" HEAD:refs/heads/main
CLONE="$T/clone"
git clone -q "$ORIGIN" "$CLONE"

push_report() { # push_report <sha> <name> [flat]: a report branch on origin
  local d="$T/rep-$1-$2"
  rm -rf "$d"
  git init -q "$d"
  if [ "${3:-}" = flat ]; then
    echo '{}' >"$d/report.json"
  else
    mkdir -p "$d/gate-results/$2"
    jq -n --arg sha "$1" '{version: 1, purpose: "sbo-gate-shard-report-v1", sha: $sha, shard: "1/2",
      scope: "release", omit_scope: "all", host_class: "cloud", verdict: "GATE PASS",
      runs: ["tr-1"], units: 1, host_checks: [], started_at: "2026-11-21T00:00:00Z",
      finished_at: "2026-11-21T00:10:00Z"}' >"$d/gate-results/$2/report.json"
    printf 'go:internal/a\t%s\tpass\t1\tcloud\t2026-11-21T00:00:00Z\ttr-1\tgo test\n' "$1" >"$d/gate-results/$2/ledger.tsv"
    echo "summary" >"$d/gate-results/$2/summary.md"
  fi
  git -C "$d" add -A
  git -C "$d" commit -qm "report $2"
  git -C "$d" push -q "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${1:0:10}/$2"
}

# publish_raw <ref sha> <record.json text, or -none> [<namespace>]: a
# hand-made record at <namespace>/<sha> (default refs/gate-records).
publish_raw() {
  local blobs="" b
  if [ "$2" != -none ]; then
    b=$(printf '%s\n' "$2" | git -C "$CLONE" hash-object -w --stdin)
    blobs+=$(printf '100644 blob %s\trecord.json' "$b")$'\n'
  fi
  b=$(printf 'unit\n' | git -C "$CLONE" hash-object -w --stdin)
  blobs+=$(printf '100644 blob %s\tledger.snapshot.tsv\n100644 blob %s\treports.txt' "$b" "$b")$'\n'
  local tree c
  tree=$(printf '%s' "$blobs" | git -C "$CLONE" mktree)
  c=$(git -C "$CLONE" commit-tree "$tree" -m raw)
  git -C "$CLONE" push -q -f origin "$c:${3:-refs/gate-records}/$1"
}

fake() { printf '%040x' "$1"; }

good_json() { # good_json <sha> [jq filter applied to it]
  jq -cn --arg sha "$1" '{version: 1, sha: $sha, mode: "full", verdict: "GATE PASS", gate_run: "tr-1",
    ledger_digest: "sha256:00", units_pass: 600, units_env_known: 2, driver: "test",
    gated_at: "2026-11-21T00:00:00Z", scope: "release", source: "shard-reports",
    units_expected: 602}' | jq -c "${2:-.}"
}

rc=0
run() { # run <dir> <args...>: gate-record.sh in <dir>; out/err/rc
  local dir=$1
  shift
  (cd "$dir" && bash "$SCRIPT" "$@") >"$T/out" 2>"$T/err"
  rc=$?
}
has() { grep -qF -- "$1" "$T/out" "$T/err"; }
show_io() {
  echo "  rc=$rc"
  sed 's/^/  out: /' "$T/out"
  sed 's/^/  err: /' "$T/err"
}
remote_tip() { git -C "$ORIGIN" rev-parse -q --verify "refs/gate-records/$1" 2>/dev/null || true; }
tree_names() { git -C "$CLONE" ls-tree --name-only "$1" | paste -sd' ' -; }
parents() { git -C "$CLONE" log -1 --format=%P "$1"; }
log_lines() { if [ -f "$T/log/$1.log" ]; then wc -l <"$T/log/$1.log" | tr -d ' '; else echo 0; fi; }
clean_clone() { # no temporary refs or worktrees left behind
  [ -z "$(git -C "$CLONE" for-each-ref refs/gate-record-tmp)" ] &&
    [ "$(git -C "$CLONE" worktree list | wc -l | tr -d ' ')" = 1 ]
}
FILES="ledger.snapshot.tsv record.json reports.txt"

# ---------------------------------------------------------------- build

# 1. No report branch: refused, nothing published.
run "$CLONE" build "$CAND"
if [ $rc -eq 3 ] && has "no report branches claude/gate-results/${CAND:0:10}/*" && [ -z "$(remote_tip "$CAND")" ] && clean_clone; then
  ok "build refuses a commit with no report branch"
else
  bad "build without report branches"
  show_io
fi

push_report "$CAND" shard-1-of-2
push_report "$CAND" shard-2-of-2
push_report "$CAND" host-wsl

# 2. --no-push: the record commit is built, printed, not pushed.
run "$CLONE" build "$CAND" --no-push
C0=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [[ $C0 =~ ^[0-9a-f]{40}$ ]] && [ -z "$(remote_tip "$CAND")" ] && git -C "$CLONE" cat-file -e "$C0^{commit}" &&
  [ "$(tree_names "$C0")" = "$FILES" ] && [ -z "$(parents "$C0")" ] && clean_clone; then
  ok "build --no-push prints a parentless record commit of exactly the three files and pushes nothing"
else
  bad "build --no-push"
  show_io
fi
trl=$(tail -n1 "$T/log/testrunner.log")
if [[ $trl == *"head=$CAND "* ]] && [[ $trl == *"args=gate --full --omit-scope all --list-units --home "* ]] && [[ $trl != *"cwd=$CLONE "* ]]; then
  ok "build lists the units with the runner in a worktree of the candidate, fresh --home, --omit-scope all"
else bad "the runner call: $trl"; fi
gdl=$(tail -n1 "$T/log/gatedriver.log")
if [ "$(cat "$T/log/reports.seen")" = "host-wsl,shard-1-of-2,shard-2-of-2" ] && grep -q '^helm' "$T/log/host-checks.seen" &&
  grep -q '^go:internal/b$' "$T/log/expected.seen" && grep -q 'gate-record.sh build$' "$T/log/driver.seen" &&
  [[ $gdl == *"verb=reports args=--sha $CAND --expected "* ]] && [[ $gdl == *"/scripts/ci/gate-host-checks.tsv --reports "* ]]; then
  ok "build hands gatedriver reports every report, the listing and the candidate's host-check table"
else
  bad "the verifier call: $gdl"
  cat "$T/log/reports.seen" "$T/log/driver.seen"
fi

# 3. build publishes refs/gate-records/<sha>.
run "$CLONE" build "$CAND"
C1=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [ "$(remote_tip "$CAND")" = "$C1" ] && [ "$(tree_names "$C1")" = "$FILES" ] && [ -z "$(parents "$C1")" ] &&
  [ "$(git -C "$CLONE" show "$C1:record.json" | jq -r .sha)" = "$CAND" ] && has "gated=true" && clean_clone; then
  ok "build publishes a parentless record of the candidate"
else
  bad "build publish"
  show_io
fi

# 4. A published record is refused without --force, before any slow step.
n=$(log_lines testrunner)
run "$CLONE" build "$CAND"
if [ $rc -eq 3 ] && has "already published" && [ "$(remote_tip "$CAND")" = "$C1" ] && [ "$(log_lines testrunner)" = "$n" ]; then
  ok "build refuses to replace a published record without --force"
else
  bad "build over a published record"
  show_io
fi

# 5. --force: the old record becomes the parent.
run "$CLONE" build "$CAND" --force
C2=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [ "$(remote_tip "$CAND")" = "$C2" ] && [ "$(parents "$C2")" = "$C1" ] && [ "$C2" != "$C1" ]; then
  ok "build --force publishes a child of the old record"
else
  bad "build --force"
  show_io
fi

# 6. --omit-scope distro: the runner gets distro, no host check is expected.
STUB_SCOPE=gate run "$CLONE" build "$CAND" --no-push --force --omit-scope distro
if [ $rc -eq 0 ] && [[ $(tail -n1 "$T/log/testrunner.log") == *"--omit-scope distro --list-units"* ]] &&
  [ ! -s "$T/log/host-checks.seen" ] && has "gated=false" && [ "$(remote_tip "$CAND")" = "$C2" ]; then
  ok "build --omit-scope distro expects no host check (a scope gate record GitHub never skips on)"
else
  bad "build --omit-scope distro"
  show_io
fi

# 7. --runner / --gatedriver win over TESTRUNNER / GATEDRIVER.
TESTRUNNER=false GATEDRIVER=false run "$CLONE" build "$CAND" --no-push --force --runner "$T/bin/testrunner" --gatedriver "$T/bin/gatedriver"
if [ $rc -eq 0 ] && [[ $(tr -d '\n' <"$T/out") =~ ^[0-9a-f]{40}$ ]]; then
  ok "--runner and --gatedriver override TESTRUNNER and GATEDRIVER"
else
  bad "--runner / --gatedriver"
  show_io
fi
TESTRUNNER="$T/bin/testrunner extra" run "$CLONE" build "$CAND" --no-push --force
if [ $rc -eq 3 ] && [[ $(tail -n1 "$T/log/testrunner.log") == *"args=extra gate --full"* ]]; then
  ok "TESTRUNNER is a command line split on spaces"
else
  bad "TESTRUNNER word splitting"
  show_io
fi

# 8. A runner that cannot list units (an older commit): refused, names --runner.
STUB_TR_FAIL=1 run "$CLONE" build "$CAND" --force
if [ $rc -eq 3 ] && has "--runner" && [ "$(remote_tip "$CAND")" = "$C2" ] && clean_clone; then
  ok "a runner without --list-units is refused and the message names --runner"
else
  bad "failing runner"
  show_io
fi

# 9. The verifier refuses: nothing published.
STUB_GD_FAIL=1 run "$CLONE" build "$CAND" --force
if [ $rc -eq 3 ] && has "nothing published" && has "rule 4" && [ "$(remote_tip "$CAND")" = "$C2" ] && clean_clone; then
  ok "a refusal by gatedriver reports publishes nothing"
else
  bad "failing verifier"
  show_io
fi

# 10. A candidate without the host-check table: no release record; distro builds.
push_report "$CAND2" shard-1-of-1
run "$CLONE" build "$CAND2"
if [ $rc -eq 3 ] && has "gate-host-checks.tsv" && has "--omit-scope distro" && [ -z "$(remote_tip "$CAND2")" ]; then
  ok "a candidate without gate-host-checks.tsv gets no release record"
else
  bad "release build without a host-check table"
  show_io
fi
STUB_SCOPE=gate run "$CLONE" build "$CAND2" --omit-scope distro --no-push
if [ $rc -eq 0 ] && [ ! -s "$T/log/host-checks.seen" ]; then
  ok "the same candidate builds with --omit-scope distro"
else
  bad "distro build without a host-check table"
  show_io
fi

# 11. A report branch of another layout is refused by name.
push_report "$CAND2" old-shard flat
STUB_SCOPE=gate run "$CLONE" build "$CAND2" --omit-scope distro --no-push
if [ $rc -eq 3 ] && has "claude/gate-results/${CAND2:0:10}/old-shard" && has "gate-results/old-shard/report.json" && clean_clone; then
  ok "a report branch without gate-results/<name>/report.json is refused, naming the branch"
else
  bad "report branch of another layout"
  show_io
fi

# 11b. --adopt-legacy: report branches of the layout before gate-shard.sh.
git -C "$SEED" commit -q --allow-empty -m three
CAND3=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" push -q "$ORIGIN" HEAD:refs/heads/three
git -C "$CLONE" fetch -q origin three
# DEF_MODES is the accepted default switch state, the "gate modes:" line a
# testrunner logs (units.Modes).
DEF_MODES='race=module omit_vet=goflags build_path=auto db_clone=auto'
# push_legacy's gate.log is the testrunner's log, with its modes line;
# LEGACY_LOG replaces the whole text, LEGACY_GZ=1 pushes it as gate.log.gz.
push_legacy() { # push_legacy <sha> <branch name> <dir> <ledger file> [env text] [summary text]
  local d="$T/leg-$1-$2"
  rm -rf "$d"
  git init -q "$d"
  mkdir -p "$d/gate-results/$3"
  cp "$4" "$d/gate-results/$3/ledger.tsv"
  if [ -n "${5:-}" ]; then printf '%s\n' "$5" >"$d/gate-results/$3/env.txt"; fi
  printf '%s\n' "${6:-summary}" >"$d/gate-results/$3/summary.md"
  if [ "${LEGACY_LOG+set}" = set ]; then
    printf '%s\n' "$LEGACY_LOG" >"$d/gate-results/$3/gate.log"
  else
    printf '06:09:18 gate modes: %s\nlog\n' "$DEF_MODES" >"$d/gate-results/$3/gate.log"
  fi
  if [ "${LEGACY_GZ:-}" = 1 ]; then gzip -n "$d/gate-results/$3/gate.log"; fi
  git -C "$d" add -A
  git -C "$d" commit -qm "legacy $2"
  git -C "$d" push -q -f "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${1:0:10}/$2"
  git -C "$d" rev-parse HEAD
}
hdr=$'# unit\tcommit\tresult\tduration_s\tprovider\ttime\trun\tcmd'
{
  echo "$hdr"
  printf 'go:internal/a\t%s\tnot_run\t0.0\t\t2026-11-21T00:00:00Z\ttr-0\tgate\n' "$CAND3"
  printf 'go:internal/a\t%s\tpass\t1.0\tlocal\t2026-11-21T00:05:00Z\ttr-1\tgate\n' "$CAND3"
  printf 'go:internal/b\t%s\tfail\t2.0\tlocal\t2026-11-21T00:10:00Z\ttr-1\tgate\n' "$CAND3"
} >"$T/leg1.tsv"
{
  echo "$hdr"
  printf 'vet:no_obs\t%s\tpass\t3.0\tlocal\t2026-11-21T00:07:00Z\ttr-2\tgate\n' "$CAND3"
} >"$T/leg2.tsv"
{
  echo "$hdr"
  printf 'go:internal/b\t%s\tpass\t2.5\tlocal\t2026-11-21T01:00:00Z\ttr-3\trun\n' "$CAND3"
} >"$T/legr.tsv"
L1=$(push_legacy "$CAND3" shard-1-of-2 shard-1 "$T/leg1.tsv" "Linux vm 6.18.44-fc-v726 x86_64")
push_legacy "$CAND3" shard-2-of-2 shard-2 "$T/leg2.tsv" "Linux box 6.6.87.2-microsoft-standard-WSL2" >/dev/null
LR=$(push_legacy "$CAND3" rerun-b rerun-b "$T/legr.tsv" "" "Rerun on the operator's WSL box")

STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push
if [ $rc -eq 3 ] && has "claude/gate-results/${CAND3:0:10}/" && has "--adopt-legacy" && clean_clone; then
  ok "a branch of the layout before gate-shard.sh is refused without --adopt-legacy, naming the flag"
else
  bad "legacy branch without --adopt-legacy"
  show_io
fi

STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push --adopt-legacy
C4=$(tr -d '\n' <"$T/out")
rc4=$rc
rj() { jq -c "$2" "$T/log/reports.copy/$1/report.json"; }
if [ $rc4 -eq 0 ] && [[ $C4 =~ ^[0-9a-f]{40}$ ]] && [ "$(cat "$T/log/reports.seen")" = "rerun-b,shard-1-of-2,shard-2-of-2" ] &&
  [ -z "$(remote_tip "$CAND3")" ] && clean_clone; then
  ok "build --adopt-legacy hands the verifier one report per legacy branch, the rerun included"
else
  bad "build --adopt-legacy"
  show_io
fi
if [ "$(rj shard-1-of-2 '[.version, .purpose, .sha, .shard, .scope, .omit_scope, .host_class, .verdict, .runs, .units, .host_checks, .started_at, .finished_at]')" = \
  "[1,\"sbo-gate-shard-report-v1\",\"$CAND3\",\"1/2\",\"gate\",\"distro\",\"cloud\",\"GATE FAIL\",[\"tr-0\",\"tr-1\"],2,[],\"2026-11-21T00:00:00Z\",\"2026-11-21T00:10:00Z\"]" ] &&
  [ "$(rj shard-2-of-2 '[.shard, .host_class, .verdict, .units]')" = '["2/2","wsl","GATE PASS",1]' ] &&
  [ "$(rj rerun-b '[.shard, .host_class, .verdict, .runs]')" = '["rerun","wsl","GATE PASS",["tr-3"]]' ]; then
  ok "the derived report.json: shard from the name, scope from --omit-scope, verdict from the ledger, host class from env.txt or the summary"
else
  bad "derived report.json"
  for n in shard-1-of-2 shard-2-of-2 rerun-b; do jq -c . "$T/log/reports.copy/$n/report.json" 2>&1 | sed 's/^/  /'; done
fi
if cmp -s "$T/leg1.tsv" "$T/log/reports.copy/shard-1-of-2/ledger.tsv" && cmp -s "$T/legr.tsv" "$T/log/reports.copy/rerun-b/ledger.tsv" &&
  [ -f "$T/log/reports.copy/shard-1-of-2/env.txt" ] && [ -f "$T/log/reports.copy/rerun-b/summary.md" ] &&
  [ ! -e "$T/log/reports.copy/shard-1-of-2/gate.log" ]; then
  ok "an adopted ledger is copied byte for byte, with summary.md and env.txt beside it"
else
  bad "adopted ledger copy"
fi
if [ "$(rj rerun-b .modes)" = "\"$DEF_MODES\"" ] && [ "$(rj shard-1-of-2 .modes)" = "\"$DEF_MODES\"" ]; then
  ok "the derived report.json carries the modes of the branch's testrunner log (round 4 S-a)"
else
  bad "derived report.json modes"
  for n in shard-1-of-2 rerun-b; do jq -c . "$T/log/reports.copy/$n/report.json" 2>&1 | sed 's/^/  /'; done
fi
if [ $rc4 -eq 0 ] && git -C "$CLONE" show "$C4:reports.txt" | grep -qF "$(printf '# adopted\tshard-1-of-2\t%s\tgate-results/shard-1' "$L1")" &&
  git -C "$CLONE" show "$C4:reports.txt" | grep -qF "$(printf '# adopted\trerun-b\t%s\tgate-results/rerun-b' "$LR")"; then
  ok "reports.txt names each adopted branch, its commit and the directory read"
else
  bad "adopted lines in reports.txt"
  git -C "$CLONE" show "$C4:reports.txt" 2>&1 | sed 's/^/  /'
fi

push_legacy "$CAND3" old-name old "$T/leg2.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push --adopt-legacy
if [ $rc -eq 3 ] && has "'old-name' is neither shard-<i>-of-<n> nor rerun-<name>" && clean_clone; then
  ok "--adopt-legacy refuses a branch whose name says no shard"
else
  bad "--adopt-legacy with a bad name"
  show_io
fi
git -C "$ORIGIN" update-ref -d "refs/heads/claude/gate-results/${CAND3:0:10}/old-name"
d2="$T/leg-two"
rm -rf "$d2"
git init -q "$d2"
mkdir -p "$d2/gate-results/a" "$d2/gate-results/b"
cp "$T/leg2.tsv" "$d2/gate-results/a/ledger.tsv"
cp "$T/leg2.tsv" "$d2/gate-results/b/ledger.tsv"
git -C "$d2" add -A
git -C "$d2" commit -qm two
git -C "$d2" push -q "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${CAND3:0:10}/rerun-two"
STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push --adopt-legacy
if [ $rc -eq 3 ] && has "exactly one directory under gate-results/, found 2" && clean_clone; then
  ok "--adopt-legacy refuses a branch with two result directories"
else
  bad "--adopt-legacy with two directories"
  show_io
fi
git -C "$ORIGIN" update-ref -d "refs/heads/claude/gate-results/${CAND3:0:10}/rerun-two"

# 11c. v1.49.0 round 4, S-a: an adopted report of the commit being recorded
# must say which switches its run had (the "gate modes:" line of its
# testrunner log), or the verifier cannot check it against the shards
# gate-shard.sh built; a rerun of host checks only is a host report's job.
LEGACY_LOG='a log the rerun forgot to tee' push_legacy "$CAND3" rerun-b rerun-b "$T/legr.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push --adopt-legacy
if [ $rc -eq 3 ] && has "report branch claude/gate-results/${CAND3:0:10}/rerun-b: no 'gate modes:" && has "tee gate-results/rerun-b/gate.log" && clean_clone; then
  ok "--adopt-legacy refuses a report of the commit whose log has no modes line"
else
  bad "--adopt-legacy without a modes line"
  show_io
fi
LEGACY_LOG="$(printf 'gate modes: %s\ngate modes: %s' "$DEF_MODES" "${DEF_MODES/race=module/race=everything}")" \
  push_legacy "$CAND3" rerun-b rerun-b "$T/legr.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push --adopt-legacy
if [ $rc -eq 3 ] && has "rerun-b: gate-results/rerun-b/ holds 2 different 'gate modes:' lines" && clean_clone; then
  ok "--adopt-legacy refuses a report whose log holds two different modes"
else
  bad "--adopt-legacy with two modes"
  show_io
fi
LEGACY_GZ=1 push_legacy "$CAND3" rerun-b rerun-b "$T/legr.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push --adopt-legacy
if [ $rc -eq 0 ] && [ "$(rj rerun-b .modes)" = "\"$DEF_MODES\"" ] && clean_clone; then
  ok "--adopt-legacy reads the modes from a gzipped log (gate.log.gz)"
else
  bad "--adopt-legacy with gate.log.gz"
  show_io
fi
{
  echo "$hdr"
  printf 'host:helm\t%s\tpass\t9.0\thost:wsl\t2026-11-21T01:10:00Z\thc-3\thost\n' "$CAND3"
} >"$T/leghost.tsv"
push_legacy "$CAND3" rerun-host-wsl rerun-host-wsl "$T/leghost.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$CAND3" --omit-scope distro --no-push --adopt-legacy
if [ $rc -eq 3 ] && has "rerun-host-wsl: every row is a host check" && has "gate-shard.sh --host-only --only" && clean_clone; then
  ok "--adopt-legacy refuses a rerun of host checks only (gate-shard.sh --host-only writes that report)"
else
  bad "--adopt-legacy with host rows only"
  show_io
fi
git -C "$ORIGIN" update-ref -d "refs/heads/claude/gate-results/${CAND3:0:10}/rerun-host-wsl"
push_legacy "$CAND3" rerun-b rerun-b "$T/legr.tsv" >/dev/null

# 11d. The flaky-rerun path end to end with the REAL verifier (round 4,
# S-a): two shards as gate-shard.sh writes them (report.json with modes), a
# unit failed in one, and the rerun pushed as the runbook says (a legacy
# rerun-<name> branch, its ledger and its tee'd log). The stub gatedriver
# above checks nothing, so this one builds tools/gatedriver (or takes
# $GATEDRIVER_BIN) and lowers only the unit floor. Without Go it is skipped,
# loudly.
gdreal="${GATEDRIVER_BIN:-}"
if [ -z "$gdreal" ] && command -v go >/dev/null 2>&1; then
  if (cd "$REPO_ROOT" && go build -o "$T/bin/gatedriver-real" ./tools/gatedriver) >"$T/gobuild.log" 2>&1; then
    gdreal="$T/bin/gatedriver-real"
  else
    bad "building tools/gatedriver for the real-verifier case"
    sed 's/^/  /' "$T/gobuild.log"
  fi
fi
if [ -n "$gdreal" ]; then
  printf '#!/usr/bin/env bash\nexec %q "$@" --min-units 2\n' "$gdreal" >"$T/bin/gd-real"
  chmod +x "$T/bin/gd-real"
  git -C "$SEED" commit -q --allow-empty -m five
  CAND5=$(git -C "$SEED" rev-parse HEAD)
  git -C "$SEED" push -q "$ORIGIN" HEAD:refs/heads/five
  git -C "$CLONE" fetch -q origin five
  real_shard() { # real_shard <name> <i/n> <verdict> <modes> <ledger rows...>
    local d="$T/real-$1" n=$1 sh=$2 v=$3 m=$4
    shift 4
    rm -rf "$d"
    git init -q "$d"
    mkdir -p "$d/gate-results/$n"
    { echo "$hdr"; printf '%s\n' "$@"; } >"$d/gate-results/$n/ledger.tsv"
    jq -n --arg sha "$CAND5" --arg shard "$sh" --arg v "$v" --arg m "$m" --argjson units $# \
      '{version: 1, purpose: "sbo-gate-shard-report-v1", sha: $sha, shard: $shard, scope: "gate",
        omit_scope: "distro", host_class: "cloud", verdict: $v, runs: ["tr-20261121-060918-a819b7"], units: $units,
        host_checks: [], started_at: "2026-11-21T06:06:46Z", finished_at: "2026-11-21T06:58:10Z", modes: $m}' \
      >"$d/gate-results/$n/report.json"
    echo summary >"$d/gate-results/$n/summary.md"
    git -C "$d" add -A
    git -C "$d" commit -qm "report $n"
    git -C "$d" push -q -f "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${CAND5:0:10}/$n"
  }
  rrow() { printf '%s\t%s\t%s\t1.0\tlocal\t2026-11-21T%s:00Z\t%s\tgate' "$1" "$CAND5" "$2" "$3" "${4:-tr-20261121-060918-a819b7}"; }
  real_shard shard-1-of-2 1/2 "GATE FAIL" "$DEF_MODES" "$(rrow go:internal/a pass 06:30)" "$(rrow go:internal/b fail 06:40)"
  real_shard shard-2-of-2 2/2 "GATE PASS" "$DEF_MODES" "$(rrow vet:no_obs pass 06:35)"
  { echo "$hdr"; rrow go:internal/b pass 07:00 tr-20261121-070000-c0ffee; echo; } >"$T/real-rerun.tsv"
  push_legacy "$CAND5" rerun-cloud rerun-cloud "$T/real-rerun.tsv" "Linux vm 6.18.44 x86_64" "rerun of go:internal/b" >/dev/null
  STUB_SCOPE=gate run "$CLONE" build "$CAND5" --omit-scope distro --no-push --adopt-legacy --gatedriver "$T/bin/gd-real"
  C5=$(tr -d '\n' <"$T/out")
  if [ $rc -eq 0 ] && [[ $C5 =~ ^[0-9a-f]{40}$ ]] && clean_clone &&
    [ "$(git -C "$CLONE" show "$C5:record.json" | jq -r '.verdict + " " + .sha')" = "GATE PASS $CAND5" ] &&
    git -C "$CLONE" show "$C5:reports.txt" | grep -qF "$(printf 'modes\t%s' "$DEF_MODES")" &&
    git -C "$CLONE" show "$C5:reports.txt" | grep -qF "$(printf '# adopted\trerun-cloud\t')"; then
    ok "the real verifier builds a record from recorded shards and a flaky unit's adopted rerun report (round 4 S-a)"
  else
    bad "the flaky-rerun record with the real verifier"
    show_io
  fi
  LEGACY_LOG="gate modes: ${DEF_MODES/race=module/race=everything}" \
    push_legacy "$CAND5" rerun-cloud rerun-cloud "$T/real-rerun.tsv" "Linux vm 6.18.44 x86_64" >/dev/null
  STUB_SCOPE=gate run "$CLONE" build "$CAND5" --omit-scope distro --no-push --adopt-legacy --gatedriver "$T/bin/gd-real"
  if [ $rc -eq 3 ] && has 'report shard-1-of-2 ran with modes' && has "race=everything" && clean_clone; then
    ok "the real verifier refuses a rerun that ran with other switches than its shards"
  else
    bad "the real verifier with a rerun of other modes"
    show_io
  fi
else
  echo "skip the real-verifier case: no go on PATH and no \$GATEDRIVER_BIN"
fi

# 12. Bad arguments are usage errors.
run "$CLONE" build "${CAND:0:12}"
r1=$rc
run "$CLONE" build "$CAND" --omit-scope narrow
r2=$rc
run "$CLONE" build "$CAND" --bogus
r3=$rc
run "$CLONE" frobnicate
r4=$rc
if [ "$r1 $r2 $r3 $r4" = "2 2 2 2" ]; then ok "a short sha, an unknown omit scope, an unknown flag and an unknown verb exit 2"; else bad "usage exits: $r1 $r2 $r3 $r4"; fi

# 13. A runner with no git identity (GitHub's) still commits.
printf '[user]\n\tuseConfigOnly = true\n' >"$T/noident.gitconfig"
GIT_CONFIG_GLOBAL="$T/noident.gitconfig" run "$CLONE" build "$CAND" --no-push --force
C3=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [ "$(git -C "$CLONE" log -1 --format='%an <%ae>' "$C3")" = "gate-record <gate-record@localhost>" ]; then
  ok "build commits under a fallback identity when git has none"
else
  bad "build with no git identity"
  show_io
fi


# 14. build --base: a carried record of HEADC from BASEC (BASEC <- HEADC on
# branch carry, after CAND3), and SIDEC, a child of BASEC beside HEADC.
git -C "$SEED" checkout -q -b carry "$CAND3"
echo base >"$SEED/base.txt"
git -C "$SEED" add -A
git -C "$SEED" commit -qm base
BASEC=$(git -C "$SEED" rev-parse HEAD)
echo head >"$SEED/head.txt"
echo more >>"$SEED/base.txt"
git -C "$SEED" add -A
git -C "$SEED" commit -qm head
HEADC=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" checkout -q -b side "$BASEC"
echo side >"$SEED/side.txt"
git -C "$SEED" add -A
git -C "$SEED" commit -qm side
SIDEC=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" push -q "$ORIGIN" carry side
git -C "$CLONE" fetch -q origin carry side
push_gate_report() { # push_gate_report <sha> <name> <shard> [base]: a gate-scope report; prints its commit
  local d="$T/grep-$1-$2"
  rm -rf "$d"
  git init -q "$d"
  mkdir -p "$d/gate-results/$2"
  jq -n --arg sha "$1" --arg shard "$3" --arg base "${4:-}" '{version: 1, purpose: "sbo-gate-shard-report-v1", sha: $sha,
    shard: $shard, scope: "gate", omit_scope: "distro", host_class: "cloud", verdict: "GATE PASS", runs: ["tr-1"],
    units: 1, host_checks: [], started_at: "2026-11-21T00:00:00Z", finished_at: "2026-11-21T00:10:00Z"}
    + (if $base == "" then {} else {base: $base} end)' >"$d/gate-results/$2/report.json"
  printf 'go:internal/a\t%s\tpass\t1\tcloud\t2026-11-21T00:00:00Z\ttr-1\tgate\n' "$1" >"$d/gate-results/$2/ledger.tsv"
  git -C "$d" add -A
  git -C "$d" commit -qm "report $2"
  git -C "$d" push -q -f "$ORIGIN" "HEAD:refs/heads/claude/gate-results/${1:0:10}/$2"
  git -C "$d" rev-parse HEAD
}
push_gate_report "$HEADC" shard-1-of-1 1/1 "$BASEC" >/dev/null

# L-439: the base must have a published full record before anything else.
STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -eq 3 ] && has "the base $BASEC has no gate record" && has "run the full gate" && clean_clone; then
  ok "build --base refuses a base with no published record (L-439)"
else
  bad "build --base, a base with no record"
  show_io
fi
publish_raw "$BASEC" "$(good_json "$BASEC" '.scope = "gate"')"

STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -eq 3 ] && has "no report branches claude/gate-results/${BASEC:0:10}/*" && has "the base needs a full gate first" && clean_clone; then
  ok "build --base refuses a base with no report branch"
else
  bad "build --base without the base's reports"
  show_io
fi

BR1=$(push_gate_report "$BASEC" shard-1-of-2 1/2)
push_gate_report "$BASEC" shard-2-of-2 2/2 >/dev/null
: >"$T/log/testrunner.log"
: >"$T/log/cipkgs.log"
STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
C5=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [[ $C5 =~ ^[0-9a-f]{40}$ ]] && [ -z "$(remote_tip "$HEADC")" ] && clean_clone &&
  [ "$(git -C "$CLONE" show "$C5:record.json" | jq -r '.mode + " " + .base')" = "carried $BASEC" ]; then
  ok "build --base builds a carried record, publishes nothing with --no-push and leaves no worktree"
else
  bad "build --base"
  show_io
fi
mapfile -t trl <"$T/log/testrunner.log"
if [ ${#trl[@]} -eq 3 ] && [[ ${trl[0]} == *"head=$HEADC args=gate --full --omit-scope distro --list-units --home "* ]] &&
  [[ ${trl[1]} == *"head=$BASEC args=gate --full --omit-scope distro --list-units --home "* ]] &&
  [[ ${trl[2]} == *"head=$HEADC args=gate --rerun-failed-from $BASEC --base-ledger "*"/shard-1-of-2/ledger.tsv --base-ledger "*"/shard-2-of-2/ledger.tsv --omit-scope distro --list-units --home "* ]] &&
  [[ ${trl[1]} != *"cwd=$CLONE "* ]] && [[ ${trl[2]} != *"cwd=$CLONE "* ]]; then
  ok "build --base lists the head's units, the base's units in a worktree of the base, and the must-run units from the base's ledgers"
else
  bad "the runner calls of build --base"
  printf '  %s\n' "${trl[@]}"
fi
if [[ $(cat "$T/log/cipkgs.log") == *"head=$HEADC args=affected --carry $BASEC $HEADC"* ]] &&
  [ "$(cat "$T/log/carry.seen")" = "base=$BASEC changed=2 paths=2 ancestor=1 all=0 baserec=$BASEC" ] &&
  grep -qx 'vet:no_obs' "$T/log/must-run.seen" && grep -qx 'go:internal/b' "$T/log/base-expected.seen" &&
  [ "$(cd "$T/log/base-reports.copy" && echo *)" = "shard-1-of-2 shard-2-of-2" ] &&
  [ "$(cat "$T/log/reports.seen")" = "shard-1-of-1" ]; then
  ok "build --base hands the verifier the base, both listings, the base's reports and record, and the facts (ancestor, 2 changed files, not ALL; cipkgs affected --carry)"
else
  bad "the verifier inputs of build --base"
  cat "$T/log/carry.seen" "$T/log/cipkgs.log" "$T/log/reports.seen" 2>&1 | sed 's/^/  /'
fi
rt=$(git -C "$CLONE" show "$C5:reports.txt")
if grep -qF "$(printf 'branch\t%s\tclaude/gate-results/%s/shard-1-of-1\t' "$HEADC" "${HEADC:0:10}")" <<<"$rt" &&
  grep -qF "$(printf 'branch\t%s\tclaude/gate-results/%s/shard-1-of-2\t%s' "$BASEC" "${BASEC:0:10}" "$BR1")" <<<"$rt" &&
  has "gated=false" && has "check --any-scope"; then
  ok "reports.txt names the head's and the base's report branches; check answers false, production accepts"
else
  bad "reports.txt of a carried record"
  printf '%s\n' "$rt" | sed 's/^/  /'
  show_io
fi

# The skip record: a runner with gate --list-skipped lists the units the
# carried selection leaves out, and build appends them to reports.txt; an
# older runner (above) leaves none.
if ! grep -q '^skipped' <<<"$rt"; then
  ok "an older runner without --list-skipped gives no skip record"
else
  bad "a skip record from a runner without --list-skipped"
fi
STUB_SKIP=1 STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
C5S=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [[ $C5S =~ ^[0-9a-f]{40}$ ]] && clean_clone &&
  git -C "$CLONE" show "$C5S:reports.txt" | grep -qF "$(printf '# skipped\tunit\treason')" &&
  git -C "$CLONE" show "$C5S:reports.txt" | grep -qF "$(printf 'skipped\tgo:internal/a\tgreen at base;')" &&
  has "skip record: 1 unit(s)"; then
  ok "build --base records the skipped units and their reasons in reports.txt"
else
  bad "the skip record of a carried record"
  git -C "$CLONE" show "$C5S:reports.txt" 2>&1 | sed 's/^/  /'
  show_io
fi

# S3 (v1.49.0 round 3): a long help text after the flag must not lose the
# skip record (the probe read it through grep -q under pipefail, and the
# runner's SIGPIPE read as "no flag").
STUB_SKIP=1 STUB_HELP_BIG=1 STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
C5B=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [[ $C5B =~ ^[0-9a-f]{40}$ ]] && clean_clone &&
  git -C "$CLONE" show "$C5B:reports.txt" | grep -qF "$(printf 'skipped\tgo:internal/a\tgreen at base;')"; then
  ok "a long gate -h still finds --list-skipped: the skip record is kept"
else
  bad "the skip record with a long gate -h"
  show_io
fi
# ...and a runner that takes the flag but writes no record is refused.
STUB_SKIP=1 STUB_SKIP_NOWRITE=1 STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -ne 0 ] && has "wrote no skip record" && clean_clone; then
  ok "a runner that takes --list-skipped and writes no skip record is refused"
else
  bad "a lost skip record"
  show_io
fi

STUB_ALL=1 STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -eq 0 ] && [ "$(cat "$T/log/carry.seen")" = "base=$BASEC changed=2 paths=2 ancestor=1 all=1 baserec=$BASEC" ]; then
  ok "build --base tells the verifier when the affected rule answers ALL (the verifier refuses)"
else
  bad "build --base with cipkgs ALL"
  show_io
fi

# v1.48.2: a legacy rerun report of the base (the layout before
# gate-shard.sh, no report.json; v1.48.0's rerun-shard-1-of-8) is adopted as
# build --adopt-legacy adopted it into the base's record: its report.json is
# derived, it is a base report and its ledger a base ledger. A legacy host
# rerun (rerun-host-wsl) is a base report but no base ledger. Anything else
# with no report.json is still refused.
{
  echo "$hdr"
  printf 'go:internal/b\t%s\tpass\t2.5\tlocal\t2026-11-21T01:00:00Z\ttr-3\trun\n' "$BASEC"
} >"$T/legbase.tsv"
{
  echo "$hdr"
  printf 'host:teams-golden-path\t%s\tpass\t211.1\thost:wsl\t2026-11-21T01:10:00Z\thc-3\thost\n' "$BASEC"
} >"$T/legbasehost.tsv"
LBR=$(push_legacy "$BASEC" rerun-shard-1-of-2 rerun-shard-1-of-2 "$T/legbase.tsv" "" "rerun")
push_legacy "$BASEC" rerun-host-wsl rerun-host-wsl "$T/legbasehost.tsv" "Linux box 6.6.87.2-microsoft-standard-WSL2" >/dev/null
: >"$T/log/testrunner.log"
STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
C6=$(tr -d '\n' <"$T/out")
mapfile -t trl <"$T/log/testrunner.log"
if [ $rc -eq 0 ] && [[ $C6 =~ ^[0-9a-f]{40}$ ]] && clean_clone &&
  [ "$(cd "$T/log/base-reports.copy" && echo *)" = "rerun-host-wsl rerun-shard-1-of-2 shard-1-of-2 shard-2-of-2" ] &&
  [ "$(jq -r '.sha + " " + .shard + " " + .omit_scope' "$T/log/base-reports.copy/rerun-shard-1-of-2/report.json")" = "$BASEC rerun distro" ] &&
  cmp -s "$T/legbase.tsv" "$T/log/base-reports.copy/rerun-shard-1-of-2/ledger.tsv" &&
  [[ ${trl[2]} == *"--base-ledger "*"/rerun-shard-1-of-2/ledger.tsv "* ]] && [[ ${trl[2]} != *rerun-host-wsl* ]] &&
  has "base report branch rerun-shard-1-of-2: a legacy rerun report of ${BASEC:0:10} (no report.json, units rows), adopted" &&
  git -C "$CLONE" show "$C6:reports.txt" | grep -qF "$(printf 'branch\t%s\tclaude/gate-results/%s/rerun-shard-1-of-2\t%s' "$BASEC" "${BASEC:0:10}" "$LBR")"; then
  ok "build --base adopts a legacy rerun report of the base (a base report and ledger; a legacy host rerun is no base ledger)"
else
  bad "build --base with legacy rerun reports of the base"
  printf '  %s\n' "${trl[@]}"
  show_io
fi
{
  echo "$hdr"
  printf 'go:internal/b\t%s\tpass\t2.5\tlocal\t2026-11-21T01:00:00Z\ttr-3\trun\n' "$SIDEC"
} >"$T/legbaseother.tsv"
push_legacy "$BASEC" rerun-shard-1-of-2 rerun-shard-1-of-2 "$T/legbaseother.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -eq 3 ] && has "is no legacy rerun report of the base: a row of $SIDEC" && clean_clone; then
  ok "build --base refuses a legacy rerun report holding a row of another commit"
else
  bad "build --base, a legacy rerun report of another commit"
  show_io
fi
push_legacy "$BASEC" rerun-shard-1-of-2 shard-1 "$T/legbase.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -eq 3 ] && has "want exactly gate-results/rerun-shard-1-of-2/" && clean_clone; then
  ok "build --base refuses a legacy rerun report whose directory is not its name"
else
  bad "build --base, a legacy rerun report in another directory"
  show_io
fi
git -C "$ORIGIN" update-ref -d "refs/heads/claude/gate-results/${BASEC:0:10}/rerun-shard-1-of-2"
push_legacy "$BASEC" shard-3-of-3 shard-3-of-3 "$T/legbase.tsv" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -eq 3 ] && has "has no gate-results/shard-3-of-3/report.json" && has "not a rerun-<name> report" && clean_clone; then
  ok "build --base refuses a base shard report with no report.json"
else
  bad "build --base, a shard report with no report.json"
  show_io
fi
git -C "$ORIGIN" update-ref -d "refs/heads/claude/gate-results/${BASEC:0:10}/shard-3-of-3"
git -C "$ORIGIN" update-ref -d "refs/heads/claude/gate-results/${BASEC:0:10}/rerun-host-wsl"

publish_raw "$SIDEC" "$(good_json "$SIDEC" '.scope = "gate"')"
STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$SIDEC"
if [ $rc -eq 3 ] && has "the base $SIDEC is not an ancestor of $HEADC" && clean_clone; then
  ok "build --base refuses a base that is not an ancestor, before the verifier"
else
  bad "build --base, not an ancestor"
  show_io
fi

STUB_TR_CARRY_FAIL=1 STUB_SCOPE=gate run "$CLONE" build "$HEADC" --omit-scope distro --no-push --base "$BASEC"
if [ $rc -eq 3 ] && has "listing the carried units of $HEADC from $BASEC failed" && has "answers ALL" && clean_clone; then
  ok "build --base refuses when the runner refuses the carried listing, and says why"
else
  bad "build --base with a refusing runner"
  show_io
fi

run "$CLONE" build "$HEADC" --base "$HEADC"
r1=$rc
run "$CLONE" build "$HEADC" --base "${BASEC:0:10}"
r2=$rc
if [ "$r1 $r2" = "2 2" ]; then ok "build --base of the commit itself or of a short sha exits 2"; else bad "build --base usage exits: $r1 $r2"; fi

# ---------------------------------------------------------------- check

why=""
expect_check() { # expect_check <true|false> <name> <dir> <args...>; $why: the stderr reason
  local want=$1 name=$2 dir=$3
  shift 3
  : >"$T/gh_output"
  (cd "$dir" && GITHUB_OUTPUT="$T/gh_output" bash "$SCRIPT" check "$@") >"$T/out" 2>"$T/err"
  rc=$?
  if [ $rc -eq 0 ] && [ "$(cat "$T/out")" = "gated=$want" ] && [ "$(cat "$T/gh_output")" = "gated=$want" ] &&
    [ -s "$T/err" ] && grep -qF -- "${why:-gate-record: }" "$T/err"; then
    ok "check: $name -> gated=$want"
  else
    bad "check: $name (want gated=$want)"
    show_io
  fi
}

why="a full gate passed $CAND (scope release, 600 pass + 2 env_known of 602 expected units"
expect_check true "the published release record" "$CLONE" "$CAND"
if grep -qF "gate-record: modes: modes race=module omit_vet=goflags build_path=auto db_clone=auto" "$T/err"; then
  ok "check prints the record's modes (B3)"
else
  bad "check's modes line"
  show_io
fi
git clone -q --depth=1 "file://$ORIGIN" "$T/shallow"
expect_check true "the same record from a shallow clone" "$T/shallow" "$CAND"
(cd "$CLONE" && GITHUB_SHA="$CAND" bash "$SCRIPT" check) >"$T/out" 2>"$T/err"
if [ "$(cat "$T/out")" = "gated=true" ]; then ok "check: the sha defaults to \$GITHUB_SHA"; else bad "check with \$GITHUB_SHA"; fi
if [ ! -e "$CLONE/.git/shallow" ]; then ok "check leaves a full clone unshallow"; else bad "check made the full clone shallow"; fi

i=100
case_record() { # case_record <want> <name> <jq filter on a good record> <stderr reason> [check flags]
  i=$((i + 1))
  local s
  s=$(fake "$i")
  publish_raw "$s" "$(good_json "$s" "$3")"
  why=$4 expect_check "$1" "$2" "$CLONE" "$s" "${@:5}"
}
case_record true "a well-formed record (the fixture itself)" '.' "a full gate passed"
if grep -qF "gate-record: modes: unrecorded" "$T/err"; then
  ok "check says modes unrecorded for a record whose reports.txt names none"
else
  bad "check's modes line for a record without modes"
  show_io
fi
case_record false "a record of another commit" ".sha = \"$(fake 999)\"" "it is the record of \"$(fake 999)\""
case_record false "verdict GATE FAIL" '.verdict = "GATE FAIL"' 'verdict "GATE FAIL", want "GATE PASS"'
case_record false "scope gate" '.scope = "gate"' 'scope "gate", want release;'
case_record true "scope gate with --any-scope" '.scope = "gate"' "(scope gate," --any-scope
case_record false "no scope" 'del(.scope)' "scope null, want release;"
case_record false "no scope with --any-scope" 'del(.scope)' "scope null, want release or gate" --any-scope
case_record false "version 2" '.version = 2' "version 2, want 1"
case_record false "mode affected" '.mode = "affected"' 'mode "affected", want "full"'
case_record false "499 passing units" '.units_pass = 499 | .units_expected = 400' "499 passing units, fewer than 500"
case_record false "pass + env_known short of expected" '.units_env_known = 1' "600 pass + 1 env_known cover fewer than the 602 expected"
case_record true "no env_known, pass covers expected" 'del(.units_env_known) | .units_expected = 600' "600 pass + 0 env_known of 600"
case_record false "no units expected" '.units_expected = 0' "units_expected 0, want more than 0"
case_record false "units_expected missing" 'del(.units_expected)' "is not a number"
case_record false "units_pass a string" '.units_pass = "600"' "is not a number"
case_record false "a failing gate with --any-scope" '.verdict = "GATE FAIL"' 'verdict "GATE FAIL"' --any-scope
CB=$(fake 777)
case_record false "a carried record whose base has no record" ".mode = \"carried\" | .base = \"$CB\" | .units_carried = 590" "the base $CB has no gate record"
case_record false "a carried record with no base" '.mode = "carried" | .units_carried = 590' "a carried record whose base null is not another full commit sha" --any-scope
case_record false "a carried record from a short sha" '.mode = "carried" | .base = "abc"' 'a carried record whose base "abc"' --any-scope
case_record false "a carried record of its own commit" '.mode = "carried" | .base = .sha' "is not another full commit sha" --any-scope
case_record false "a carried record with a non-numeric count" ".mode = \"carried\" | .base = \"$CB\" | .units_carried = \"590\"" "units_carried is not a number" --any-scope
case_record false "a full record naming a base" ".base = \"$CB\"" 'a "full" record names a base' --any-scope

# L-439 (GATE-CARRY-1 as ruled): a carried record counts for GitHub's
# question and release.sh's gated verdict like a full one, when its base
# holds. A chain on branch kchain (after HEADC), each Kn a real commit:
#   K1 full  K2 (tag v9.0.0)  K3 full  KG full, scope gate  K4 full, GATE FAIL
#   K5 no record  K6 carried from K3 (tag v9.1.0, on itself)
#   K7 carried from K6  K8 carried from K1  K9 from K4  K10 from K5
#   K11 from KG  K12 from KS (KS a full child of K3 beside the chain)
#   KG2 full, scope gate  K13 carried from KG2, scope gate
kc() { # kc <name>: a commit on the seed's current branch; prints its sha
  echo "$1" >"$SEED/k.txt"
  git -C "$SEED" add -A
  git -C "$SEED" commit -qm "$1"
  git -C "$SEED" rev-parse HEAD
}
git -C "$SEED" checkout -q -b kchain "$HEADC"
K1=$(kc k1)
K2=$(kc k2)
git -C "$SEED" tag -a v9.0.0 -m v9.0.0 "$K2"
K3=$(kc k3)
KG=$(kc kg)
K4=$(kc k4)
K5=$(kc k5)
K6=$(kc k6)
git -C "$SEED" tag v9.1.0 "$K6"
K7=$(kc k7)
K8=$(kc k8)
K9=$(kc k9)
K10=$(kc k10)
K11=$(kc k11)
K12=$(kc k12)
KG2=$(kc kg2)
K13=$(kc k13)
git -C "$SEED" checkout -q -b kside "$K3"
KS=$(kc ks)
git -C "$SEED" push -q "$ORIGIN" kchain kside v9.0.0 v9.1.0
git -C "$CLONE" fetch -q --no-tags origin kchain kside
carried_json() { good_json "$1" ".mode = \"carried\" | .base = \"$2\" | .units_carried = 590${3:+ | $3}"; }
publish_raw "$K1" "$(good_json "$K1")"
publish_raw "$K3" "$(good_json "$K3")"
publish_raw "$KG" "$(good_json "$KG" '.scope = "gate"')"
publish_raw "$K4" "$(good_json "$K4" '.verdict = "GATE FAIL"')"
publish_raw "$KS" "$(good_json "$KS")"
publish_raw "$K6" "$(carried_json "$K6" "$K3")"
publish_raw "$K7" "$(carried_json "$K7" "$K6")"
publish_raw "$K8" "$(carried_json "$K8" "$K1")"
publish_raw "$K9" "$(carried_json "$K9" "$K4")"
publish_raw "$K10" "$(carried_json "$K10" "$K5")"
publish_raw "$K11" "$(carried_json "$K11" "$KG")"
publish_raw "$K12" "$(carried_json "$K12" "$KS")"
publish_raw "$KG2" "$(good_json "$KG2" '.scope = "gate"')"
publish_raw "$K13" "$(carried_json "$K13" "$KG2" '.scope = "gate"')"

why="a gate carried from $K3 (590 units carried) passed $K6"
expect_check true "a carried record from a full base after the last release (GitHub's question)" "$CLONE" "$K6"
expect_check true "the same with --any-scope" "$CLONE" "$K6" --any-scope
if ! git -C "$CLONE" for-each-ref --format='%(refname)' refs/gate-record-tmp/ | grep -q . &&
  [ -z "$(git -C "$CLONE" tag -l 'v9.*')" ]; then
  ok "check leaves no temporary tag refs and never writes the clone's own tags"
else
  bad "check left refs behind"
  git -C "$CLONE" for-each-ref refs/gate-record-tmp/ refs/tags/ | sed 's/^/  /'
fi
git clone -q --depth=1 --no-tags "file://$ORIGIN" "$T/kshallow"
expect_check true "the carried record from a shallow clone (deepened to check the base)" "$T/kshallow" "$K6"
why="a carried chain is one level deep"
expect_check false "carried from a carried record" "$CLONE" "$K7"
expect_check false "carried from a carried record, --any-scope" "$CLONE" "$K7" --any-scope
why="the release tag(s) v9.0.0 v9.1.0 are reachable from $K8 but not from the base $K1"
expect_check false "a base before the last release tag" "$CLONE" "$K8"
why='verdict "GATE FAIL"'
expect_check false "a base whose full gate failed" "$CLONE" "$K9"
why="the base $K5 has no gate record"
expect_check false "a base with no record" "$CLONE" "$K10"
why='scope "gate", want release'
expect_check false "a base of another scope" "$CLONE" "$K11"
why="the base $KS is not an ancestor of $K12"
expect_check false "a base beside the commit" "$CLONE" "$K12"
why='scope "gate", want release;'
expect_check false "a gate-scope carried record (GitHub's question)" "$CLONE" "$K13"
why="a gate carried from $KG2 (590 units carried) passed $K13 (scope gate"
expect_check true "a gate-scope carried record from a gate-scope base with --any-scope" "$CLONE" "$K13" --any-scope

# Review round 1, finding 1: a carried record's change may not touch the
# gate's own tooling (gate-record.sh carry_frozen_re: tools/testrunner,
# tools/gatedriver, scripts/ci, a go.mod or go.sum anywhere, go.work,
# .golangci.yml), since the selection and the verifier run from that tree.
# KB is a full release record after every tag; each KF* is a child of KB on
# its own branch, carried from KB, touching one path.
git -C "$SEED" checkout -q -b kfrozen "$K13"
mkdir -p "$SEED/scripts/ci"
echo moved >"$SEED/scripts/ci/moved.sh"
KB=$(kc kb)
fz() { # fz <name> <path> [rename-from]: a child of KB touching <path>; prints its sha
  git -C "$SEED" checkout -q -B "kf-$1" "$KB"
  mkdir -p "$SEED/$(dirname "$2")"
  if [ -n "${3:-}" ]; then
    git -C "$SEED" mv "$3" "$2"
  else
    echo "$1" >>"$SEED/$2"
  fi
  git -C "$SEED" add -A
  git -C "$SEED" commit -qm "$1"
  git -C "$SEED" rev-parse HEAD
}
KFTR=$(fz tr tools/testrunner/carrysel.go)
KFGD=$(fz gd tools/gatedriver/reports/reports.go)
KFCI=$(fz ci scripts/ci/gate-commands.tsv)
KFMOD=$(fz mod go.mod)
KFSUM=$(fz sum sdk/go/go.sum)
KFLINT=$(fz lint .golangci.yml)
KFREN=$(fz ren other/moved.sh scripts/ci/moved.sh)
KFOK=$(fz ok docs/notes.md)
git -C "$SEED" push -q "$ORIGIN" kfrozen kf-tr kf-gd kf-ci kf-mod kf-sum kf-lint kf-ren kf-ok
git -C "$CLONE" fetch -q --no-tags origin kfrozen kf-tr kf-gd kf-ci kf-mod kf-sum kf-lint kf-ren kf-ok
publish_raw "$KB" "$(good_json "$KB")"
for s in "$KFTR" "$KFGD" "$KFCI" "$KFMOD" "$KFSUM" "$KFLINT" "$KFREN" "$KFOK"; do publish_raw "$s" "$(carried_json "$s" "$KB")"; done
why="touches the gate's own tooling (tools/testrunner/carrysel.go)"
expect_check false "a carried record whose change touches tools/testrunner" "$CLONE" "$KFTR"
why="touches the gate's own tooling (tools/gatedriver/reports/reports.go)"
expect_check false "a carried record whose change touches tools/gatedriver, --any-scope" "$CLONE" "$KFGD" --any-scope
why="touches the gate's own tooling (scripts/ci/gate-commands.tsv)"
expect_check false "a carried record whose change touches scripts/ci/gate-commands.tsv" "$CLONE" "$KFCI"
why="touches the gate's own tooling (go.mod)"
expect_check false "a carried record whose change touches go.mod" "$CLONE" "$KFMOD"
why="touches the gate's own tooling (sdk/go/go.sum)"
expect_check false "a carried record whose change touches a nested go.sum" "$CLONE" "$KFSUM"
why="touches the gate's own tooling (.golangci.yml)"
expect_check false "a carried record whose change touches .golangci.yml" "$CLONE" "$KFLINT"
why="touches the gate's own tooling (scripts/ci/moved.sh)"
expect_check false "a carried record whose change renames a file out of scripts/ci (the old path counts)" "$CLONE" "$KFREN"
why="a gate carried from $KB (590 units carried) passed $KFOK"
expect_check true "a carried record whose change touches none of the tooling" "$CLONE" "$KFOK"

# build --base refuses the same change before any slow step.
git -C "$SEED" checkout -q -B kf-build "$KG2"
mkdir -p "$SEED/tools/gatedriver"
echo b >>"$SEED/tools/gatedriver/main.go"
git -C "$SEED" add -A
git -C "$SEED" commit -qm kfbuild
KFB=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" push -q "$ORIGIN" kf-build
git -C "$CLONE" fetch -q --no-tags origin kf-build
push_gate_report "$KFB" shard-1-of-1 1/1 "$KG2" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$KFB" --omit-scope distro --no-push --base "$KG2"
if [ $rc -eq 3 ] && has "touches the gate's own tooling (tools/gatedriver/main.go)" && has "run the full gate" && clean_clone; then
  ok "build --base refuses a change to the gate's own tooling (review round 1, finding 1)"
else
  bad "build --base, a change to tools/gatedriver"
  show_io
fi

# Review round 1, finding 4: a tag list git cannot produce refuses; it is
# never an empty list (an empty list of the commit's tags passes the rule).
# A git wrapper fails every for-each-ref that names $FAIL_TAGS_OF.
REAL_GIT=$(command -v git)
mkdir -p "$T/gitwrap"
cat >"$T/gitwrap/git" <<GW
#!/usr/bin/env bash
if [ "\${1:-}" = for-each-ref ] && [ -n "\${FAIL_TAGS_OF:-}" ]; then
  for a in "\$@"; do
    if [ "\$a" = "\$FAIL_TAGS_OF" ]; then
      echo "fatal: simulated for-each-ref failure" >&2
      exit 128
    fi
  done
fi
exec "$REAL_GIT" "\$@"
GW
chmod +x "$T/gitwrap/git"
why="cannot list the release tags"
PATH="$T/gitwrap:$PATH" FAIL_TAGS_OF=$K8 expect_check false "a carried record whose tag list cannot be read (a base before the last release)" "$CLONE" "$K8"
PATH="$T/gitwrap:$PATH" FAIL_TAGS_OF=$K6 expect_check false "a carried record whose tag list cannot be read (a good base)" "$CLONE" "$K6"

# Operator ruling L-445: a carried record may take a base whose full gate
# completed with failures, through the base's completed record at
# refs/gate-records-completed/<base>, when every failed unit ran again and
# passed. A chain on branch kcomp (after every tag so far), each a real
# commit:
#   KC completed (fa, fb failed)  KCN completed, a not_run entry
#   KCX "completed" of mode carried  KCI completed, short of expected
#   KC1 from KC (base_failed fa fb)  KC2 from KC (base_failed fa only)
#   KC3 from KC (fb env_known here)  KC4 from KCN  KC5 from KCX
#   KC6 from KC claiming a passing base  KC7 from KM (no record at all)
#   KC8 from KCI  KCT (tag v9.2.0)  KC9 from KC, after the tag
#   KCF from KC on its own branch, touching scripts/ci
git -C "$SEED" checkout -q -b kcomp "$KFOK"
KC=$(kc kc)
KCN=$(kc kcn)
KCX=$(kc kcx)
KCI=$(kc kci)
KM=$(kc km)
KC1=$(kc kc1)
KC2=$(kc kc2)
KC3=$(kc kc3)
KC4=$(kc kc4)
KC5=$(kc kc5)
KC6=$(kc kc6)
KC7=$(kc kc7)
KC8=$(kc kc8)
KCT=$(kc kct)
git -C "$SEED" tag v9.2.0 "$KCT"
KC9=$(kc kc9)
git -C "$SEED" checkout -q -b kcomp-frozen "$KC1"
mkdir -p "$SEED/scripts/ci"
echo f >>"$SEED/scripts/ci/gate-shard.sh"
git -C "$SEED" add -A
git -C "$SEED" commit -qm kcf
KCF=$(git -C "$SEED" rev-parse HEAD)
git -C "$SEED" push -q "$ORIGIN" kcomp kcomp-frozen v9.2.0
git -C "$CLONE" fetch -q --no-tags origin kcomp kcomp-frozen
CNS=refs/gate-records-completed
completed_json() { # completed_json <sha> [jq filter]: a completed record, fa and fb failed
  good_json "$1" '.verdict = "GATE FAIL" | .images = [] | .units_failed = 2 | .units_expected = 604
    | .failed = [{unit: "fa", result: "fail"}, {unit: "fb", result: "fail"}]'"${2:+ | $2}"
}
BF='.base_verdict = "GATE FAIL" | .base_failed = [{unit: "fa", base_result: "fail", head_result: "pass"}, {unit: "fb", base_result: "fail", head_result: "pass"}]'
publish_raw "$KC" "$(completed_json "$KC")" "$CNS"
publish_raw "$KCN" "$(completed_json "$KCN" '.failed[1].result = "not_run"')" "$CNS"
publish_raw "$KCX" "$(completed_json "$KCX" ".mode = \"carried\" | .base = \"$KC\"")" "$CNS"
publish_raw "$KCI" "$(completed_json "$KCI" '.units_expected = 700')" "$CNS"
publish_raw "$KC1" "$(carried_json "$KC1" "$KC" "$BF")"
publish_raw "$KC2" "$(carried_json "$KC2" "$KC" "$BF | .base_failed |= .[:1]")"
publish_raw "$KC3" "$(carried_json "$KC3" "$KC" "$BF | .base_failed[1].head_result = \"env_known\"")"
publish_raw "$KC4" "$(carried_json "$KC4" "$KCN" "$BF")"
publish_raw "$KC5" "$(carried_json "$KC5" "$KCX" "$BF")"
publish_raw "$KC6" "$(carried_json "$KC6" "$KC")"
publish_raw "$KC7" "$(carried_json "$KC7" "$KM" "$BF")"
publish_raw "$KC8" "$(carried_json "$KC8" "$KCI" "$BF")"
publish_raw "$KC9" "$(carried_json "$KC9" "$KC" "$BF")"
publish_raw "$KCF" "$(carried_json "$KCF" "$KC" "$BF")"
# A completed record put where a passing one goes is refused by its verdict.
publish_raw "$KCT" "$(completed_json "$KCT")"

why="a gate carried from $KC (590 units carried; its full gate failed fa fb, each run again here and passed) passed $KC1"
expect_check true "L-445: carried from a completed base, every failed unit run again and passed" "$CLONE" "$KC1"
expect_check true "L-445: the same with --any-scope" "$CLONE" "$KC1" --any-scope
why="the record's base_failed units are not the failed units of the base's completed record"
expect_check false "L-445: a failed unit of the base missing from base_failed (not in the carried run)" "$CLONE" "$KC2"
why='a base_failed entry is not {unit, base_result "fail", head_result "pass"}'
expect_check false "L-445: a failed unit that did not pass here (env_known)" "$CLONE" "$KC3"
why='a failed entry is not {unit, result "fail"} (a not_run or infra_failed unit means the gate did not complete)'
expect_check false "L-445: a base whose gate did not complete (a not_run unit)" "$CLONE" "$KC4"
why="a carried chain is one level deep"
expect_check false "L-445: carried from a carried base" "$CLONE" "$KC5"
why="the base $KC has no gate record (refs/gate-records/$KC"
expect_check false "L-445: a completed base named as a passing one (fail closed)" "$CLONE" "$KC6"
why="the base $KM has no completed record"
expect_check false "L-445: base_verdict GATE FAIL with no completed record" "$CLONE" "$KC7"
why="the gate did not complete"
expect_check false "L-445: a completed record short of its expected units" "$CLONE" "$KC8"
why="the release tag(s) v9.2.0 are reachable from $KC9 but not from the base $KC"
expect_check false "L-445: a completed base before the last release tag" "$CLONE" "$KC9"
why="touches the gate's own tooling (scripts/ci/gate-shard.sh)"
expect_check false "L-445: a carried record from a completed base whose change touches scripts/ci" "$CLONE" "$KCF"
why="no gate record for $KC"
expect_check false "L-445: the completed commit itself has no passing record" "$CLONE" "$KC"
why='verdict "GATE FAIL", want "GATE PASS"'
expect_check false "L-445: a completed record at refs/gate-records is refused by its verdict" "$CLONE" "$KCT" --any-scope
why='a passing record names failed units'
case_record false "L-445: a passing record naming failed units" '.units_failed = 1 | .failed = [{unit: "fa", result: "fail"}]' "$why" --any-scope
case_record false "L-445: a full record naming base_failed" "$BF" "names a base_verdict or base_failed" --any-scope
case_record false "L-445: a base_failed unit with a trailing newline (as Go refuses it)" \
  ".mode = \"carried\" | .base = \"$KC\" | .units_carried = 590 | $BF | .base_failed[0].unit = \"fa\\n\"" \
  'a base_failed entry is not {unit' --any-scope

# build --completed: the completed record goes to refs/gate-records-completed,
# the verifier is told --completed and expects no host check; check of the
# commit stays false; build --base takes it as the base when there is no
# passing record.
git -C "$SEED" checkout -q -b kcbuild "$KC1"
KB1=$(kc kb1)
KB2=$(kc kb2)
git -C "$SEED" push -q "$ORIGIN" kcbuild
git -C "$CLONE" fetch -q --no-tags origin kcbuild
push_gate_report "$KB1" shard-1-of-2 1/2 >/dev/null
push_gate_report "$KB1" shard-2-of-2 2/2 >/dev/null
rm -f "$T/log/completed.seen"
run "$CLONE" build "$KB1" --completed
KB1C=$(tr -d '\n' <"$T/out")
if [ $rc -eq 0 ] && [ "$(git -C "$ORIGIN" rev-parse -q --verify "$CNS/$KB1")" = "$KB1C" ] && [ -z "$(remote_tip "$KB1")" ] &&
  [ -f "$T/log/completed.seen" ] && [ ! -s "$T/log/host-checks.seen" ] && has "a completed record: check and production refuse it" &&
  [ "$(git -C "$CLONE" show "$KB1C:record.json" | jq -r '.verdict + " " + (.failed | length | tostring)')" = "GATE FAIL 2" ] && clean_clone; then
  ok "build --completed publishes a completed record at $CNS/<sha>, never at refs/gate-records (L-445)"
else
  bad "build --completed"
  show_io
fi
why="no gate record for $KB1" expect_check false "check of a commit with only a completed record" "$CLONE" "$KB1"
run "$CLONE" show "$KB1" --completed
if [ $rc -eq 0 ] && [ "$(jq -r .verdict "$T/out")" = "GATE FAIL" ]; then ok "show --completed prints the completed record"; else bad "show --completed"; show_io; fi
run "$CLONE" build "$KB1" --completed --base "$KC"
r1=$rc
run "$CLONE" build "$KB1" --completed --adopt-legacy
if [ "$r1 $rc" = "2 2" ]; then ok "build --completed with --base or --adopt-legacy exits 2"; else bad "build --completed usage exits: $r1 $rc"; fi
push_gate_report "$KB2" shard-1-of-1 1/1 "$KB1" >/dev/null
STUB_SCOPE=gate run "$CLONE" build "$KB2" --omit-scope distro --no-push --base "$KB1"
if [ $rc -eq 3 ] && has "is not a completed gate of $KB1 of scope gate" && clean_clone; then
  ok "build --base checks a completed base's scope like a passing one's"
else
  bad "build --base, a completed base of another scope"
  show_io
fi
publish_raw "$KB1" "$(completed_json "$KB1" '.scope = "gate"')" "$CNS"
STUB_SCOPE=gate run "$CLONE" build "$KB2" --omit-scope distro --no-push --base "$KB1"
if [ $rc -eq 0 ] && has "the base $KB1 has a completed record, not a passing one (L-445): its failed unit(s) fa fb must run again here and pass" &&
  [ "$(cat "$T/log/carry.seen")" = "base=$KB1 changed=1 paths=1 ancestor=1 all=0 baserec=$KB1" ] && clean_clone; then
  ok "build --base takes the base's completed record when it has no passing one, and hands it to the verifier (L-445)"
else
  bad "build --base from a completed base"
  show_io
  cat "$T/log/carry.seen" 2>&1 | sed 's/^/  /'
fi

# release.sh's gated verdict reads the same check (scripts/ci/release-record.sh).
rr_out=$(
  # shellcheck source=scripts/ci/release-record.sh
  . "$REPO_ROOT/scripts/ci/release-record.sh"
  RECORD_ROOT=$REPO_ROOT RECORD_GIT=$CLONE RECORD_SCRIPT=$SCRIPT
  a=no b=no
  if record_workflow_gated ci-private.yml "$K6"; then a=yes; fi
  RECORD_CHECKED_SHA=""
  if record_workflow_gated ci-private.yml "$K7"; then b=yes; fi
  echo "$a $b $RECORD_REASON"
)
if [[ $rr_out == "yes no "*"a carried chain is one level deep"* ]]; then
  ok "release.sh: ci-private.yml is gated on a carried record, and not on one carried from a carried record"
else
  bad "release.sh gated on carried records: $rr_out"
fi

i=$((i + 1))
s=$(fake "$i")
publish_raw "$s" '{"version": 1, "sha": '
why="record.json is not valid JSON" expect_check false "malformed JSON" "$CLONE" "$s"
i=$((i + 1))
s=$(fake "$i")
publish_raw "$s" '[1, 2]'
why="not a JSON object" expect_check false "a JSON array" "$CLONE" "$s"
i=$((i + 1))
s=$(fake "$i")
publish_raw "$s" -none
why="has no record.json" expect_check false "a record commit without record.json" "$CLONE" "$s"
why="no gate record for $(fake 50)" expect_check false "no record" "$CLONE" "$(fake 50)"
why="no full commit sha" expect_check false "a short sha" "$CLONE" "${CAND:0:10}"
why="no full commit sha" expect_check false "no sha and no \$GITHUB_SHA" "$CLONE"
why="unexpected argument" expect_check false "two shas" "$CLONE" "$CAND" "$CAND"
GATE_RECORD_MIN_UNITS=1000 why="600 passing units, fewer than 1000" expect_check false "a floor above the passing units" "$CLONE" "$CAND"
GATE_RECORD_MIN_UNITS=abc why="is not a number" expect_check false "a floor that is not a number" "$CLONE" "$CAND"
# Fable review of v1.47.0, finding 7: the 500-unit floor is lowered only by
# the test scripts' switch, never by an environment variable alone.
GATE_RECORD_MIN_UNITS=0 why="is below the 500-unit floor" expect_check false "a floor below 500 without the test switch" "$CLONE" "$CAND"
GATE_RECORD_MIN_UNITS=499 why="is below the 500-unit floor" expect_check false "a floor of 499 without the test switch" "$CLONE" "$CAND"
SBO_OPS_TEST=1 GATE_RECORD_MIN_UNITS=0 why="a full gate passed $CAND" expect_check true "a floor below 500 under the test switch" "$CLONE" "$CAND"
GATE_RECORD_MIN_UNITS=500 why="a full gate passed $CAND" expect_check true "a floor of exactly 500" "$CLONE" "$CAND"
why=""
mkdir -p "$T/nojq"
ln -s "$(command -v git)" "$T/nojq/git"
(cd "$CLONE" && PATH="$T/nojq" "$BASH" "$SCRIPT" check "$CAND") >"$T/out" 2>"$T/err"
rc=$?
if [ $rc -eq 0 ] && [ "$(cat "$T/out")" = "gated=false" ] && has "jq missing"; then ok "check: no jq -> gated=false"; else
  bad "check without jq"
  show_io
fi

# ---------------------------------------------------------------- add-images

IMG_ORG="observer-org=sha256:$(printf 'a%.0s' {1..64})@reg.example/observer-org@sha256:$(printf 'b%.0s' {1..64})"
IMG_CLOUD="observer-cloud=sha256:$(printf 'c%.0s' {1..64})@reg.example/observer-cloud@sha256:$(printf 'd%.0s' {1..64})"
IMG_HARNESS="harness-gateway=sha256:$(printf 'e%.0s' {1..64})@reg.example/harness-gateway@sha256:$(printf 'f%.0s' {1..64})"

before=$(remote_tip "$CAND")
run "$CLONE" add-images "$CAND" "$IMG_ORG" "$IMG_CLOUD"
A1=$(remote_tip "$CAND")
if [ $rc -eq 0 ] && [ "$(tr -d '\n' <"$T/out")" = "$A1" ] && [ "$(parents "$A1")" = "$before" ] && [ "$(tree_names "$A1")" = "$FILES" ] &&
  [ "$(git -C "$CLONE" rev-parse "$A1:ledger.snapshot.tsv")" = "$(git -C "$CLONE" rev-parse "$before:ledger.snapshot.tsv")" ] &&
  [ "$(git -C "$CLONE" rev-parse "$A1:reports.txt")" = "$(git -C "$CLONE" rev-parse "$before:reports.txt")" ] &&
  [ "$(git -C "$CLONE" show "$A1:record.json" | jq -r '[.images[].name] | join(",")')" = "observer-cloud,observer-org" ] &&
  [[ $(tail -n1 "$T/log/gatedriver.log") == *"verb=add-images args=--record "*"--image $IMG_ORG --image $IMG_CLOUD"* ]] && clean_clone; then
  ok "add-images publishes a child commit with the images, the other two files unchanged"
else
  bad "add-images"
  show_io
fi
expect_check true "the record after add-images" "$CLONE" "$CAND"

run "$CLONE" add-images "$CAND" "$IMG_ORG"
if [ $rc -eq 0 ] && has "already lists" && [ "$(remote_tip "$CAND")" = "$A1" ]; then
  ok "add-images of images the record already lists publishes nothing"
else
  bad "add-images repeat"
  show_io
fi

run "$CLONE" add-images "$(fake 60)" "$IMG_ORG"
if [ $rc -eq 3 ] && has "no gate record" && [ -z "$(remote_tip "$(fake 60)")" ]; then ok "add-images refuses a commit with no record"; else
  bad "add-images without a record"
  show_io
fi

run "$CLONE" add-images "$CAND" "observer-org=latest@reg.example/observer-org:v1"
r1=$rc
run "$CLONE" add-images "$CAND"
r2=$rc
if [ "$r1 $r2" = "2 2" ] && [ "$(remote_tip "$CAND")" = "$A1" ]; then ok "add-images refuses a bad image spec and no image"; else bad "add-images usage: $r1 $r2"; fi

# An image with no registry copy: <name>=<id> needs --source ops-vm-build.
IMG_BUILT="observer-edge=sha256:$(printf '9%.0s' {1..64})"
run "$CLONE" add-images "$CAND" "$IMG_BUILT"
r1=$rc
run "$CLONE" add-images "$CAND" --source laptop "$IMG_BUILT"
r2=$rc
if [ "$r1 $r2" = "2 2" ] && grep -qF -- "--source" "$T/err" && [ "$(remote_tip "$CAND")" = "$A1" ]; then
  ok "add-images refuses an image with no @<ref> without --source ops-vm-build, and any other source"
else bad "add-images without a source: $r1 $r2"; fi
run "$CLONE" add-images "$CAND" --source ops-vm-build "$IMG_BUILT"
A2=$(remote_tip "$CAND")
if [ $rc -eq 0 ] && [ "$(parents "$A2")" = "$A1" ] &&
  [ "$(git -C "$CLONE" show "$A2:record.json" | jq -c '.images[] | select(.name == "observer-edge") | [.source, (.ref // "none")]')" = '["ops-vm-build","none"]' ] &&
  [[ $(tail -n1 "$T/log/gatedriver.log") == *"verb=add-images args=--record "*"--image-source ops-vm-build --image $IMG_BUILT"* ]] && clean_clone; then
  ok "add-images --source ops-vm-build records the image with its source and no reference"
else
  bad "add-images --source ops-vm-build"
  show_io
fi

# ---------------------------------------------------------------- show

run "$CLONE" show "$CAND"
if [ $rc -eq 0 ] && [ "$(jq -r .sha "$T/out")" = "$CAND" ] && [ "$(jq '.images | length' "$T/out")" = 3 ]; then ok "show prints the published record"; else
  bad "show"
  show_io
fi
run "$CLONE" show "$(fake 61)"
if [ $rc -eq 3 ] && has "no gate record"; then ok "show refuses a commit with no record"; else
  bad "show without a record"
  show_io
fi

# ---------------------------------------------------------------- the race

# Last: it leaves the stub's record on origin.
STUB_RACE=1 run "$CLONE" add-images "$CAND" "$IMG_HARNESS"
if [ $rc -eq 3 ] && has "refused" && [ "$(remote_tip "$CAND")" = "$(cat "$T/log/race.commit")" ] && clean_clone; then
  ok "add-images refuses a non-fast-forward when the record moved meanwhile (never forced)"
else
  bad "add-images race"
  show_io
fi

echo "gate-record.sh: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
