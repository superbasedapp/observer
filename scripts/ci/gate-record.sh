#!/usr/bin/env bash
# gate-record.sh: the one gate record per commit (operator ruling L-145).
#
# A gate record is the evidence that a full gate of one commit passed: every
# unit the gate schedules and every host check green, for that exact commit.
# It is unsigned. It lives on origin as refs/gate-records/<sha>, a commit
# whose tree is exactly record.json, ledger.snapshot.tsv and reports.txt; the
# first publish is a commit with no parent, and adding the release's image
# ids makes a child commit, so the ref's history shows what was added when.
# Anyone who can push that ref can make GitHub skip the covered jobs of the
# commit, so the record is as trustworthy as push access to origin. GitHub
# skips the jobs in scripts/ci/gate-coverage.tsv on `check`'s gated=true, and
# production rolls a release's images only when the record of its commit
# lists their ids. Design: docs/plans/ci-github-only-what-needs-github-
# 2026-11-21.md section 11 (the shard report, 9.2; `gatedriver reports`, 9.4).
#
#   build <sha> [--no-push] [--force] [--omit-scope all|distro]
#               [--adopt-legacy] [--runner <testrunner>]
#               [--gatedriver <gatedriver>] [--base <base sha> | --completed]
#     Run on WSL or in a cloud session, in a clone whose origin holds the
#     shard reports. Fetches the report branches
#     claude/gate-results/<sha10>/<name> (refuses with none, or with one
#     whose tree has no gate-results/<name>/report.json), checks <sha> out
#     in a temporary worktree (removed on exit), lists there the units a
#     full gate of that commit schedules (`testrunner gate --full
#     --omit-scope <scope> --list-units` with a fresh --home), extracts each
#     branch's gate-results/<name>/ and runs `gatedriver reports` over them,
#     then publishes the record (see above). --no-push builds the record
#     commit, prints its id and stops. A published record is never replaced
#     without --force, and then the new commit's parent is the old one.
#     --omit-scope all (the default) is the release gate: a record of scope
#     release, the only scope GitHub skips jobs on; it requires the
#     candidate's scripts/ci/gate-host-checks.tsv. --omit-scope distro is
#     the editions-only gate: a record of scope gate, which production
#     accepts and GitHub never skips on; no host check is expected of it.
#     The testrunner and gatedriver run in the candidate's worktree, by
#     default `go run ./tools/testrunner` and `go run ./tools/gatedriver`
#     from the candidate's own tree. A commit older than `testrunner gate
#     --list-units` and `gatedriver reports` needs binaries built from a
#     newer checkout: --runner <path> and --gatedriver <path>, or
#     $TESTRUNNER and $GATEDRIVER (a command line, split on spaces).
#     --adopt-legacy also takes report branches in the layout used before
#     gate-shard.sh (a commit holding gate-results/<dir>/ledger.tsv, with
#     summary.md and env.txt beside it, and no report.json): the ledger is
#     copied unchanged and a report.json is derived from it (shard from the
#     branch name, shard-<i>-of-<n> or rerun-<name>; scope and omit scope
#     from --omit-scope, which the person running build asserts for those
#     runs; verdict GATE FAIL when a unit's latest row of <sha> is not green;
#     host class wsl when env.txt, or with no env.txt summary.md, mentions
#     WSL, else cloud; modes from the "gate modes:" line of the branch's
#     testrunner log (any file beside the ledger, gate.log or gate.log.gz by
#     convention), which must hold exactly one: a branch without it, or
#     with two, is refused, since the verifier checks every testrunner
#     report of the commit ran the same switches). reports.txt names each adopted branch and its commit.
#     A failed row that a later row of another report passed (a rerun-<name>
#     report of the failed units) is accepted and listed in reports.txt
#     (gatedriver reports, rule 4).
#     --base <B> builds a carried record (mode carried; tools/testrunner/
#     carry): the reports of <sha> are the carried shards gate-shard.sh
#     --base <B> ran, and every unit they did not have to run is carried
#     from B's own full gate. The builder never trusts the shards'
#     selection: it fetches B's report branches claude/gate-results/<B10>/*,
#     lists B's units in a worktree of B (gate --full --list-units), lists
#     <sha>'s must-run units itself (gate --rerun-failed-from <B>
#     --base-ledger <each of B's ledgers> --list-units), and establishes the
#     facts with git (B an ancestor of <sha>, the changed file count) and
#     cipkgs (affected --carry B <sha> answering ALL; $CIPKGS, default
#     `go run ./scripts/ci/cipkgs`, run in the worktree of <sha>). gatedriver
#     reports --base then refuses unless B's reports are a complete full gate
#     of B (no carried report: a second fix carries from the same B with the
#     cumulative diff), every must-run unit is green at <sha> and every other
#     expected unit green at B, and refuses the carried form outright when
#     the affected rule answers ALL or the diff has more than 300 files, a
#     generated bundle (webapp/dist, webcloud/dist) counted once (run
#     the full gate). Before any of that it refuses a base that fails the
#     base rule check also asks (operator ruling L-439): B's published
#     record a complete passing gate of mode full and of this scope (never a
#     carried record: a carried chain is one level deep), B an ancestor of
#     <sha>, the diff B..<sha> touching none of the gate's own tooling
#     (tools/testrunner, tools/gatedriver, scripts/ci, a go.mod or go.sum,
#     go.work, .golangci.yml: carry_frozen_re), and B at or after the latest
#     release tag reachable from <sha>. The verifier gets B's record
#     (--base-record) and refuses B's report branches unless their merged
#     rows are the ones that record's ledger_digest names. The affected rule
#     is asked as `cipkgs affected --carry` (precise.go's fail-safe carry
#     rules). ledger.snapshot.tsv keeps each row's real commit;
#     reports.txt names B's and <sha>'s report branches, and lists the
#     skip record: each unit of the full listing the carried selection
#     left out, with its reason (testrunner gate --list-skipped). A <sha> older than
#     carried gates needs --runner <a testrunner built from a newer checkout>.
#     Host checks carry too, when the change cannot reach them (v1.49.0):
#     the builder hands gatedriver the diff's paths (--changed-paths), and a
#     host check whose reads column (scripts/ci/gate-host-checks.tsv at
#     <sha>) declares what it reads, none of it matched by a changed path,
#     takes its green row from B's host report; one that declares nothing
#     (-), is matched, or has no green row at B needs a host report of
#     <sha> (gate-shard.sh --host-only --base B runs exactly those).
#     Operator ruling L-445 lets B's full gate have failed: when B has no
#     passing record but has a completed one (see --completed), the base rule
#     takes that instead, and the carried record must run every unit that
#     failed at B again and pass it (the carried selection already holds
#     every unit not green at B). Its record then says base_verdict
#     "GATE FAIL" and lists each such unit in base_failed with its result at
#     B (fail) and at <sha> (pass); reports.txt lists them too.
#     --completed builds the completed record of <sha> instead (L-445): its
#     full gate's reports (never carried shards) must cover every expected
#     unit with pass, env_known or fail, at least one fail and no not_run or
#     infra_failed (a unit a later rerun report passed counts as passed).
#     No host check is expected of it (its host checks never carry: a
#     completed record's base rows are not a passing gate's); a
#     host report of <sha> that is there is merged like any other, so a
#     failed host check is one of its failed units (and, never in a later
#     commit's testrunner listing, refuses any carry from it) and a not_run
#     one makes the gate incomplete. The
#     record says mode full, verdict "GATE FAIL", and lists the failed units;
#     it is published at refs/gate-records-completed/<sha>, a namespace no
#     reader of a passing record reads, and check and production refuse it
#     as a record of <sha> (its verdict). Its one use is as the base of a
#     carried record. Not with --base or --adopt-legacy.
#
#   check [<sha>] [--any-scope]
#     GitHub's question, asked by each workflow's first job: prints
#     gated=true or gated=false, appends the same line to $GITHUB_OUTPUT
#     when it is set, and explains on stderr. It never fails (exit 0) and
#     answers false on any doubt (no record, another commit, a failed or
#     partial gate, a malformed record, no jq). true needs version 1, this
#     sha, mode full, verdict GATE PASS, scope release, units_pass >=
#     $GATE_RECORD_MIN_UNITS (default 500; a value below 500 is refused
#     unless SBO_OPS_TEST=1, the test scripts' switch), units_expected > 0 and
#     units_pass + units_env_known >= units_expected, no failed unit, and mode full or
#     carried (operator ruling L-439, amending L-145: GitHub's job skip and
#     release.sh's gated verdict accept a carried record like a full one).
#     A carried record also needs its base (a full sha that is not <sha>) to
#     hold: the base's published record a complete passing gate of mode full
#     and the same scope (a carried chain is one level deep), or, for a
#     record with base_verdict "GATE FAIL" (L-445), the base's completed
#     record at refs/gate-records-completed/<base> whose failed units are
#     exactly the record's base_failed units, each listed as fail there and
#     pass here; the base an
#     ancestor of <sha>, the change touching none of the gate's own tooling
#     (carry_frozen_re), and at or after the latest release tag reachable
#     from <sha> (a tag on <sha> itself excepted); a shallow clone is
#     deepened to check it. --any-scope also accepts scope gate, the release
#     pipeline's question before it adds the image ids: production accepts
#     either scope. Needs only git and jq. <sha> defaults to $GITHUB_SHA.
#     On a true answer it also prints the record's modes (reports.txt: the
#     testrunner switch state every report ran with, and a carried record's
#     base_modes; build refuses reports of one commit that disagree).
#
#   add-images <sha> <name>=<id>[@<ref>] ... [--source ops-vm-build]
#              [--gatedriver <gatedriver>]
#     Adds image ids to the published record through `gatedriver
#     add-images` and pushes a child commit (fast-forward only; a record
#     that moved meanwhile is refused, run it again). <id> is the
#     linux/amd64 image id a host compares after `docker load`, <ref> the
#     registry reference by index digest. An image with no registry copy
#     (built on the ops VM by build-image.sh from a git archive of <sha>,
#     moved to the hosts as a `docker save` tar) is given as <name>=<id>
#     with --source ops-vm-build, the one build source a record knows; it
#     is recorded with that source and no reference, never an invented one.
#     A record that already lists them is left alone.
#
#   show <sha> [--completed]
#     Prints the published record.json (--completed: the completed record at
#     refs/gate-records-completed/<sha>).
#
#   base-check <sha> <base> [--omit-scope all|distro]
#     The base rule build --base applies (L-439, L-445), asked before any
#     shard runs: prints "ok" (exit 0) when <base> can be the base of a
#     carried record of <sha> (its published record a full record of its
#     scope, passing or completed; an ancestor; no gate tooling changed
#     since; at or after the latest release tag), else the reason (exit 1).
#     gate-shard.sh --plan asks it of each candidate it picks a base from,
#     so it never plans from a carried, failed or other-scope record that
#     build would refuse (v1.49.0 round 3, S4).
#
# Exit codes: 0 done; 2 usage; 3 refused (nothing published); anything else
# is the failing command's own.
set -uo pipefail

prog=gate-record
remote=origin

note() { echo "$prog: $*" >&2; }
die() {
  echo "$prog: $*" >&2
  exit 3
}
usage() {
  sed -n '/^#   build /,/^# is the failing/p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

is_sha() { [[ $1 =~ ^[0-9a-f]{40}$ ]]; }

# gate_floor: the fewest passing units a gate record may carry (the README's
# 500, record-check's --min-units default).
gate_floor=500

# min_units: prints the passing-unit floor, $GATE_RECORD_MIN_UNITS (default
# gate_floor), or prints why it is refused and fails: a value that is not a
# number, or one below gate_floor outside the test scripts (SBO_OPS_TEST=1,
# set by test-gate-record.sh only), since a lower floor would let a
# near-empty gate count as passing (Fable review of v1.47.0, finding 7).
min_units() {
  local m=${GATE_RECORD_MIN_UNITS:-$gate_floor}
  if ! [[ $m =~ ^[0-9]{1,9}$ ]]; then
    echo "GATE_RECORD_MIN_UNITS='$m' is not a number"
    return 1
  fi
  if [ "$((10#$m))" -lt "$gate_floor" ] && [ "${SBO_OPS_TEST:-}" != 1 ]; then
    echo "GATE_RECORD_MIN_UNITS=$m is below the $gate_floor-unit floor (only the test scripts may lower it)"
    return 1
  fi
  echo "$((10#$m))"
}

# carry_frozen_re: the paths a carried record's change B..H may not touch
# (review round 1, finding 1). The carried selection, its verifier and the
# affected rule run from H's own tree (go run ./tools/testrunner,
# ./tools/gatedriver, ./scripts/ci/cipkgs, scripts/ci/gate-commands.tsv,
# under H's go.mod, go.sum and .golangci.yml), so a change to any of them
# could narrow its own gate: such a change gets a full gate. Fixed shell
# logic, never a rule H's Go code decides. The same pattern, byte for byte,
# is in deploy/saas-ovh/ops/bin/fetch-release.sh (pinned by
# tests/invariant TestGateRecordCarryFrozenPathsAgree). Matched against
# `git diff --name-only --no-renames -z B H` (a rename shows both paths; -z
# keeps a path unquoted).
carry_frozen_re='^(tools/testrunner/|tools/gatedriver/|scripts/ci/)|(^|/)go\.(mod|sum)$|^go\.work(\.sum)?$|^\.golangci\.ya?ml$'

# carry_frozen_paths <base> <sha>: prints the first few changed paths of
# <base>..<sha> that carry_frozen_re matches (nothing when none); exits 1
# when the diff cannot be read (an unreadable diff refuses).
carry_frozen_paths() {
  local out
  out=$(git diff --name-only --no-renames -z "$1" "$2" | tr '\0' '\n') || return 1
  printf '%s\n' "$out" | CARRY_FROZEN_RE=$carry_frozen_re awk '$0 ~ ENVIRON["CARRY_FROZEN_RE"] { if (n < 5) print; n++ }' | paste -sd' ' -
}

# jq_defs: the jq definitions record_verdict and completed_verdict share.
# basefailed is why a carried record's base_verdict and base_failed do not
# agree (operator ruling L-445; "" when they do): both absent (a passing
# base), or base_verdict "GATE FAIL" with a non-empty list sorted by unit,
# each once, each {unit, base_result "fail", head_result "pass"}.
# failedlist is the same of a completed record's failed list: non-empty,
# sorted, each once, each {unit, result "fail"}, as long as units_failed.
# The Go twins are record.badBaseFailed and record.badFailed.
jq_defs='
  def unitok: (type == "string") and test("\\A\\S{1,512}\\z");
  def basefailed:
    (.base_verdict // "") as $v | (.base_failed // []) as $f |
    if ($v | type) != "string" or ($v != "" and $v != "GATE FAIL") then "base_verdict \($v | tojson), want \"GATE FAIL\" or none"
    elif ($f | type) != "array" then "base_failed is not an array"
    elif $v == "" and ($f | length) > 0 then "\($f | length) base_failed unit(s) with no base_verdict"
    elif $v != "" and ($f | length) == 0 then "base_verdict \"GATE FAIL\" names no base_failed unit"
    elif ($f | any(.[]; (type != "object") or ((.unit | unitok) | not) or .base_result != "fail" or .head_result != "pass")) then "a base_failed entry is not {unit, base_result \"fail\", head_result \"pass\"}"
    elif ($f | map(.unit)) != ($f | map(.unit) | unique) then "base_failed units not sorted and unique"
    else "" end;
  def failedlist:
    (.failed // []) as $f |
    if ($f | type) != "array" or ($f | length) == 0 then "no failed unit: a gate whose units all passed has a passing record, not a completed one"
    elif .units_failed != ($f | length) then "units_failed \(.units_failed | tojson), but \($f | length) failed unit(s) listed"
    elif ($f | any(.[]; (type != "object") or ((.unit | unitok) | not) or .result != "fail")) then "a failed entry is not {unit, result \"fail\"} (a not_run or infra_failed unit means the gate did not complete)"
    elif ($f | map(.unit)) != ($f | map(.unit) | unique) then "failed units not sorted and unique"
    else "" end;
'

# completed_verdict <file> <sha> <scope> <min units>: prints "ok", or the
# first reason the file is not a completed record of <sha> of <scope>
# (operator ruling L-445; nothing when it is not JSON): version 1, mode full
# and no base, verdict GATE FAIL, the failed list (failedlist), source
# shard-reports, units_expected > 0 covered by pass + env_known + failed, at
# least <min> passing units, no image. The Go twin is record.CheckCompleted.
completed_verdict() {
  jq -r --arg sha "$2" --arg scope "$3" --argjson min "$4" "$jq_defs"'
    def num(f): (f | type) == "number";
    if type != "object" then "record.json is not a JSON object"
    elif .version != 1 then "version \(.version | tojson), want 1"
    elif .sha != $sha then "it is the record of \(.sha | tojson), not of \($sha)"
    elif .mode != "full" then "mode \(.mode | tojson), want \"full\" (a carried chain is one level deep)"
    elif (.base // null) != null or (.base_verdict // null) != null or (.base_failed // null) != null then "a completed record names a base"
    elif .verdict != "GATE FAIL" then "verdict \(.verdict | tojson), want \"GATE FAIL\""
    elif failedlist != "" then failedlist
    elif .source != "shard-reports" then "source \(.source | tojson), want \"shard-reports\""
    elif .scope != $scope then "scope \(.scope | tojson), want \($scope)"
    elif (num(.units_pass) and num(.units_expected) and num(.units_env_known // 0) and num(.units_failed)) | not then "units_pass, units_env_known, units_failed or units_expected is not a number"
    elif .units_expected <= 0 then "units_expected \(.units_expected), want more than 0"
    elif .units_pass + (.units_env_known // 0) + .units_failed < .units_expected then "\(.units_pass) pass + \(.units_env_known // 0) env_known + \(.units_failed) failed cover fewer than the \(.units_expected) expected units: the gate did not complete"
    elif .units_pass < $min then "\(.units_pass) passing units, fewer than \($min)"
    elif ((.images // []) | length) != 0 then "a completed record names images"
    else "ok" end' "$1" 2>/dev/null
}

# base_kinds: the base table (L-439, L-445), one row per kind of base:
# <kind> <the ref namespace its record is published under> <the verdict
# function that judges it>. A passing base ("full") has a passing full
# record; a completed base ("completed") a completed record. The Go twin is
# record.baseKinds.
base_kinds='full refs/gate-records record_full_base
completed refs/gate-records-completed completed_verdict'

# record_full_base <file> <base> <scope> <min>: record_verdict of a passing
# full record of <base> of <scope> (base_verdict's row for a passing base).
record_full_base() { record_verdict "$1" "$2" "[\"$3\"]" "$4" '["full"]'; }

# record_verdict <file> <sha> <scopes json> <min units> <modes json>:
# prints "ok", or the first reason the record is not a complete passing gate
# of <sha> (nothing when the file is not JSON). The one definition of a good
# record, for check and for build's closing summary. A carried record must
# name its base (a full sha that is not <sha>) and count its carried units.
record_verdict() {
  jq -r --arg sha "$2" --argjson scopes "$3" --argjson min "$4" --argjson modes "$5" "$jq_defs"'
    def num(f): (f | type) == "number";
    if type != "object" then "record.json is not a JSON object"
    elif .version != 1 then "version \(.version | tojson), want 1"
    elif .sha != $sha then "it is the record of \(.sha | tojson), not of \($sha)"
    elif (.mode as $m | $modes | any(.[]; . == $m) | not) then "mode \(.mode | tojson), want \($modes | map(tojson) | join(" or "))"
    elif .mode == "carried" and ((.base | type) != "string" or (.base | test("^[0-9a-f]{40}$") | not) or .base == $sha) then "a carried record whose base \(.base | tojson) is not another full commit sha"
    elif .mode == "carried" and (num(.units_carried // 0) | not) then "units_carried is not a number"
    elif .mode != "carried" and (.base // null) != null then "a \(.mode | tojson) record names a base"
    elif .mode != "carried" and ((.base_verdict // null) != null or (.base_failed // null) != null) then "a \(.mode | tojson) record names a base_verdict or base_failed"
    elif .mode == "carried" and (basefailed != "") then basefailed
    elif .verdict != "GATE PASS" then "verdict \(.verdict | tojson), want \"GATE PASS\""
    elif (.units_failed // 0) != 0 or (.failed // null) != null then "a passing record names failed units (units_failed \(.units_failed // 0 | tojson))"
    elif (.scope as $s | $scopes | any(.[]; . == $s) | not) then "scope \(.scope | tojson), want \($scopes | join(" or "))"
    elif (num(.units_pass) and num(.units_expected) and num(.units_env_known // 0)) | not then "units_pass, units_env_known or units_expected is not a number"
    elif .units_pass < $min then "\(.units_pass) passing units, fewer than \($min)"
    elif .units_expected <= 0 then "units_expected \(.units_expected), want more than 0"
    elif .units_pass + (.units_env_known // 0) < .units_expected then "\(.units_pass) pass + \(.units_env_known // 0) env_known cover fewer than the \(.units_expected) expected units"
    else "ok" end' "$1" 2>/dev/null
}

# base_verdict <sha> <base> <scope> <min units> <dir> <tag ns> <kind>
# [<head record>]: prints "ok", or the first reason <base> cannot be the
# base of a carried record of <sha> (operator rulings L-439 and L-445,
# GATE-CARRY-1). <kind> is a row of base_kinds (full: a passing base;
# completed: a base whose full gate completed with failures), or "any" for
# build, which takes the passing record when there is one and else the
# completed one; the kind taken is written to <dir>/base-kind and the
# record to <dir>/base-record.json. The base's record, fetched to its
# namespace, must be of mode full (never carried: a carried chain is one
# level deep), of <base> and of <scope>, and pass its kind's verdict
# function; with a <head record> of kind completed, the head's base_failed
# units must be exactly the completed record's failed units. <base> must be
# an ancestor of <sha>; the change <base>..<sha> may not touch the gate's
# own tooling (carry_frozen_re; an unreadable diff refuses); and every
# release tag (v<digit>..., pre-releases included) reachable from <sha>,
# other than a tag on <sha> itself, must be reachable from <base>: the base
# is at or after the latest release, so the first gate after a release is a
# full one. Tags are fetched into <tag ns>/ (never over the clone's own
# tags). Needs the history between them: the caller unshallows first.
base_verdict() {
  local sha=$1 base=$2 scope=$3 min=$4 d=$5 tns=$6 want=$7 head=${8:-} why own missing
  local kind="" bns="" fn="" k n f
  while read -r k n f; do
    case $want in "$k" | any) ;; *) continue ;; esac
    if git fetch --quiet --no-tags "$remote" "+$n/$base:$n/$base" 2>/dev/null; then
      kind=$k bns=$n fn=$f
      break
    fi
  done <<<"$base_kinds"
  if [ -z "$kind" ]; then
    case $want in
      completed) echo "the base $base has no completed record (refs/gate-records-completed/$base on $remote): a carried record whose base_verdict is GATE FAIL needs one" ;;
      *) echo "the base $base has no gate record (refs/gate-records/$base on $remote, nor a completed record at refs/gate-records-completed/$base): a carried record's base must have a full record" ;;
    esac
    return 0
  fi
  printf '%s\n' "$kind" >"$d/base-kind"
  git show "$bns/$base:record.json" >"$d/base-record.json" 2>/dev/null || {
    echo "$bns/$base has no record.json"
    return 0
  }
  why=$("$fn" "$d/base-record.json" "$base" "$scope" "$min")
  [ -n "$why" ] || why="record.json is not valid JSON"
  if [ "$why" != ok ]; then
    echo "the base's $kind record ($bns/$base) is not a $kind gate of $base of scope $scope: $why (a carried record's base must be a full record; a carried chain is one level deep)"
    return 0
  fi
  if [ "$kind" = completed ] && [ -n "$head" ]; then
    if ! jq -e -n --slurpfile h "$head" --slurpfile b "$d/base-record.json" \
      '($h[0].base_failed | map([.unit, .base_result])) == ($b[0].failed | map([.unit, .result]))' >/dev/null 2>&1; then
      echo "the record's base_failed units are not the failed units of the base's completed record ($bns/$base)"
      return 0
    fi
  fi
  if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    git fetch --quiet --no-tags "$remote" "$base" 2>/dev/null || true
  fi
  git cat-file -e "$base^{commit}" 2>/dev/null || {
    echo "the base $base is not in this clone and $remote would not serve it"
    return 0
  }
  git cat-file -e "$sha^{commit}" 2>/dev/null || {
    echo "$sha is not in this clone"
    return 0
  }
  git merge-base --is-ancestor "$base" "$sha" || {
    echo "the base $base is not an ancestor of $sha"
    return 0
  }
  local frozen
  frozen=$(carry_frozen_paths "$base" "$sha") || {
    echo "cannot read the diff $base..$sha (git diff --name-only)"
    return 0
  }
  if [ -n "$frozen" ]; then
    echo "the change $base..$sha touches the gate's own tooling ($frozen): the carried selection and its verifier run from this tree, so a change to tools/testrunner, tools/gatedriver, scripts/ci, a go.mod or go.sum, go.work or .golangci.yml gets a full gate"
    return 0
  fi
  git fetch --quiet --no-tags "$remote" "+refs/tags/v*:$tns/v*" 2>/dev/null || {
    echo "cannot fetch the release tags (refs/tags/v*) from $remote"
    return 0
  }
  # tags <option> <commit>: the release tag names under $tns/, sorted; exits
  # non-zero when git cannot list them (never an empty list on an error:
  # an empty list of H's tags would pass the rule).
  tags() {
    local out
    out=$(git for-each-ref --format='%(refname)' "$1" "$2" "$tns/") || return 1
    printf '%s\n' "$out" | sed "s#^$tns/##" | awk '/^v[0-9]/' | sort
  }
  local htags btags
  own=$(tags --points-at "$sha") || {
    echo "cannot list the release tags on $sha"
    return 0
  }
  htags=$(tags --merged "$sha") || {
    echo "cannot list the release tags reachable from $sha"
    return 0
  }
  btags=$(tags --merged "$base") || {
    echo "cannot list the release tags reachable from the base $base"
    return 0
  }
  missing=$(comm -23 <(printf '%s\n' "$htags" | awk 'NF') <(printf '%s\n' "$btags" | awk 'NF') |
    comm -23 - <(printf '%s\n' "$own" | awk 'NF') | paste -sd' ' -)
  if [ -n "$missing" ]; then
    echo "the release tag(s) $missing are reachable from $sha but not from the base $base: a carried record's base must be at or after the latest release tag reachable from its commit (the first gate after a release is a full one)"
    return 0
  fi
  echo ok
}

# ---------------------------------------------------------------- check

answer() {
  echo "gated=$1"
  if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "gated=$1" >>"$GITHUB_OUTPUT"; fi
  echo "$prog: $2" >&2
  exit 0
}

# check_cleanup: check's EXIT trap; its temporary directory and the tag
# refs base_verdict fetched.
check_tmp="" check_tns=""
check_cleanup() {
  if [ -n "$check_tns" ]; then
    git for-each-ref --format='%(refname)' "$check_tns/" 2>/dev/null | while read -r r; do
      git update-ref -d "$r" >/dev/null 2>&1 || true
    done
  fi
  if [ -n "$check_tmp" ]; then rm -rf "$check_tmp"; fi
}

cmd_check() {
  local sha="" scopes='["release"]' modes='["full","carried"]' a
  for a in "$@"; do
    case $a in
      --any-scope) scopes='["release","gate"]' ;;
      *)
        if [ -n "$sha" ]; then answer false "unexpected argument '$a'; every job runs here"; fi
        sha=$a
        ;;
    esac
  done
  sha=${sha:-${GITHUB_SHA:-}}
  local min
  is_sha "$sha" || answer false "no full commit sha given; every job runs here"
  min=$(min_units) || answer false "$min; every job runs here"
  if ! command -v git >/dev/null || ! command -v jq >/dev/null; then answer false "git or jq missing; every job runs here"; fi

  local ref="refs/gate-records/$sha" depth=()
  # A shallow clone (GitHub's checkout) fetches the record alone; a full
  # clone (a developer's, release.sh's) fetches its few commits rather than
  # gaining a .git/shallow entry for them.
  if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = true ]; then depth=(--depth=1); fi
  git fetch --quiet --no-tags ${depth[@]+"${depth[@]}"} "$remote" "+$ref:$ref" 2>/dev/null ||
    answer false "no gate record for $sha ($ref on $remote); every job runs here"
  local tmp
  tmp=$(mktemp -d) || answer false "mktemp failed; every job runs here"
  check_tmp=$tmp check_tns="refs/gate-record-tmp/check-$$-${RANDOM}"
  trap check_cleanup EXIT
  git show "$ref:record.json" >"$tmp/record.json" 2>/dev/null ||
    answer false "$ref has no record.json; every job runs here"
  local why
  why=$(record_verdict "$tmp/record.json" "$sha" "$scopes" "$min" "$modes")
  [ -n "$why" ] || why="record.json is not valid JSON"
  [ "$why" = ok ] || answer false "the gate record of $sha is not a complete passing gate of it: $why; every job runs here"
  if [ "$(jq -r '.mode' "$tmp/record.json")" = carried ]; then
    # A carried record (L-439) counts like a full one when its base holds:
    # the base's own full record and the history between them. A shallow
    # clone (GitHub's checkout) is deepened to answer that.
    if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = true ]; then
      git fetch --quiet --no-tags --unshallow "$remote" "$sha" 2>/dev/null ||
        answer false "cannot deepen this shallow clone to check the carried record's base; every job runs here"
    fi
    if ! git cat-file -e "$sha^{commit}" 2>/dev/null; then
      git fetch --quiet --no-tags "$remote" "$sha" 2>/dev/null || true
    fi
    # The record's base_verdict picks the base's kind (L-445): none, a
    # passing base; "GATE FAIL", a completed one (record_verdict has
    # already refused any other value).
    local kind=full
    if [ "$(jq -r '.base_verdict // ""' "$tmp/record.json")" = "GATE FAIL" ]; then kind=completed; fi
    why=$(base_verdict "$sha" "$(jq -r '.base' "$tmp/record.json")" "$(jq -r '.scope' "$tmp/record.json")" "$min" "$tmp" "$check_tns" "$kind" "$tmp/record.json")
    [ "$why" = ok ] || answer false "the carried gate record of $sha does not hold: ${why:-its base could not be checked}; every job runs here"
  fi
  # The switch state the record's reports ran with (reports.txt "modes" and,
  # carried, "base_modes"; gatedriver reports refused reports that
  # disagreed; GATE-SPEED-1, v1.49.0 round 3 B3). A record built before
  # them says unrecorded.
  local modes
  modes=$(git show "$ref:reports.txt" 2>/dev/null | awk -F '\t' '$1 == "modes" || $1 == "base_modes" { printf "%s%s %s", (n++ ? "; " : ""), $1, $2 }')
  echo "$prog: modes: ${modes:-unrecorded}" >&2
  answer true "$(jq -r '(if .mode == "carried" then "a gate carried from \(.base) (\(.units_carried // 0) units carried" + (if (.base_failed // []) | length > 0 then "; its full gate failed \(.base_failed | map(.unit) | join(" ")), each run again here and passed" else "" end) + ")" else "a full gate" end) + " passed \(.sha) (scope \(.scope), \(.units_pass) pass + \(.units_env_known // 0) env_known of \(.units_expected) expected units; \(.driver // "?"), \(.gated_at // "?")"' "$tmp/record.json"); the jobs in scripts/ci/gate-coverage.tsv are skipped"
}

# ---------------------------------------------------------------- helpers

tmp=""
ns=""
wt=""
bwt=""
cleanup() {
  # Only this run's worktrees are removed; never `git worktree prune`, which
  # would also drop every other worktree whose path this OS cannot see (a
  # Windows worktree seen from WSL).
  local w
  for w in "$wt" "$bwt"; do
    if [ -n "$w" ] && [ -d "$w" ]; then
      git worktree remove --force "$w" >/dev/null 2>&1 ||
        echo "$prog: could not remove the temporary worktree $w; remove it with git worktree remove --force" >&2
    fi
  done
  if [ -n "$ns" ]; then
    git for-each-ref --format='%(refname)' "$ns/" 2>/dev/null | while read -r r; do
      git update-ref -d "$r" >/dev/null 2>&1 || true
    done
  fi
  if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
}

setup() {
  git rev-parse --git-dir >/dev/null 2>&1 || die "not inside a git repository"
  command -v jq >/dev/null || die "jq is required"
  local root
  root=$(git rev-parse --show-toplevel) || die "no work tree (a bare repository?)"
  cd "$root" || die "cannot cd to $root"
  tmp=$(mktemp -d) || die "mktemp failed"
  ns="refs/gate-record-tmp/$$-${RANDOM}"
  trap cleanup EXIT
  trap 'exit 130' INT TERM
}

# rec_ns: the namespace build, show and add-images publish and read under:
# refs/gate-records (a passing record), or refs/gate-records-completed for
# build --completed and show --completed (L-445).
rec_ns=refs/gate-records

# record_tip <sha>: prints the commit id of the published record of <sha>
# (under rec_ns), nothing when there is none; refuses when origin cannot be
# asked.
record_tip() {
  local out rc
  out=$(git ls-remote --exit-code "$remote" "$rec_ns/$1")
  rc=$?
  case $rc in
    0) printf '%s\n' "${out%%[[:space:]]*}" ;;
    2) ;;
    *) die "cannot list $rec_ns/$1 on $remote (git ls-remote exit $rc)" ;;
  esac
}

# fetch_record <sha>: fetches the published record into the temporary
# namespace and prints that local ref; refuses when there is none.
fetch_record() {
  local tip
  tip=$(record_tip "$1") || exit $?
  [ -n "$tip" ] || die "no gate record for $1 ($rec_ns/$1 on $remote)"
  git fetch --quiet --no-tags "$remote" "+$rec_ns/$1:$ns/record" ||
    die "cannot fetch $rec_ns/$1 from $remote"
  printf '%s\n' "$ns/record"
}

# ensure_ident: commit-tree needs an identity; a CI runner has none.
ensure_ident() {
  if ! git var GIT_COMMITTER_IDENT >/dev/null 2>&1 || ! git var GIT_AUTHOR_IDENT >/dev/null 2>&1; then
    export GIT_AUTHOR_NAME=gate-record GIT_AUTHOR_EMAIL=gate-record@localhost
    export GIT_COMMITTER_NAME=gate-record GIT_COMMITTER_EMAIL=gate-record@localhost
  fi
}

# record_commit <record blob> <ledger blob> <reports blob> <message> [parent]:
# writes the record commit (its tree exactly the three files) and prints its
# id.
record_commit() {
  local tree
  tree=$(printf '100644 blob %s\tledger.snapshot.tsv\n100644 blob %s\trecord.json\n100644 blob %s\treports.txt\n' \
    "$2" "$1" "$3" | git mktree) || die "git mktree failed"
  ensure_ident
  if [ -n "${5:-}" ]; then
    git commit-tree "$tree" -p "$5" -m "$4"
  else
    git commit-tree "$tree" -m "$4"
  fi
}

# push_record <sha> <commit>: a plain push, never forced. Creating the ref
# works once; afterwards only a child of the current tip is accepted, so a
# record that moved since it was read is refused, not overwritten.
push_record() {
  git push --quiet "$remote" "$2:$rec_ns/$1" ||
    die "$remote refused $rec_ns/$1 -> $2 (the record was published or changed meanwhile?); nothing replaced"
  note "$rec_ns/$1 -> $2"
}

# split_cmd <var> <command line>: the words of a command line, into <var>.
split_cmd() {
  local -n _words=$1
  read -r -a _words <<<"$2"
}

# ---------------------------------------------------------------- build

# legacy_modes <ref> <dir>: the testrunner's switch state ("race=...
# omit_vet=... build_path=... db_clone=..."; units.Modes) from the "gate
# modes:" lines of every file in <dir> of a report branch but its ledger
# (the rerun's log, plain or .gz), one distinct value per line. Prints
# nothing when no file has one.
legacy_modes() {
  local ref=$1 dir=$2 p
  git ls-tree -r --name-only "$ref" "$dir/" 2>/dev/null | while IFS= read -r p; do
    case $p in
      */ledger.tsv) continue ;;
      *.gz) git cat-file blob "$ref:$p" | gzip -dc 2>/dev/null || true ;;
      *) git cat-file blob "$ref:$p" ;;
    esac
  done | { grep -aoE 'gate modes: race=[a-z]+ omit_vet=[a-z]+ build_path=[a-z]+ db_clone=[a-z]+' || true; } |
    sed 's/^gate modes: //' | sort -u
}

# adopt_legacy <ref> <branch> <leaf> <sha> <scope> <dest> <modes>: writes the
# report directory <dest> from a report branch of the layout before
# gate-shard.sh (gate-results/<dir>/ledger.tsv, no report.json): the ledger
# unchanged, summary.md and env.txt when present, and report.json derived
# from them (contract 9.2). report.json carries the run's modes (the "gate
# modes:" line the testrunner logs, read from the branch's log by
# legacy_modes), so gatedriver reports can check them against the shards
# gate-shard.sh built (ModesAgree; v1.49.0 round 4, S-a: a flaky unit's
# rerun report beside recorded shards had none and was refused). <modes> is
# "required" for a report of the commit being recorded (a new record: no
# modes line, or two different ones, is refused, and so is a rerun of host
# checks only, which gate-shard.sh --host-only --only reruns) or "optional"
# for a base's legacy rerun report (v1.48.x reports predate the line).
# Prints the directory it read. Dies on anything else.
adopt_legacy() {
  local ref=$1 branch=$2 leaf=$3 sha=$4 scope=$5 dest=$6 want_modes=${7:?adopt_legacy: required or optional}
  local dirs=() d shard rscope host_class=cloud f
  mapfile -t dirs < <(git ls-tree --name-only "$ref" gate-results/ 2>/dev/null)
  [ ${#dirs[@]} -eq 1 ] || die "report branch $branch: --adopt-legacy wants exactly one directory under gate-results/, found ${#dirs[@]}"
  d=${dirs[0]}
  git cat-file -e "$ref:$d/ledger.tsv" 2>/dev/null || die "report branch $branch has neither gate-results/$leaf/report.json nor $d/ledger.tsv"
  if [[ $leaf =~ ^shard-([1-9][0-9]*)-of-([1-9][0-9]*)$ ]]; then
    shard="${BASH_REMATCH[1]}/${BASH_REMATCH[2]}"
  elif [[ $leaf =~ ^rerun-[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    shard=rerun
  else
    die "report branch $branch: '$leaf' is neither shard-<i>-of-<n> nor rerun-<name>, so --adopt-legacy cannot name its shard"
  fi
  rscope=release
  [ "$scope" = all ] || rscope=gate
  mkdir -p "$dest"
  git show "$ref:$d/ledger.tsv" >"$dest/ledger.tsv" || die "cannot read $d/ledger.tsv from $branch"
  for f in summary.md env.txt; do
    if git cat-file -e "$ref:$d/$f" 2>/dev/null; then git show "$ref:$d/$f" >"$dest/$f"; fi
  done
  if [ -f "$dest/env.txt" ]; then
    if grep -qiE 'microsoft|wsl' "$dest/env.txt"; then host_class=wsl; fi
  elif [ -f "$dest/summary.md" ] && grep -qE 'WSL' "$dest/summary.md"; then
    host_class=wsl
  fi
  # The rows of <sha> (8 fields, file order) decide the derived fields.
  local rows="$tmp/adopt.rows"
  awk -F '\t' -v s="$sha" '!/^#/ && NF == 8 && $2 == s' "$dest/ledger.tsv" >"$rows"
  [ -s "$rows" ] || die "report branch $branch: $d/ledger.tsv has no row of $sha"
  local modes nmodes
  modes=$(legacy_modes "$ref" "$d")
  nmodes=$(printf '%s' "$modes" | awk 'NF { n++ } END { print n + 0 }')
  [ "$nmodes" -le 1 ] ||
    die "report branch $branch: $d/ holds $nmodes different 'gate modes:' lines ($(printf '%s' "$modes" | paste -sd '|' -)): one report is one run of one set of switches"
  if [ "$want_modes" = required ]; then
    if ! awk -F '\t' '$1 !~ /^host:/ { u = 1 } END { exit !u }' "$rows"; then
      die "report branch $branch: every row is a host check; rerun host checks with gate-shard.sh --host-only --only <checks>, which writes a host report, not --adopt-legacy"
    fi
    [ "$nmodes" -eq 1 ] ||
      die "report branch $branch: no 'gate modes: race=... omit_vet=... build_path=... db_clone=...' line in any file of $d/, so the run's switches are unknown and the record could mix switch states unseen; push the rerun's whole testrunner log beside its ledger (go run ./tools/testrunner gate ... 2>&1 | tee $d/gate.log, docs/release-runbook.md)"
  fi
  local units runs verdict started finished
  units=$(awk -F '\t' '!seen[$1]++ { n++ } END { print n + 0 }' "$rows")
  runs=$(awk -F '\t' '$7 != "" && !seen[$7]++ { print $7 }' "$rows" | jq -R . | jq -s .)
  verdict=$(awk -F '\t' '{ r[$1] = $3 } END { v = "GATE PASS"; for (u in r) if (r[u] != "pass" && r[u] != "env_known") v = "GATE FAIL"; print v }' "$rows")
  started=$(cut -f6 "$rows" | sort | head -1)
  finished=$(cut -f6 "$rows" | sort | tail -1)
  jq -n --arg sha "$sha" --arg shard "$shard" --arg scope "$rscope" --arg omit "$scope" --arg hc "$host_class" \
    --arg verdict "$verdict" --argjson runs "$runs" --argjson units "$units" --arg st "$started" --arg fin "$finished" \
    --arg modes "$modes" \
    '{version: 1, purpose: "sbo-gate-shard-report-v1", sha: $sha, shard: $shard, scope: $scope,
      omit_scope: $omit, host_class: $hc, verdict: $verdict, runs: $runs, units: $units,
      host_checks: [], started_at: $st, finished_at: $fin}
      + (if $modes == "" then {} else {modes: $modes} end)' >"$dest/report.json" ||
    die "cannot derive report.json for $branch"
  echo "$d"
}

# legacy_rerun_of <ref> <leaf> <base>: whether a base report branch with no
# report.json is a legacy rerun report of the base (v1.48.2; gate-shard.sh
# legacy_rerun is the same rule): a rerun-<name> branch holding exactly the
# directory gate-results/<leaf>/ with a ledger.tsv of 8-field rows, every
# one of the base (at least one). Prints "host" when every row is a host
# check (not a base ledger for the runner, as a host report is not), else
# "units"; prints the reason and fails otherwise.
legacy_rerun_of() {
  local ref=$1 leaf=$2 b=$3 dirs
  [[ $leaf =~ ^rerun-[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || { echo "not a rerun-<name> report"; return 1; }
  dirs=$(git ls-tree --name-only "$ref" gate-results/ 2>/dev/null)
  [ "$dirs" = "gate-results/$leaf" ] || { echo "want exactly gate-results/$leaf/ in the layout before gate-shard.sh, found: ${dirs//$'\n'/ }"; return 1; }
  git cat-file -e "$ref:gate-results/$leaf/ledger.tsv" 2>/dev/null || { echo "no ledger.tsv"; return 1; }
  git show "$ref:gate-results/$leaf/ledger.tsv" | awk -F '\t' -v b="$b" '
    /^#/ || NF == 0 { next }
    NF != 8 { bad = "a row of " NF " fields, want 8"; exit }
    $2 != b { bad = "a row of " $2; exit }
    { n++; if ($1 !~ /^host:/) units++ }
    END {
      if (bad != "") { print bad; exit 1 }
      if (n == 0) { print "no row of the base"; exit 1 }
      print (units > 0 ? "units" : "host")
    }'
}

# carry_inputs <sha> <base> <omit scope>: everything gatedriver reports
# --base reads, established here and never taken from a shard: the base's
# report branches (claude/gate-results/<base10>/*, extracted to
# $tmp/base-reports), the base's full unit listing (the runner in a worktree
# of the base), the must-run listing of <sha> (the runner in the worktree of
# <sha>, from the base's ledgers), and the facts (git: ancestor, changed file
# count; cipkgs: affected --carry answering ALL). Appends to carry_args
# and branches (the caller's).
carry_inputs() {
  local sha=$1 base=$2 scope=$3 base10=${2:0:10} ref leaf
  if ! git cat-file -e "$base^{commit}" 2>/dev/null; then
    git fetch --quiet --no-tags "$remote" "$base" 2>/dev/null || true
  fi
  git cat-file -e "$base^{commit}" 2>/dev/null || die "the base $base is not in this clone and $remote would not serve it"
  # The base rule (L-439), the one check also asks: the base's own full
  # record, an ancestor, at or after the latest release tag.
  if [ "$(git rev-parse --is-shallow-repository 2>/dev/null)" = true ]; then
    git fetch --quiet --no-tags --unshallow "$remote" "$sha" || die "cannot deepen this shallow clone to check the base"
  fi
  local rscope=release why min
  [ "$scope" = all ] || rscope=gate
  min=$(min_units) || die "$min"
  why=$(base_verdict "$sha" "$base" "$rscope" "$min" "$tmp" "$ns/tags" any)
  [ "$why" = ok ] || die "refused: a carried record of $sha from $base: ${why:-the base could not be checked}; run the full gate"
  if [ "$(cat "$tmp/base-kind")" = completed ]; then
    note "the base $base has a completed record, not a passing one (L-445): its failed unit(s) $(jq -r '.failed | map(.unit) | join(" ")' "$tmp/base-record.json") must run again here and pass"
  fi
  local anc=() changed names
  if git merge-base --is-ancestor "$base" "$sha"; then anc=(--base-is-ancestor); fi
  names=$(git diff --name-only --no-renames -z "$base" "$sha" | tr '\0' '\n') || die "cannot read the diff $base..$sha"
  changed=$(printf '%s\n' "$names" | awk 'NF { n++ } END { print n + 0 }')
  # The diff's paths, for the host-check carry rule (gatedriver reports
  # --changed-paths; the reads column of gate-host-checks.tsv).
  printf '%s\n' "$names" | awk 'NF' >"$tmp/changed-paths.txt"

  git fetch --quiet --no-tags "$remote" "+refs/heads/claude/gate-results/$base10/*:$ns/base/*" ||
    die "cannot fetch the base's report branches claude/gate-results/$base10/* from $remote"
  local brefs=()
  mapfile -t brefs < <(git for-each-ref --format='%(refname)' "$ns/base/")
  [ ${#brefs[@]} -gt 0 ] || die "no report branches claude/gate-results/$base10/* on $remote: the base needs a full gate first"
  mkdir -p "$tmp/bx" "$tmp/base-reports"
  local ledgers=()
  for ref in "${brefs[@]}"; do
    leaf=${ref##*/}
    [[ $leaf =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "base report branch $leaf: not a report name"
    if ! git cat-file -e "$ref:gate-results/$leaf/report.json" 2>/dev/null; then
      # A legacy rerun report of the base (v1.48.2): adopted as build
      # --adopt-legacy adopted it into the base's record, so the merge of
      # the base's reports is the one its record was built from.
      local lwhy
      lwhy=$(legacy_rerun_of "$ref" "$leaf" "$base") ||
        die "base report branch claude/gate-results/$base10/$leaf has no gate-results/$leaf/report.json (a shard report of contract 9.2), and is no legacy rerun report of the base: $lwhy"
      adopt_legacy "$ref" "claude/gate-results/$base10/$leaf" "$leaf" "$base" "$scope" "$tmp/base-reports/$leaf" optional >/dev/null || exit 3
      branches+=("$(printf 'base\tclaude/gate-results/%s/%s\t%s' "$base10" "$leaf" "$(git rev-parse "$ref^{commit}")")")
      note "base report branch $leaf: a legacy rerun report of $base10 (no report.json, $lwhy rows), adopted"
      if [ "$lwhy" = units ]; then
        ledgers+=(--base-ledger "$tmp/base-reports/$leaf/ledger.tsv")
      fi
      continue
    fi
    git archive --format=tar "$ref" "gate-results/$leaf" | tar -x -C "$tmp/bx" ||
      die "cannot extract gate-results/$leaf from claude/gate-results/$base10/$leaf"
    mv "$tmp/bx/gate-results/$leaf" "$tmp/base-reports/$leaf"
    branches+=("$(printf 'base\tclaude/gate-results/%s/%s\t%s' "$base10" "$leaf" "$(git rev-parse "$ref^{commit}")")")
    if [ "$(jq -r '.shard' "$tmp/base-reports/$leaf/report.json" 2>/dev/null)" != host ]; then
      ledgers+=(--base-ledger "$tmp/base-reports/$leaf/ledger.tsv")
    fi
  done
  note "base $base10: ${#brefs[@]} report branch(es): $(cd "$tmp/base-reports" && printf '%s ' *)"

  bwt="$tmp/base"
  git worktree add --quiet --detach "$bwt" "$base" || die "cannot check the base $base out in a temporary worktree"
  local home
  home=$(mktemp -d "$tmp/trhome.XXXXXX")
  (cd "$bwt" && "${trcmd[@]}" gate --full --omit-scope "$scope" --list-units --home "$home") >"$tmp/base-expected.txt" ||
    die "listing the units of the base $base failed (${trcmd[*]} gate --list-units)"
  home=$(mktemp -d "$tmp/trhome.XXXXXX")
  # The skip record: the units the carried selection leaves out, each with
  # its reason (gate --list-skipped), appended to reports.txt below. A
  # runner older than the flag lists no skip record.
  # The help text is captured whole before it is searched: `gate -h | grep
  # -q` under pipefail let grep's early exit SIGPIPE the runner (141) and
  # read as "no flag", which silently dropped the skip record (v1.49.0
  # round 3, S3).
  local skip=() trhelp
  trhelp=$(cd "$wt" && "${trcmd[@]}" gate -h 2>&1) || true
  case "$trhelp" in
    *-list-skipped*) skip=(--list-skipped "$tmp/skipped.tsv") ;;
    *) note "the runner has no gate --list-skipped (older than the skip record): reports.txt lists no skipped units" ;;
  esac
  rm -f "$tmp/skipped.tsv"
  (cd "$wt" && "${trcmd[@]}" gate --rerun-failed-from "$base" ${ledgers[@]+"${ledgers[@]}"} --omit-scope "$scope" --list-units --home "$home" ${skip[@]+"${skip[@]}"}) >"$tmp/must-run.txt" ||
    die "listing the carried units of $sha from $base failed (${trcmd[*]} gate --rerun-failed-from --base-ledger --list-units; refused above, or a runner older than carried gates: --runner <a testrunner built from a newer checkout>)"
  # A runner that takes the flag always writes the record (its "# skipped"
  # header at least): none means it was lost.
  if [ ${#skip[@]} -gt 0 ] && ! grep -q '^# skipped' "$tmp/skipped.tsv" 2>/dev/null; then
    die "the runner takes gate --list-skipped but wrote no skip record ($tmp/skipped.tsv): the carried record would not say what it left out"
  fi
  local aff all=()
  # affected --carry: the precise rule with carry mode's fail-safe rules
  # (scripts/ci/cipkgs/precise.go carryRules).
  aff=$(cd "$wt" && "${cpcmd[@]}" affected --carry "$base" "$sha") || die "cipkgs affected --carry $base10 ${sha:0:10} failed (${cpcmd[*]})"
  if [ "$(printf '%s\n' "$aff" | grep -v '^[[:space:]]*$' | tr -d '[:space:]')" = ALL ]; then all=(--affected-all); fi
  note "carried from $base10: $(grep -cv '^[[:space:]]*\(#.*\)\{0,1\}$' "$tmp/must-run.txt" || true) must-run unit(s), $changed changed file(s)${anc[0]:+, an ancestor}${all[0]:+, affected ALL}"
  # --base-record: the base's published record base_verdict fetched; the
  # verifier binds the carried rows to it (its ledger_digest).
  [ -s "$tmp/base-record.json" ] || die "the base's record was not fetched ($tmp/base-record.json)"
  carry_args=(--base "$base" --base-expected "$tmp/base-expected.txt" --base-reports "$tmp/base-reports"
    --base-record "$tmp/base-record.json"
    --must-run "$tmp/must-run.txt" --changed-files "$changed" --changed-paths "$tmp/changed-paths.txt"
    ${anc[@]+"${anc[@]}"} ${all[@]+"${all[@]}"})
}

cmd_build() {
  local sha="" push=true force=false scope=all runner="" gdriver="" adopt=false base="" completed=false
  while [ $# -gt 0 ]; do
    case $1 in
      --no-push) push=false ;;
      --completed) completed=true ;;
      --force) force=true ;;
      --adopt-legacy) adopt=true ;;
      --omit-scope | --runner | --gatedriver | --base)
        [ $# -ge 2 ] || usage
        case $1 in --omit-scope) scope=$2 ;; --runner) runner=$2 ;; --gatedriver) gdriver=$2 ;; --base) base=$2 ;; esac
        shift
        ;;
      --omit-scope=*) scope=${1#*=} ;;
      --runner=*) runner=${1#*=} ;;
      --gatedriver=*) gdriver=${1#*=} ;;
      --base=*) base=${1#*=} ;;
      -*) usage ;;
      *)
        [ -z "$sha" ] || usage
        sha=$1
        ;;
    esac
    shift
  done
  if ! is_sha "$sha"; then
    echo "$prog: build needs a full lowercase 40-hex commit sha, got '$sha'" >&2
    exit 2
  fi
  case $scope in
    all | distro) ;;
    *)
      echo "$prog: --omit-scope '$scope': want all or distro" >&2
      exit 2
      ;;
  esac
  if [ -n "$base" ] && { ! is_sha "$base" || [ "$base" = "$sha" ]; }; then
    echo "$prog: --base needs the full lowercase 40-hex sha of another commit, got '$base'" >&2
    exit 2
  fi
  if [ "$completed" = true ] && { [ -n "$base" ] || [ "$adopt" = true ]; }; then
    echo "$prog: --completed builds the completed record of a full gate from its shard reports: not with --base or --adopt-legacy" >&2
    exit 2
  fi
  local gd_completed=()
  if [ "$completed" = true ]; then
    rec_ns=refs/gate-records-completed
    gd_completed=(--completed)
  fi
  local trcmd=() gdcmd=() cpcmd=()
  if [ -n "$runner" ]; then trcmd=("$runner"); else split_cmd trcmd "${TESTRUNNER:-go run ./tools/testrunner}"; fi
  if [ -n "$gdriver" ]; then gdcmd=("$gdriver"); else split_cmd gdcmd "${GATEDRIVER:-go run ./tools/gatedriver}"; fi
  split_cmd cpcmd "${CIPKGS:-go run ./scripts/ci/cipkgs}"
  setup
  set -e
  local sha10=${sha:0:10}

  # A published record is refused unless --force, before any slow step.
  local parent
  parent=$(record_tip "$sha")
  if [ -n "$parent" ] && [ "$force" != true ]; then
    die "$rec_ns/$sha is already published ($parent); --force replaces it (the old record becomes the parent)"
  fi
  if [ -n "$parent" ]; then
    git fetch --quiet --no-tags "$remote" "+$rec_ns/$sha:$ns/record" ||
      die "cannot fetch $rec_ns/$sha from $remote"
    parent=$(git rev-parse "$ns/record^{commit}")
  fi

  # The shard reports (contract 9.2).
  git fetch --quiet --no-tags "$remote" "+refs/heads/claude/gate-results/$sha10/*:$ns/reports/*" ||
    die "cannot fetch the report branches claude/gate-results/$sha10/* from $remote"
  local refs=()
  mapfile -t refs < <(git for-each-ref --format='%(refname)' "$ns/reports/")
  [ ${#refs[@]} -gt 0 ] || die "no report branches claude/gate-results/$sha10/* on $remote; run the gate shards first (scripts/ci/gate-shard.sh)"

  # The candidate, checked out where its own tools run.
  if ! git cat-file -e "$sha^{commit}" 2>/dev/null; then
    git fetch --quiet --no-tags "$remote" "$sha" 2>/dev/null || true
  fi
  git cat-file -e "$sha^{commit}" 2>/dev/null || die "commit $sha is not in this clone and $remote would not serve it"
  wt="$tmp/candidate"
  git worktree add --quiet --detach "$wt" "$sha" || die "cannot check $sha out in a temporary worktree"

  mkdir -p "$tmp/x" "$tmp/reports"
  local ref branch leaf from adopted=()
  for ref in "${refs[@]}"; do
    branch="claude/gate-results/$sha10/${ref#"$ns/reports/"}"
    leaf=${ref##*/}
    [[ $leaf =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]] || die "report branch $branch: '$leaf' is not a report name"
    [ ! -e "$tmp/reports/$leaf" ] || die "two report branches end in '$leaf' (one is $branch)"
    if ! git cat-file -e "$ref:gate-results/$leaf/report.json" 2>/dev/null; then
      [ "$adopt" = true ] ||
        die "report branch $branch has no gate-results/$leaf/report.json; it is not a shard report of contract 9.2 (a branch of the layout before gate-shard.sh needs --adopt-legacy)"
      from=$(adopt_legacy "$ref" "$branch" "$leaf" "$sha" "$scope" "$tmp/reports/$leaf" required) || exit 3
      adopted+=("$(printf '# adopted\t%s\t%s\t%s' "$leaf" "$(git rev-parse "$ref^{commit}")" "$from")")
      note "adopted $branch ($from, $(jq -r '"shard \(.shard), \(.units) units, \(.verdict)"' "$tmp/reports/$leaf/report.json"))"
      continue
    fi
    git archive --format=tar "$ref" "gate-results/$leaf" | tar -x -C "$tmp/x" ||
      die "cannot extract gate-results/$leaf from $branch"
    mv "$tmp/x/gate-results/$leaf" "$tmp/reports/$leaf"
  done
  note "${#refs[@]} report branch(es) for $sha: $(cd "$tmp/reports" && printf '%s ' *)"

  local home
  home=$(mktemp -d "$tmp/trhome.XXXXXX")
  (cd "$wt" && "${trcmd[@]}" gate --full --omit-scope "$scope" --list-units --home "$home") >"$tmp/expected.txt" ||
    die "listing the units of $sha failed (${trcmd[*]} gate --list-units); a commit older than --list-units needs --runner <a testrunner built from a newer checkout>"
  local n
  n=$(grep -cv '^[[:space:]]*\(#.*\)\{0,1\}$' "$tmp/expected.txt" || true)
  [ "$n" -gt 0 ] || die "the unit listing of $sha is empty"
  note "$n unit(s) expected of $sha (--omit-scope $scope)"

  local hc="$wt/scripts/ci/gate-host-checks.tsv"
  if [ "$completed" = true ]; then
    # A completed record is only ever a carried record's base (L-445), and a
    # carried record runs every host check it has no passing base row of.
    hc="$tmp/no-host-checks.tsv"
    : >"$hc"
    note "--completed: a completed record (verdict GATE FAIL) at $rec_ns/$sha; no host check is expected"
  elif [ "$scope" = distro ]; then
    hc="$tmp/no-host-checks.tsv"
    : >"$hc"
    note "--omit-scope distro: a record of scope gate; no host check is expected"
  elif [ ! -f "$hc" ]; then
    die "$sha has no scripts/ci/gate-host-checks.tsv, so it cannot have a release record; build with --omit-scope distro"
  fi

  local carry_args=() branches=()
  for ref in "${refs[@]}"; do
    branches+=("$(printf 'head\tclaude/gate-results/%s/%s\t%s' "$sha10" "${ref#"$ns/reports/"}" "$(git rev-parse "$ref^{commit}")")")
  done
  if [ -n "$base" ]; then
    carry_inputs "$sha" "$base" "$scope"
  fi

  local host
  host=$(hostname 2>/dev/null || uname -n)
  (cd "$wt" && "${gdcmd[@]}" reports --sha "$sha" --expected "$tmp/expected.txt" --host-checks "$hc" \
    --reports "$tmp/reports" --out-dir "$tmp/out" --driver "$host $prog.sh build" ${carry_args[@]+"${carry_args[@]}"} \
    ${gd_completed[@]+"${gd_completed[@]}"}) >&2 ||
    die "gatedriver reports refused the reports of $sha (above); nothing published"
  local f
  for f in record.json ledger.snapshot.tsv reports.txt; do
    [ -f "$tmp/out/$f" ] || die "gatedriver reports wrote no $f"
  done
  [ "$(jq -r .sha "$tmp/out/record.json" 2>/dev/null)" = "$sha" ] || die "gatedriver reports wrote no record of $sha"
  if [ ${#adopted[@]} -gt 0 ]; then
    {
      printf '# adopted\treport\tbranch commit\tdirectory read (layout before gate-shard.sh; report.json derived by %s.sh build --adopt-legacy)\n' "$prog"
      printf '%s\n' "${adopted[@]}"
    } >>"$tmp/out/reports.txt"
  fi
  if [ -n "$base" ]; then
    {
      printf '# branch\tcommit\treport branch\tbranch commit (the head'"'"'s carried shards, and the base'"'"'s full gate the carried units come from)\n'
      printf '%s\n' "${branches[@]}"
    } | awk -F '\t' -v h="$sha" -v b="$base" 'NR == 1 { print; next } { print "branch\t" ($1 == "head" ? h : b) "\t" $2 "\t" $3 }' >>"$tmp/out/reports.txt"
    # Which units the carried selection skipped, and why (testrunner gate
    # --list-skipped in this tree): the "# skipped" header, then one
    # skipped<TAB>unit<TAB>reason line each.
    if [ -s "$tmp/skipped.tsv" ]; then
      cat "$tmp/skipped.tsv" >>"$tmp/out/reports.txt"
      note "skip record: $(grep -c '^skipped' "$tmp/skipped.tsv" || true) unit(s) of the full listing left out, each with its reason, in reports.txt"
    fi
  fi

  local commit
  commit=$(record_commit "$(git hash-object -w "$tmp/out/record.json")" \
    "$(git hash-object -w "$tmp/out/ledger.snapshot.tsv")" "$(git hash-object -w "$tmp/out/reports.txt")" \
    "gate record for $sha ($(jq -r '"scope \(.scope // "?"), \(.units_pass) units pass"' "$tmp/out/record.json"))" "$parent")
  local why min
  # The floor only words the note below (check applies it); a refused one
  # is said and the default floor used.
  if ! min=$(min_units); then
    note "$min; the note below uses the $gate_floor-unit floor"
    min=$gate_floor
  fi
  if [ "$completed" = true ]; then
    why=$(completed_verdict "$tmp/out/record.json" "$sha" "$(jq -r '.scope' "$tmp/out/record.json")" "$min")
    [ "$why" = ok ] || die "gatedriver reports --completed wrote a record that is not a completed record of $sha: ${why:-not JSON}; nothing published"
    note "a completed record: check and production refuse it as a record of $sha (verdict GATE FAIL); a carried record of a later commit may name $sha as its base (L-445)"
  else
    why=$(record_verdict "$tmp/out/record.json" "$sha" '["release"]' "$min" '["full","carried"]')
  fi
  if [ "$completed" = true ]; then
    :
  elif [ "$why" = ok ]; then
    note "check will answer gated=true: GitHub skips the covered jobs of $sha"
  else
    note "check will answer gated=false ($why); production accepts the record (check --any-scope, gatedriver record-check)"
  fi
  if [ "$push" != true ]; then
    note "--no-push: the record commit is built, not published"
    echo "$commit"
    return 0
  fi
  push_record "$sha" "$commit"
  echo "$commit"
}

# ---------------------------------------------------------------- add-images

cmd_add_images() {
  local sha="" gdriver="" source="" specs=()
  while [ $# -gt 0 ]; do
    case $1 in
      --gatedriver | --source)
        [ $# -ge 2 ] || usage
        case $1 in --gatedriver) gdriver=$2 ;; --source) source=$2 ;; esac
        shift
        ;;
      --gatedriver=*) gdriver=${1#*=} ;;
      --source=*) source=${1#*=} ;;
      -*) usage ;;
      *)
        if [ -z "$sha" ]; then sha=$1; else specs+=("$1"); fi
        ;;
    esac
    shift
  done
  if ! is_sha "$sha"; then
    echo "$prog: add-images needs a full lowercase 40-hex commit sha, got '$sha'" >&2
    exit 2
  fi
  [ ${#specs[@]} -gt 0 ] || usage
  case $source in
    "" | ops-vm-build) ;;
    *)
      echo "$prog: --source '$source': the one build source is ops-vm-build" >&2
      exit 2
      ;;
  esac
  local s
  for s in "${specs[@]}"; do
    if [[ $s =~ ^[a-z0-9][a-z0-9._-]*=sha256:[0-9a-f]{64}@[^[:space:]]+$ ]]; then
      continue
    fi
    if [[ $s =~ ^[a-z0-9][a-z0-9._-]*=sha256:[0-9a-f]{64}$ ]]; then
      if [ -z "$source" ]; then
        echo "$prog: '$s' has no @<registry ref>: an image with no registry copy needs --source ops-vm-build" >&2
        exit 2
      fi
      continue
    fi
    echo "$prog: '$s' is not <name>=sha256:<64 hex image id>[@<registry ref>]" >&2
    exit 2
  done
  local gdcmd=()
  if [ -n "$gdriver" ]; then gdcmd=("$gdriver"); else split_cmd gdcmd "${GATEDRIVER:-go run ./tools/gatedriver}"; fi
  setup
  set -e

  local ref parent
  ref=$(fetch_record "$sha")
  parent=$(git rev-parse "$ref^{commit}")
  mkdir -p "$tmp/in" "$tmp/out"
  git show "$ref:record.json" >"$tmp/in/record.json" 2>/dev/null || die "the record of $sha ($parent) has no record.json"
  local led rep
  led=$(git rev-parse --verify --quiet "$ref:ledger.snapshot.tsv") || die "the record of $sha ($parent) has no ledger.snapshot.tsv"
  rep=$(git rev-parse --verify --quiet "$ref:reports.txt") || die "the record of $sha ($parent) has no reports.txt"
  [ "$(jq -r .sha "$tmp/in/record.json" 2>/dev/null)" = "$sha" ] || die "refs/gate-records/$sha does not hold a record of $sha"

  local args=()
  if [ -n "$source" ]; then args+=(--image-source "$source"); fi
  for s in "${specs[@]}"; do args+=(--image "$s"); done
  "${gdcmd[@]}" add-images --record "$tmp/in/record.json" --out "$tmp/out/record.json" "${args[@]}" >&2 ||
    die "gatedriver add-images refused (above); nothing published"
  [ -f "$tmp/out/record.json" ] || die "gatedriver add-images wrote no record"
  [ "$(jq -r .sha "$tmp/out/record.json" 2>/dev/null)" = "$sha" ] || die "gatedriver add-images wrote no record of $sha"
  if cmp -s "$tmp/in/record.json" "$tmp/out/record.json"; then
    note "the record of $sha already lists these images; nothing to publish"
    echo "$parent"
    return 0
  fi
  local names commit
  names=$(printf '%s\n' "${specs[@]}" | sed 's/=.*//' | paste -sd ' ' -)
  commit=$(record_commit "$(git hash-object -w "$tmp/out/record.json")" "$led" "$rep" \
    "gate record for $sha: images $names" "$parent")
  push_record "$sha" "$commit"
  echo "$commit"
}

# ---------------------------------------------------------------- show

cmd_show() {
  if [ $# -eq 2 ] && [ "$2" = --completed ]; then
    rec_ns=refs/gate-records-completed
    set -- "$1"
  fi
  [ $# -eq 1 ] || usage
  if ! is_sha "$1"; then
    echo "$prog: show needs a full lowercase 40-hex commit sha, got '$1'" >&2
    exit 2
  fi
  setup
  set -e
  local ref
  ref=$(fetch_record "$1")
  git show "$ref:record.json" || die "the record of $1 has no record.json"
}

cmd_base_check() {
  local sha="" base="" scope=release
  while [ $# -gt 0 ]; do
    case $1 in
      --omit-scope)
        case ${2:-} in all) scope=release ;; distro) scope=gate ;; *) usage ;; esac
        shift 2
        ;;
      *)
        if [ -z "$sha" ]; then sha=$1; elif [ -z "$base" ]; then base=$1; else usage; fi
        shift
        ;;
    esac
  done
  is_sha "$sha" && is_sha "$base" || usage
  [ "$sha" != "$base" ] || { echo "the base is the commit itself"; exit 1; }
  setup
  local min why
  min=$(min_units) || { echo "$min"; exit 1; }
  why=$(base_verdict "$sha" "$base" "$scope" "$min" "$tmp" "$ns/tags" any)
  echo "${why:-the base could not be checked}"
  [ "$why" = ok ]
}

verb=${1:-}
if [ $# -gt 0 ]; then shift; fi
case $verb in
  check) cmd_check "$@" ;;
  base-check) cmd_base_check "$@" ;;
  build) cmd_build "$@" ;;
  add-images) cmd_add_images "$@" ;;
  show) cmd_show "$@" ;;
  *) usage ;;
esac
