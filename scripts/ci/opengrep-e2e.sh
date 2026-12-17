#!/usr/bin/env bash
# opengrep-e2e.sh - the Opengrep guided install and a real scan, end to end
# through a real observer build (lane S1a, security gap closure plan
# section 3 "S1a", done-when).
#
#   scripts/ci/opengrep-e2e.sh OBSERVER_BIN [EXPECT_VERSION]
#
# In a throwaway home, config and cache it:
#   1. prints the install plan (`observer security code install --plan`);
#   2. runs the guided install with the size consent given (--yes): the
#      vendor's release asset and its .sig and .cert are downloaded from
#      GitHub, the keyless signature is checked offline, the sha256 against
#      the compiled pin, then the decision table; a Windows zip is unpacked
#      member by member, each checked against its own pin;
#   3. checks the licence text and the source link sit beside the program;
#   4. makes a small git project known the way a real one becomes known (a
#      Claude Code session in it, read by `observer scan`) and scans it: one
#      planted command injection
#      (python.shell-interpolation) and requires that finding, from the
#      expected engine version, verified (no "unverified engine" note).
# Any step that does not hold exits non-zero. It downloads about 45 to 175
# MB from github.com and needs git on PATH.
set -euo pipefail

bin=${1:?usage: opengrep-e2e.sh OBSERVER_BIN [EXPECT_VERSION]}
want=${2:-2.1.0}
case "$bin" in /*|[A-Za-z]:*) ;; *) bin="$PWD/$bin" ;; esac

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/opengrep-e2e.XXXXXX")
trap 'rm -rf "$work"' EXIT
# native: a path as the observer binary reads it (C:/... on Windows).
native() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
if command -v cygpath >/dev/null 2>&1; then work=$(cygpath -u "$work"); fi
mkdir -p "$work/home" "$work/cache" "$work/appdata" "$work/proj"
# Every directory Observer writes resolves inside $work: HOME (Linux and
# macOS, whose user cache is ~/Library/Caches), XDG_CACHE_HOME (Linux) and
# USERPROFILE / LOCALAPPDATA / APPDATA (Windows, as Windows paths).
export HOME="$work/home" XDG_CACHE_HOME="$work/cache"
USERPROFILE=$(native "$work/home") LOCALAPPDATA=$(native "$work/appdata") APPDATA=$(native "$work/appdata")
export USERPROFILE LOCALAPPDATA APPDATA

dbpath=$(native "$work/observer.db")
cfg=$(native "$work/config.toml")
proj=$(native "$work/proj")
printf '[observer]\ndb_path = "%s"\n\n[components]\nadd = ["security.scan.opengrep"]\n' "$dbpath" >"$work/config.toml"

step() { printf '\n== %s\n' "$*"; }

step "install plan"
"$bin" security code install --plan --config "$cfg" | tee "$work/plan.txt"
grep -q "^engine: Opengrep $want " "$work/plan.txt" || { echo "FAIL: the plan is not Opengrep $want"; exit 1; }

step "guided install (consent given with --yes)"
"$bin" security code install --yes --config "$cfg" | tee "$work/install.txt"
grep -q "Installed Opengrep $want" "$work/install.txt" || { echo "FAIL: the install did not report Opengrep $want"; exit 1; }
grep -q "keyless signature" "$work/install.txt" || { echo "FAIL: the install did not report the signature check"; exit 1; }

step "licence text and source link beside the program"
bindir=$(find "$work" -type d -path '*superbased-observer/scanners/opengrep/bin' | head -1)
[ -n "$bindir" ] || { echo "FAIL: no scanner bin directory"; exit 1; }
ls -l "$bindir"
grep -q "GNU LESSER GENERAL PUBLIC LICENSE" "$bindir/opengrep-LICENSE-LGPL-2.1.txt" || { echo "FAIL: no LGPL-2.1 text"; exit 1; }
grep -q "^Source: https://github.com/opengrep/opengrep/tree/v$want" "$bindir/opengrep-SOURCE.txt" || { echo "FAIL: no source link"; exit 1; }

step "a planted command injection in a git project"
cat >"$work/proj/app.py" <<'EOF'
import os
from flask import Flask, request

app = Flask(__name__)


@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system("ping -c 1 " + host)
    return "ok"
EOF
git -C "$work/proj" init -q
git -C "$work/proj" add app.py
git -C "$work/proj" -c user.email=e2e@example.invalid -c user.name=e2e commit -qm planted

step "make the project known (a Claude Code session in it, read by observer scan)"
sessions="$work/home/.claude/projects/opengrep-e2e"
mkdir -p "$sessions"
printf '{"type":"user","sessionId":"opengrep-e2e","cwd":"%s","uuid":"u-1","timestamp":"2026-12-15T11:00:00Z","message":{"role":"user","content":"look at app.py"}}\n{"type":"assistant","sessionId":"opengrep-e2e","cwd":"%s","uuid":"a-1","timestamp":"2026-12-15T11:00:01Z","message":{"role":"assistant","model":"claude-opus-4-20250514","content":[{"type":"tool_use","id":"tu_1","name":"Read","input":{"file_path":"%s/app.py"}}],"usage":{"input_tokens":10,"output_tokens":5}}}\n' \
	"$proj" "$proj" "$proj" >"$sessions/opengrep-e2e.jsonl"
"$bin" scan --adapter claude-code --config "$cfg"

step "scan"
set +e
"$bin" security code scan "$proj" --json --config "$cfg" >"$work/scan.json" 2>"$work/scan.err"
rc=$?
set -e
echo "exit $rc"
head -c 4000 "$work/scan.json"; echo
cat "$work/scan.err"
grep -q '"python.shell-interpolation"' "$work/scan.json" || { echo "FAIL: the planted issue was not found"; exit 1; }
grep -q "\"Version\": *\"$want\"" "$work/scan.json" || { echo "FAIL: the scan did not run Opengrep $want"; exit 1; }
if grep -q "Unverified engine" "$work/scan.json"; then echo "FAIL: the engine ran unverified"; exit 1; fi

step "PASS: Opengrep $want installed with its signature checked, and the scan found the planted issue"
