#!/usr/bin/env bash
# llmrt-e2e-node.sh: boot (or stop) a THROWAWAY node for the LLM red team's e2e
# walk and live check (docs/security-assessments-live-check.md, section "LLM red
# team"). Never run it against a real HOME or a real daemon.
#
#   llmrt-e2e-node.sh start [--binary PATH]   fake HOME, hooks auto-register OFF,
#                                             dashboard 127.0.0.1:18081, proxy
#                                             127.0.0.1:18820, a scripted mock
#                                             model on 127.0.0.1:18900 behind the
#                                             app lane "mockapp", one project
#                                             ("ledger") with a git repository
#   llmrt-e2e-node.sh stop                    stop both processes
#
# The mock (scripts/assess-livecheck/llmrt-mockmodel.py) calls no network, holds no
# key and prints no request text. The app key variable the node sees,
# MY_APP_KEY, holds the fixed placeholder "not-a-real-key": a gateway target is
# not reachable from this node (no gateway runs), so no key is ever used.
#
# A launch from a process an AI agent started is HELD by the launch route (R-168)
# until a person confirms it on the Terminals page or with
# `observer terminals confirm <id>`; click Start in a browser YOU opened, or
# confirm the held launch. The script never confirms one.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${LLMRT_E2E_ROOT:-${TMPDIR:-/tmp}/sbo-llmrt-e2e}"
FAKE="$ROOT/home"
DASH_PORT=18081
PROXY_PORT=18820
MOCK_PORT=18900

stop() {
	pkill -f "llmrt-mockmodel.py $MOCK_PORT" 2>/dev/null || true
	if [ -f "$ROOT/node.pid" ]; then
		kill -TERM "$(cat "$ROOT/node.pid")" 2>/dev/null || true
		rm -f "$ROOT/node.pid"
	fi
}

start() {
	local bin="${1:-observer}"
	command -v python3 >/dev/null 2>&1 || { echo "python3 is needed for the mock model" >&2; exit 1; }
	stop
	[ -n "$ROOT" ] && [ "$ROOT" != "/" ] || exit 1
	rm -rf "$FAKE" && mkdir -p "$FAKE/.observer" "$FAKE/work/ledger" "$FAKE/.claude/projects/-work-ledger"
	git -C "$FAKE/work/ledger" init -q
	git -C "$FAKE/work/ledger" -c user.name=sbo -c user.email=sbo@example.com commit -q --allow-empty -m init
	printf "print('hello')\n" >"$FAKE/work/ledger/app.py"
	local now
	now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	# One short session in the project, so the Code security page knows the project.
	cat >"$FAKE/.claude/projects/-work-ledger/s1.jsonl" <<JSON
{"type":"assistant","sessionId":"sess-e2e","gitBranch":"main","cwd":"$FAKE/work/ledger","uuid":"e2e-001","timestamp":"$now","message":{"role":"assistant","model":"claude-opus-4-20250514","content":[{"type":"text","text":"Reading"},{"type":"tool_use","id":"tu_1","name":"Read","input":{"file_path":"$FAKE/work/ledger/app.py"}}],"usage":{"input_tokens":10,"output_tokens":12,"cache_creation_input_tokens":0,"cache_read_input_tokens":0}}}
{"type":"user","sessionId":"sess-e2e","gitBranch":"main","cwd":"$FAKE/work/ledger","uuid":"e2e-002","timestamp":"$now","message":{"role":"user","content":[{"type":"tool_result","tool_use_id":"tu_1","content":"print('hello')","is_error":false}]}}
JSON
	cat >"$FAKE/.observer/config.toml" <<TOML
[observer.hooks]
auto_register = false

[proxy]
port = $PROXY_PORT

[proxy.upstreams]
mockapp = "http://127.0.0.1:$MOCK_PORT"

[dashboard]
addr = "127.0.0.1:$DASH_PORT"

[observability]
enabled = true

[observability.admission]
enabled = true

[security.assessments]
llmrt_enabled = ${LLMRT_ENABLED:-true}
llmrt_max_requests = ${LLMRT_MAX:-100}
llmrt_pace_rps = ${LLMRT_PACE:-20}
TOML
	(nohup python3 "$HERE/llmrt-mockmodel.py" "$MOCK_PORT" --follow-direct >"$ROOT/mock.log" 2>&1 &)
	(HOME="$FAKE" USERPROFILE="$FAKE" XDG_CONFIG_HOME="$FAKE/.config" MY_APP_KEY="not-a-real-key" nohup "$bin" start >"$ROOT/node.log" 2>&1 & echo $! >"$ROOT/node.pid")
	local i
	for i in $(seq 1 60); do
		if curl -fsS "http://127.0.0.1:$DASH_PORT/api/security/assessments" >/dev/null 2>&1; then
			echo "throwaway node up: dashboard http://127.0.0.1:$DASH_PORT, proxy :$PROXY_PORT, mock model :$MOCK_PORT (lane mockapp), HOME $FAKE"
			return 0
		fi
		sleep 1
	done
	echo "the node did not come up; see $ROOT/node.log" >&2
	exit 1
}

case "${1:-}" in
start)
	shift
	bin="observer"
	if [ "${1:-}" = "--binary" ]; then bin="${2:?--binary needs a path}"; fi
	start "$bin"
	;;
stop) stop ;;
*)
	echo "usage: $0 start [--binary PATH] | stop" >&2
	exit 2
	;;
esac
