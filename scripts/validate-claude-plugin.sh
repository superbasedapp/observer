#!/usr/bin/env bash
# validate-claude-plugin.sh — run Claude Code's own plugin validator, in
# strict mode, over the superbased Claude Code plugin and its marketplace
# catalog (lane CCP-A: the plugin's cloud mode added a launcher, an
# installer and flush hooks, and `--strict` fails on unrecognised fields and
# missing metadata the runtime would tolerate).
#
#   scripts/validate-claude-plugin.sh [plugins-dir]
#
# Uses `claude` on PATH when present, else the pinned CLI through npx. The
# validator reads local files only; it needs no sign-in and makes no call to
# the plugin's hosts.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PLUGINS="${1:-$REPO_ROOT/plugins}"
# The CLI the cloud-plugin spike validated against (spikes/cc-cloud-plugin).
CLAUDE_CLI_VERSION="2.1.332"

if command -v claude >/dev/null 2>&1; then
  run() { claude "$@"; }
else
  run() { npx --yes "@anthropic-ai/claude-code@$CLAUDE_CLI_VERSION" "$@"; }
fi

for target in "$PLUGINS/claude-code" "$PLUGINS/claude-code/superbased"; do
  echo "validate-claude-plugin: $target"
  run plugin validate --strict "$target"
done
