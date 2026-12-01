package cloudsession

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// plugin.go renders the cloud mode of the superbased Claude Code plugin
// (lane CCP-A; plan of record
// docs/plans/cloud-agents/claude-code-cloud-plugin-plan-2026-11-29.md §4,
// operator ruling L-432: ONE plugin, the existing one). plugins/plugingen
// calls these renderers, so the plugin's launcher, installer and hook
// entries come from the same tables as the repository's Rail S files: the
// agent row (its cloud marker, its capture and flush bindings), the
// destination table (which destinations wake the plugin and what each one
// needs set), the placement table (where observer is installed) and the
// trigger table (each flush's timeout).
//
// The plugin's LOCAL hook entries are exactly what they were before cloud
// mode (`observer hook claude-code <event>`, observer from PATH, no shell
// wrapper; finding B1 of lane CCP-INT: a Windows machine without Git Bash
// runs hooks through PowerShell, where an `sh` wrapper does not exist). Cloud
// mode adds SEPARATE entries that run one launcher with sh:
//
//   - --cloud-only: the cloud capture of each event Rail S captures, and the
//     flush. A no-op outside a cloud session.
//   - --cloud-gate: an event the guard gates but Rail S does not capture
//     (PreToolUse); it runs only under the guard posture (posture.go).
//
// Outside a cloud session the launcher exits 0 at once (on Windows without
// Git Bash it cannot start at all, a non-blocking hook error). Inside a
// Claude Code cloud session (its marker, CLAUDE_CODE_REMOTE=true) it is
// silent (exit 0, no install, no network) unless a destination is
// configured; then it installs the pinned observer from the npm registry
// into the plugin's data directory, checking the sha512 the release pinned,
// asks that observer whether a repository's Rail S hooks already capture the
// session (Defer, the one owner of that decision), and runs it.
//
// The local entries also fire in a cloud session. Normally observer is not
// on PATH there (a non-blocking "not found"); when it is (a Rail S install,
// or the opted-in MCP link), the cloud hook rule (posture.go) makes them
// no-ops, so the cloud entries alone capture and decide.

// The plugin's own files, relative to the plugin root.
const (
	// PluginLauncherPath is the launcher every hook runs.
	PluginLauncherPath = "scripts/observer.sh"
	// PluginSetupPath is the installer the launcher runs in cloud mode.
	PluginSetupPath = "cloud/setup.sh"
	// PluginPinPath holds the pinned release version and the sha512 of
	// each Linux npm platform package for it. Stamped at release
	// (scripts/sync-npm-version.sh sets the version and clears the pins,
	// scripts/stamp-plugin-npm-pin.sh fills them from the packed or
	// published tarballs); never generated.
	PluginPinPath = "cloud/pin.env"
	// PluginHooksDigestPath holds the canonical digest of the plugin's
	// hooks file as generated, the plugin guard's baseline.
	PluginHooksDigestPath = "cloud/hooks.sha256"
	// PluginHooksPath is the plugin's hooks file.
	PluginHooksPath = "hooks/hooks.json"
	// pluginRootVar is the variable Claude Code sets (and substitutes in
	// hook commands) to the plugin's installed directory.
	pluginRootVar = "CLAUDE_PLUGIN_ROOT"
	// pluginAgent is the agent row whose tables the plugin follows.
	pluginAgent = "claude-code"
	// binaryDigestSuffix names the file beside the installed observer that
	// records its sha256 (written by the plugin's installer).
	binaryDigestSuffix = ".sha256"
	// observerHomeDir is observer's default home under $HOME (the config
	// loader's default, internal/config).
	observerHomeDir = ".observer"
	// versionSuffix names the file beside it that records its release
	// version (no leading v), which the launcher compares with the pin.
	versionSuffix = ".version"
)

// LaunchMode says when a plugin cloud entry runs observer. Both modes are
// no-ops outside a cloud session.
type LaunchMode string

// The launch modes.
const (
	// LaunchCloudOnly runs in a cloud session once a destination is
	// configured: the cloud capture entries and the flush entries.
	LaunchCloudOnly LaunchMode = "cloud-only"
	// LaunchCloudGate runs in a cloud session once a destination is
	// configured AND the guard posture runs gate events (posture.go): the
	// gate-only events, PreToolUse.
	LaunchCloudGate LaunchMode = "cloud-gate"
)

// CloudCaptureTimeoutSeconds is the vendor timeout on a cloud capture or
// gate entry of an event with no flush: capture itself is quick, and the
// first install rides on the SessionStart entries, whose timeout is the
// start flush's.
const CloudCaptureTimeoutSeconds = 30

// PluginLaunchCommand renders one plugin cloud entry: the launcher run with
// sh (no executable bit is needed, so a cache copy that drops modes still
// works), its mode, and observer's arguments.
func PluginLaunchCommand(mode LaunchMode, args []string) string {
	parts := []string{"sh", `"${` + pluginRootVar + `}/` + PluginLauncherPath + `"`}
	if mode != "" {
		parts = append(parts, "--"+string(mode))
	}
	for _, a := range args {
		parts = append(parts, shellQuote(a))
	}
	return strings.Join(parts, " ")
}

// PluginHookEntry is one hook entry the plugin adds for cloud mode.
type PluginHookEntry struct {
	// Event is the Claude Code event name.
	Event string
	// Matcher is the tool matcher ("" for an event that takes none).
	Matcher string
	// Command is the rendered command.
	Command string
	// TimeoutSeconds is the vendor timeout (0 = the vendor default).
	TimeoutSeconds int
}

// PluginFlushArgs are the observer arguments of the plugin's flush for
// trigger: the Rail S flush with no destination, URL or share flag (the
// flush reads them from the environment, env.go) and the plugin's capture
// rail, which selects the plugin variant of the guard and the deferral row.
func PluginFlushArgs(trigger Trigger) ([]string, error) {
	if _, err := TriggerSpecFor(trigger); err != nil {
		return nil, err
	}
	return []string{"cloud-session", "flush", "--agent", pluginAgent, "--trigger", string(trigger), "--rail", string(PlacementPlugin)}, nil
}

// PluginFlushEntries returns the plugin's flush entries: one per flush
// binding of the agent row, each cloud-only, with its trigger's timeout.
func PluginFlushEntries() ([]PluginHookEntry, error) {
	a, err := AgentByID(pluginAgent)
	if err != nil {
		return nil, err
	}
	var out []PluginHookEntry
	for _, b := range a.Hooks {
		if b.Action != ActionFlush || b.Feature != "" {
			continue
		}
		args, err := PluginFlushArgs(b.Trigger)
		if err != nil {
			return nil, err
		}
		out = append(out, PluginHookEntry{Event: b.Event, Matcher: b.Matcher, Command: PluginLaunchCommand(LaunchCloudOnly, args), TimeoutSeconds: bindingTimeout(b)})
	}
	return out, nil
}

// PluginCloudEntries returns the plugin's cloud entries for the capture and
// gate events: one --cloud-only entry per event Rail S captures (the agent
// row's capture bindings) and one --cloud-gate entry per event the guard
// gates that Rail S does not capture (the guard feature's gate bindings),
// each running the observer arguments the local entry of that event runs
// (localArgs, the registrar's; ok=false when the plugin wires no local
// entry for the event, which leaves it out). The matcher is the binding's;
// the timeout is the flush of the same event's (the first install rides on
// it), else CloudCaptureTimeoutSeconds. The flush entries are
// PluginFlushEntries.
func PluginCloudEntries(localArgs func(event string) ([]string, bool)) ([]PluginHookEntry, error) {
	a, err := AgentByID(pluginAgent)
	if err != nil {
		return nil, err
	}
	timeout := func(event string) int {
		for _, b := range a.Hooks {
			if b.Action == ActionFlush && b.Feature == "" && b.Event == event {
				return bindingTimeout(b)
			}
		}
		return CloudCaptureTimeoutSeconds
	}
	captured := map[string]bool{}
	for _, b := range a.Hooks {
		if b.Action == ActionCapture && b.Feature == "" {
			captured[b.Event] = true
		}
	}
	seen := map[string]bool{}
	var out []PluginHookEntry
	for _, b := range a.Hooks {
		var mode LaunchMode
		switch {
		case b.Action == ActionCapture && b.Feature == "":
			mode = LaunchCloudOnly
		case b.Action == ActionGate && b.Feature == FeatureGuard && !captured[b.Event]:
			mode = LaunchCloudGate
		default:
			continue
		}
		if seen[b.Event] {
			continue
		}
		seen[b.Event] = true
		args, ok := localArgs(b.Event)
		if !ok {
			continue
		}
		out = append(out, PluginHookEntry{Event: b.Event, Matcher: b.Matcher, Command: PluginLaunchCommand(mode, args), TimeoutSeconds: timeout(b.Event)})
	}
	return out, nil
}

// PluginCloudCaptureEvents returns the events whose capture runs in a cloud
// session, sorted.
func PluginCloudCaptureEvents() []string {
	a, _ := AgentByID(pluginAgent)
	seen := map[string]bool{}
	var out []string
	for _, b := range a.Hooks {
		if b.Action == ActionCapture && b.Feature == "" && !seen[b.Event] {
			seen[b.Event] = true
			out = append(out, b.Event)
		}
	}
	sort.Strings(out)
	return out
}

// PluginHooksBlock returns the canonical block of a plugin hooks file: every
// entry, with its event and matcher, in the normalized layout (the plugin
// owns the whole file). A reformat or reordering does not change the
// digest; any edit to a command, event or matcher does.
func PluginHooksBlock(content string) HookBlock {
	lines := blockLines(content, true, func(*jnode) bool { return true })
	if len(lines) == 0 {
		return HookBlock{}
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return HookBlock{Present: true, Entries: len(lines), Digest: "sha256:" + hex.EncodeToString(sum[:])}
}

// RenderPluginHooksDigest renders PluginHooksDigestPath for a hooks file.
func RenderPluginHooksDigest(hooksJSON string) (string, error) {
	b := PluginHooksBlock(hooksJSON)
	if !b.Present {
		return "", fmt.Errorf("cloudsession: the plugin hooks file holds no hook entries")
	}
	return b.Digest + "\n", nil
}

// ParsePluginHooksDigest reads PluginHooksDigestPath ("" when it is not one
// well-formed digest line).
func ParsePluginHooksDigest(content string) string {
	d := strings.TrimSpace(content)
	if !digestLine.MatchString(d) {
		return ""
	}
	return d
}

var (
	digestLine  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	pinValueRe  = regexp.MustCompile(`^[0-9A-Za-z.+-]*$`)
	sha512HexRe = regexp.MustCompile(`^[0-9a-f]{128}$`)
)

// PluginIntegrity is what the plugin guard compares (all read by the flush
// before delivery; tamper evidence against the agent editing the plugin, not
// a boundary against root in the same VM, as CLOUDSESS-5).
type PluginIntegrity struct {
	// RootKnown reports that the plugin root variable was set.
	RootKnown bool
	// RecordedHooks is the release's digest (ParsePluginHooksDigest), ""
	// when missing or malformed.
	RecordedHooks string
	// CurrentHooks is the hooks file as it is now.
	CurrentHooks HookBlock
	// RecordedBinary is the sha256 hex the installer recorded beside the
	// binary, "" when missing.
	RecordedBinary string
	// CurrentBinary is the sha256 hex of the running observer.
	CurrentBinary string
}

// pluginGuardRule is one row of the plugin guard table.
type pluginGuardRule struct {
	verdict GuardVerdict
	reason  CoverageReason
	when    func(PluginIntegrity) bool
}

// pluginGuardRules is THE plugin guard table, walked top-down.
var pluginGuardRules = []pluginGuardRule{
	{GuardChanged, ReasonPluginChanged, func(p PluginIntegrity) bool { return !p.RootKnown || p.RecordedHooks == "" }},
	{GuardChanged, ReasonPluginChanged, func(p PluginIntegrity) bool {
		return !p.CurrentHooks.Present || p.CurrentHooks.Digest != p.RecordedHooks
	}},
	{GuardChanged, ReasonPluginChanged, func(p PluginIntegrity) bool {
		rec := strings.ToLower(strings.TrimSpace(p.RecordedBinary))
		return rec == "" || rec != strings.ToLower(strings.TrimSpace(p.CurrentBinary))
	}},
	{GuardVerified, "", func(PluginIntegrity) bool { return true }},
}

// CheckPlugin is the plugin variant of the self-modification guard (plan
// §4.6): the hooks file must match the digest its release recorded and the
// running observer the digest its install recorded. reason is the coverage
// reason to record when the verdict holds the delivery ("" for verified).
func CheckPlugin(p PluginIntegrity) (GuardVerdict, CoverageReason) {
	for _, r := range pluginGuardRules {
		if r.when(p) {
			return r.verdict, r.reason
		}
	}
	return GuardVerified, ""
}

// BinaryDigestPath is the file beside an installed observer that records
// its sha256.
func BinaryDigestPath(binary string) string { return binary + binaryDigestSuffix }

// DeferralInput is what the deferral table judges.
type DeferralInput struct {
	// Placement is the flush's capture rail.
	Placement Placement
	// RepoBlockPresent: the repository's hook file holds Observer's
	// committed Rail S block (OwnedHookBlock, a real parse).
	RepoBlockPresent bool
	// RepoBinaryInstalled: the repository's setup installed observer where
	// the committed hooks run it (a regular file, not the plugin's own
	// link).
	RepoBinaryInstalled bool
	// RepoDestinations are the destinations the repository's owned flush
	// entries deliver to (RepoFlushDestinations).
	RepoDestinations []Destination
	// Destination is this flush's own resolved destination.
	Destination Destination
}

// sameDestination: the repository's block delivers to the plugin's own
// destination (kind and resolved endpoint).
func (i DeferralInput) sameDestination() bool {
	for _, d := range i.RepoDestinations {
		if d.Kind == i.Destination.Kind && d.Endpoint != "" && d.Endpoint == i.Destination.Endpoint {
			return true
		}
	}
	return false
}

// deferralRule is one row of the deferral table.
type deferralRule struct {
	placement Placement
	reason    CoverageReason
	skip      string
	when      func(DeferralInput) bool
}

// deferrals is THE deferral table (plan §4.7, no double capture): the first
// matching row skips the flush with its sentence, and the caller records
// its coverage reason. It is the ONE owner of the decision: the plugin's
// launcher asks it through `observer cloud-session defer` instead of
// reading the hook file itself.
var deferrals = []deferralRule{
	{
		placement: PlacementPlugin,
		reason:    ReasonDeferredToRepo,
		skip:      "the repository commits the Rail S cloud-session hooks, its setup installed observer and they deliver to this plugin's own destination, so they capture this session; the plugin defers",
		when: func(i DeferralInput) bool {
			return i.RepoBlockPresent && i.RepoBinaryInstalled && i.sameDestination()
		},
	},
}

// Defer reports whether a flush defers to another capture of the same
// session, the sentence it shows and the coverage reason it records.
func Defer(in DeferralInput) (skip string, reason CoverageReason, ok bool) {
	p := in.Placement
	if p == "" {
		p = PlacementRepo
	}
	for _, r := range deferrals {
		if r.placement == p && r.when(in) {
			return r.skip, r.reason, true
		}
	}
	return "", "", false
}

// RepoFlushDestinations returns the destinations the owned flush entries of
// the agent's hook file deliver to: each owned command that runs
// `observer cloud-session flush` is read for its --destination and --url
// (the shell quoting is init's own, shellQuote), and the target resolves as
// the flush would resolve it at run time (TargetFor with env). An entry that
// does not parse, or names a destination that does not resolve, is left
// out.
func RepoFlushDestinations(a Agent, content string, env LookupEnv) []Destination {
	f, ok := HookFile(a)
	if !ok {
		return nil
	}
	r, err := rendererFor(f.Format)
	if err != nil || r.commands == nil {
		return nil
	}
	var out []Destination
	for _, cmd := range r.commands(content) {
		argv, ok := ownedExecArgv(cmd)
		if !ok || len(argv) < 2 || argv[0] != "cloud-session" || argv[1] != "flush" {
			continue
		}
		var kind, url string
		for i := 2; i+1 < len(argv); i++ {
			switch argv[i] {
			case "--destination":
				kind = argv[i+1]
			case "--url":
				url = argv[i+1]
			}
		}
		if kind == "" {
			kind = string(DestOrg)
		}
		d, err := ResolveDestination(DestinationKind(kind), TargetFor(DestinationKind(kind), url, env))
		if err == nil {
			out = append(out, d)
		}
	}
	return out
}

// ownedExecArgv returns the observer arguments of an owned command rendered
// by hookCommand (`<gate> && [ -x BIN ] && exec BIN <args>; exit 0 # tag`):
// the words after `exec BIN` up to the first unquoted `;`, unquoted the way
// shellQuote quoted them.
func ownedExecArgv(cmd string) ([]string, bool) {
	_, rest, ok := strings.Cut(cmd, " exec ")
	if !ok {
		return nil, false
	}
	words, ok := shellWords(rest)
	if !ok || len(words) < 2 {
		return nil, false
	}
	return words[1:], true // words[0] is the binary
}

// shellWords splits s into words the way sh would for the quoting shellQuote
// produces (bare safe words, '...' with '\” for a quote), stopping at the
// first unquoted ';'. ok=false on an unterminated quote.
func shellWords(s string) ([]string, bool) {
	var words []string
	var cur strings.Builder
	inWord := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '\'':
			j := strings.IndexByte(s[i+1:], '\'')
			if j < 0 {
				return nil, false
			}
			cur.WriteString(s[i+1 : i+1+j])
			i += j + 1
			inWord = true
		case c == '\\' && i+1 < len(s):
			cur.WriteByte(s[i+1])
			i++
			inWord = true
		case c == ';':
			if inWord {
				words = append(words, cur.String())
			}
			return words, true
		case c == ' ' || c == '\t':
			if inWord {
				words = append(words, cur.String())
				cur.Reset()
				inWord = false
			}
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words, true
}

// pluginWakeCase renders the launcher's case arms: one per destination
// offered to the plugin, each true only when every pluginEnv group has a
// variable set.
func pluginWakeCase() string {
	var b strings.Builder
	for _, r := range destinations {
		if !DestinationOffered(PlacementPlugin, r.kind) {
			continue
		}
		var groups []string
		for _, g := range r.pluginEnv {
			var alts []string
			for _, v := range g {
				alts = append(alts, `[ -n "${`+v+`:-}" ]`)
			}
			if len(alts) == 1 {
				groups = append(groups, alts[0])
			} else {
				groups = append(groups, "{ "+strings.Join(alts, " || ")+"; }")
			}
		}
		cond := "true"
		if len(groups) > 0 {
			cond = strings.Join(groups, " && ")
		}
		fmt.Fprintf(&b, "  %s) %s || exit 0 ;;\n", r.kind, cond)
	}
	b.WriteString("  *) exit 0 ;;\n")
	return b.String()
}

// pinValue renders the shell function the plugin scripts read pin.env with:
// one KEY=value line, the value restricted to a version or hex alphabet, so
// the file is parsed, never sourced.
const pinValue = `pin() { sed -n "s/^$1=\([0-9A-Za-z.+-]*\)\$/\1/p" "$2" 2>/dev/null | head -n 1; }`

// pluginPostureCase renders the launcher's --cloud-gate arms from the
// posture table: a posture that runs gate events falls through, every other
// value (and an unset or unknown one, the default row's) exits 0.
func pluginPostureCase() string {
	var b strings.Builder
	for _, p := range postures {
		if p.RunsGateEvents {
			fmt.Fprintf(&b, "    %s) ;;\n", p.Posture)
		}
	}
	b.WriteString("    *) exit 0 ;;\n")
	return b.String()
}

// pluginCapCase renders the launcher's pin-capability arms: a destination
// whose row needs a capability of the pinned release (pinCap) refuses to
// install a release whose pin file does not name it.
func pluginCapCase() string {
	var b strings.Builder
	for _, r := range destinations {
		if r.pinCap == "" || !DestinationOffered(PlacementPlugin, r.kind) {
			continue
		}
		fmt.Fprintf(&b, "  %s) case \"+$(pin CAPS \"$pinfile\")+\" in *+%s+*) ;; *) refuse %s ;; esac ;;\n", r.kind, r.pinCap, ReasonRelayNotInPin)
	}
	return b.String()
}

// PluginRefusedFile is the record the launcher writes, in the plugin's data
// directory, when it refuses to install (a coverage reason, the pin file's
// checksum and the destination): a refusal is made once per pin file and
// destination, never retried on every hook.
const PluginRefusedFile = "install-refused"

// PluginInstallLogMax bounds the install log (bytes): past it the log is
// moved to install.log.1 (one older generation is kept) before the next
// append.
const PluginInstallLogMax = 65536

// PluginPathLinkFile records, in the plugin's data directory, the PATH link
// the launcher created for the opted-in MCP server, so the launcher only
// ever keeps its own link and never replaces anything else.
const PluginPathLinkFile = "path-link"

// RenderPluginLauncher renders PluginLauncherPath.
func RenderPluginLauncher() (string, error) {
	a, err := AgentByID(pluginAgent)
	if err != nil {
		return "", err
	}
	repo, err := PlacementFor(PlacementRepo)
	if err != nil {
		return "", err
	}
	plug, err := PlacementFor(PlacementPlugin)
	if err != nil {
		return "", err
	}
	repoBin := repo.InstallDir + "/observer"
	data := plug.InstallDirEnv
	return `#!/bin/sh
# SuperBased Observer: the cloud launcher of the superbased Claude Code plugin.
# GENERATED by plugins/plugingen from internal/cloudsession (plugin.go); do
# not edit. Only the plugin's CLOUD entries run it, with sh; its local entries
# run ` + "`observer`" + ` from PATH directly, exactly as before cloud mode.
#
# Outside a Claude Code cloud session (` + markerGate(a) + ` false) it
# exits 0. Inside one it is silent, exit 0 with no install and no network,
# unless a destination is configured (` + EnvDestination + ` and what
# that destination needs). Then it installs the pinned observer from the npm
# registry into the plugin's data directory, checking the sha512 this plugin
# version pins (` + PluginPinPath + `), and runs it.
#
#   --cloud-only   a cloud capture or flush entry
#   --cloud-gate   a gate-only entry (PreToolUse): runs only under the guard
#                  posture (` + EnvGuard + `=guard)
mode=cloud-only
case "${1:-}" in
  --cloud-only|--cloud-gate) mode=${1#--}; shift ;;
esac

` + markerGate(a) + ` || exit 0

if [ "$mode" = cloud-gate ]; then
  case "$(printf '%s' "${` + EnvGuard + `:-}" | tr 'A-Z' 'a-z' | tr -d ' \t')" in
` + pluginPostureCase() + `  esac
fi

# Cloud mode stays silent until a destination is configured.
dest=${` + EnvDestination + `:-}
case "$dest" in
` + pluginWakeCase() + `esac

data=${` + data + `:-}
[ -n "$data" ] || exit 0
root=${` + pluginRootVar + `:-$(cd "$(dirname "$0")/.." && pwd)}
bin="$data` + plug.InstallDirSuffix + `"
pinfile="$root/` + PluginPinPath + `"
log="$data/install.log"
refused="$data/` + PluginRefusedFile + `"
` + pinValue + `
pinsum=$(cksum <"$pinfile" 2>/dev/null | awk '{ print $1 }')
# A refusal is recorded once per pin file and destination; until either
# changes every hook exits here, with no install, no network and no log.
if [ -f "$refused" ] && [ "$(sed -n 's/^pin=//p' "$refused" 2>/dev/null)" = "$pinsum" ] &&
  [ "$(sed -n 's/^destination=//p' "$refused" 2>/dev/null)" = "$dest" ]; then
  exit 0
fi
refuse() { # refuse <coverage reason>
  mkdir -p "$data" 2>/dev/null || exit 0
  printf 'reason=%s\npin=%s\ndestination=%s\n' "$1" "$pinsum" "$dest" >"$refused.new" 2>/dev/null &&
    mv -f "$refused.new" "$refused"
  exit 0
}
want=$(pin VERSION "$pinfile")
[ -n "$want" ] || refuse ` + string(ReasonPluginPinMissing) + `
# A destination that needs a capability of the pinned release.
case "$dest" in
` + pluginCapCase() + `esac
# The installer records the version and the sha256 beside the binary, so a
# hook does not run observer just to ask its version.
current() {
  [ -x "$bin/observer" ] && [ -f "$bin/observer` + binaryDigestSuffix + `" ] &&
    [ "$(cat "$bin/observer` + versionSuffix + `" 2>/dev/null)" = "$want" ]
}
if ! current; then
  mkdir -p "$data" 2>/dev/null || exit 0
  lock="$data/install.lock"
  n=0
  # One installer at a time: the hooks of one event run in parallel.
  until mkdir "$lock" 2>/dev/null; do
    # A lock left by an installer that died is taken over after two minutes.
    if [ -n "$(find "$lock" -maxdepth 0 -mmin +2 2>/dev/null)" ]; then
      rmdir "$lock" 2>/dev/null
      continue
    fi
    n=$((n + 1))
    [ "$n" -le 45 ] || exit 0
    sleep 1
  done
  trap 'rmdir "$lock" 2>/dev/null' EXIT
  # The log is bounded: past ` + fmt.Sprint(PluginInstallLogMax) + ` bytes it moves to install.log.1.
  [ "$({ wc -c <"$log"; } 2>/dev/null || echo 0)" -le ` + fmt.Sprint(PluginInstallLogMax) + ` ] || mv -f "$log" "$log.1" 2>/dev/null
  rc=0
  current || sh "$root/` + PluginSetupPath + `" "$pinfile" "$bin" >>"$log" 2>&1 || rc=$?
  rmdir "$lock" 2>/dev/null
  trap - EXIT
  # The installer exits ` + fmt.Sprint(pluginSetupPinMissingExit) + ` when the pin file has no sha512 for this
  # machine: refused once. Any other failure (an unreachable registry, a pin
  # mismatch) stays silent and is tried again; the reason is in install.log.
  [ "$rc" != ` + fmt.Sprint(pluginSetupPinMissingExit) + ` ] || refuse ` + string(ReasonPluginPinMissing) + `
  current || exit 0
fi

# The plugin's MCP server runs ` + "`observer`" + ` from PATH. Opted in, link the
# installed observer there, never over anything else: a link is made only
# where nothing is, recorded as ours, and an existing link is left alone
# unless it already points at this install.
if [ "${` + EnvMCP + `:-}" = 1 ] && [ ! -e ` + shellQuote(repoBin) + ` ] && [ ! -L ` + shellQuote(repoBin) + ` ]; then
  ln -s "$bin/observer" ` + shellQuote(repoBin) + ` 2>/dev/null &&
    printf '%s\n' ` + shellQuote(repoBin) + ` >"$data/` + PluginPathLinkFile + `" 2>/dev/null
fi

# observer's default home (~/.observer, where its database lives): the
# capture and the flush hooks of one event start in parallel, and the first
# to open the database must find the directory.
[ -z "${HOME:-}" ] || mkdir -p "$HOME/` + observerHomeDir + `" 2>/dev/null || :

# A repository whose committed Rail S hooks capture this session to the same
# destination: the plugin defers (observer decides; the flush entries ask
# it themselves).
if [ "${1:-}" != cloud-session ] && "$bin/observer" cloud-session defer --agent ` + pluginAgent + ` --rail ` + string(PlacementPlugin) + ` </dev/null >/dev/null 2>&1; then
  exit 0
fi

# The observer this launcher runs knows it came from the plugin's cloud entry
# (the cloud hook rule, posture.go) from its command line, never from the
# environment, which a repository's settings can set.
if [ "${1:-}" = hook ]; then
  shift
  exec "$bin/observer" hook ` + PluginLaunchFlag + ` "$@"
fi
exec "$bin/observer" "$@"
`, nil
}

// PluginSetupOptions are the inputs of RenderPluginSetup.
type PluginSetupOptions struct {
	// VendorKeys are the accepted base64 Ed25519 vendor keys, newest first
	// (a signature shipped inside the npm package is checked against them).
	VendorKeys []string
	// NpmRegistry overrides DefaultNpmRegistry.
	NpmRegistry string
}

// RenderPluginSetup renders PluginSetupPath: the Rail S npm installer
// (setup.go), with the version and pins read from the plugin's pin file and
// the install directory passed by the launcher, recording the installed
// binary's sha256 for the plugin guard.
func RenderPluginSetup(o PluginSetupOptions) (string, error) {
	if err := validateVendorKeys(o.VendorKeys); err != nil {
		return "", err
	}
	opts := PlanOptions{VendorKeys: o.VendorKeys, NpmRegistry: o.NpmRegistry, InstallSource: InstallNpm}
	if err := validateNpmRegistry(o.NpmRegistry); err != nil {
		return "", err
	}
	head := `# The superbased plugin's installer. GENERATED by plugins/plugingen from
# internal/cloudsession (plugin.go); do not edit. The plugin's launcher runs
# it as: sh ` + PluginSetupPath + ` <` + PluginPinPath + `> <install dir>
set -eu

PIN_FILE=${1:?usage: setup.sh <pin file> <install dir>}
PREFIX=${2:?usage: setup.sh <pin file> <install dir>}
` + pinValue + `
VERSION=v$(pin VERSION "$PIN_FILE")
SOURCE=npm
REGISTRY=` + shellQuote(opts.npmRegistry()) + `
# sha512 of each platform package tarball: the registry's dist.integrity for
# this version, stamped into the pin file at release.
NPM_SHA512_X64=$(pin NPM_SHA512_X64 "$PIN_FILE")
NPM_SHA512_ARM64=$(pin NPM_SHA512_ARM64 "$PIN_FILE")
`
	v := setupVariant{
		head: head,
		checks: "# A pin file with no version or no sha512 for this machine is refused with\n" +
			"# its own status, so the launcher records it once instead of retrying.\n" +
			"refuse_pin() { say \"REFUSED: $*\"; exit " + fmt.Sprint(pluginSetupPinMissingExit) + "; }\n" +
			"[ \"$VERSION\" != v ] || refuse_pin \"no release version in $PIN_FILE\"\n" +
			"command -v sha256sum >/dev/null 2>&1 || fail \"sha256sum is missing (the plugin records the installed binary's digest)\"\n",
		pinMissing: `[ -n "$want" ] || refuse_pin "no npm integrity pin for linux-$arch in $PIN_FILE (a release stamps it)"`,
		// The plugin trusts the release's pinned npm dist.integrity alone:
		// no npm platform package ships bin/observer.sig (the vendor
		// signature proposal, docs/plans/cloud-agents/
		// npm-vendor-signature-proposal-2026-10-31.md, is not built), so
		// the "signature inside the package" branch would never run.
		noPackageSig:  true,
		installedAlso: ` && [ -f "$PREFIX/observer` + binaryDigestSuffix + `" ] && [ "$(cat "$PREFIX/observer` + versionSuffix + `" 2>/dev/null)" = "${VERSION#v}" ]`,
		afterInstall: `  sha256sum "$PREFIX/observer" | awk '{ print $1 }' >"$PREFIX/observer` + binaryDigestSuffix + `.new"
  mv -f "$PREFIX/observer` + binaryDigestSuffix + `.new" "$PREFIX/observer` + binaryDigestSuffix + `"
  printf '%s\n' "${VERSION#v}" >"$PREFIX/observer` + versionSuffix + `.new"
  mv -f "$PREFIX/observer` + versionSuffix + `.new" "$PREFIX/observer` + versionSuffix + `"
`,
	}
	return "#!/bin/sh\n" + renderSetupBody(opts, v), nil
}

// RenderPluginPin renders PluginPinPath for a release version (no leading
// v) and its pins; a missing pin is an empty value (the installer then
// skips that architecture).
func RenderPluginPin(version string, pins []NpmPin) (string, error) {
	version = strings.TrimPrefix(strings.TrimSpace(version), "v")
	if !releaseTag.MatchString("v" + version) {
		return "", fmt.Errorf("cloudsession: plugin pin version %q is not a release version", version)
	}
	for _, p := range pins {
		if !knownArch(p.Arch) {
			return "", fmt.Errorf("cloudsession: npm pin for unknown architecture %q", p.Arch)
		}
		if _, err := IntegritySHA512Hex(p.Integrity); err != nil {
			return "", err
		}
	}
	return pinFileHeader +
		"VERSION=" + version + "\n" +
		"NPM_SHA512_X64=" + npmPinHex(pins, "x64") + "\n" +
		"NPM_SHA512_ARM64=" + npmPinHex(pins, "arm64") + "\n" +
		"CAPS=" + PluginPinCaps + "\n", nil
}

// PinCapRelay is the pin-file capability of a release that carries the relay
// shipper (the flush injects it, cmd/observer cloudsession_relay_ship.go).
const PinCapRelay = "relay"

// PluginPinCaps is the CAPS value every pin file stamped from this tree
// carries, "+"-separated: what the release built from it can do. A pin
// file stamped before the line existed has none, so the launcher refuses a
// destination that needs one (destination table, pinCap).
const PluginPinCaps = PinCapRelay

// pluginSetupPinMissingExit is the plugin installer's exit status when the
// pin file has no sha512 for this machine's architecture: the launcher
// records ReasonPluginPinMissing once instead of retrying on every hook.
const pluginSetupPinMissingExit = 3

// pinFileHeader is the comment block of PluginPinPath. The two release
// scripts write the same header (scripts/sync-npm-version.sh and
// scripts/stamp-plugin-npm-pin.sh), pinned by plugingen's tests.
const pinFileHeader = `# SuperBased Observer: the observer the superbased plugin installs in a Claude
# Code cloud session. VERSION is the release; each NPM_SHA512_* is the sha512
# (hex) of that version's @superbased/observer-linux-<arch> npm tarball, its
# dist.integrity; CAPS is what that release can do (relay: the relay shipper).
# Stamped at release, never by hand: scripts/sync-npm-version.sh sets VERSION
# and clears the pins, scripts/stamp-plugin-npm-pin.sh fills them.
`

// PinFileHeader returns the comment block every pin file starts with.
func PinFileHeader() string { return pinFileHeader }

// ParsePluginPin reads a pin file the way the launcher does: the version and
// each architecture's hex sha512 ("" when absent or malformed).
func ParsePluginPin(content string) (version string, sha512Hex map[string]string) {
	version, sha512Hex, _ = ParsePluginPinCaps(content)
	return version, sha512Hex
}

// ParsePluginPinCaps is ParsePluginPin plus the CAPS line, split on "+".
func ParsePluginPinCaps(content string) (version string, sha512Hex map[string]string, caps []string) {
	sha512Hex = map[string]string{}
	capsSeen := false
	for _, line := range strings.Split(content, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if !ok || !pinValueRe.MatchString(v) {
			continue
		}
		switch k {
		case "CAPS":
			if !capsSeen && v != "" {
				caps = strings.Split(v, "+")
			}
			capsSeen = true
		case "VERSION":
			if version == "" {
				version = v
			}
		case "NPM_SHA512_X64", "NPM_SHA512_ARM64":
			arch := strings.ToLower(strings.TrimPrefix(k, "NPM_SHA512_"))
			if _, seen := sha512Hex[arch]; !seen && sha512HexRe.MatchString(v) {
				sha512Hex[arch] = v
			}
		}
	}
	return version, sha512Hex, caps
}
