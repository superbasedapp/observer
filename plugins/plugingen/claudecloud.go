package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/marmutapp/superbased-observer/internal/cloudsession"
	"github.com/marmutapp/superbased-observer/internal/update"
)

// claudecloud.go is the cloud mode of the Claude Code plugin (lane CCP-A,
// operator ruling L-432: ONE plugin, the existing superbased plugin, gains a
// cloud mode; plan of record
// docs/plans/cloud-agents/claude-code-cloud-plugin-plan-2026-11-29.md).
//
// The hook EVENTS and their observer ARGUMENTS still come from the
// registrar (internal/hook), exactly as before. What changes is the binary
// resolution named in the package comment: instead of `observer` on PATH,
// every command runs the plugin's launcher with sh, which runs `observer`
// on PATH outside a cloud session (so nothing local changes) and, in a
// Claude Code cloud session with a destination configured, the pinned
// observer it installs into the plugin's data directory. The launcher, the
// installer, the flush entries and the hooks digest are rendered by
// internal/cloudsession, the owner of Rail S's tables.

// claudeCloudPluginRoot is the plugin directory's path in the plugins tree.
const claudeCloudPluginRoot = "claude-code/" + pluginDir + "/"

// claudeCodeStampedFiles are the files of the Claude Code plugin that are
// NOT generated: the pin file, stamped at release by
// scripts/sync-npm-version.sh (version, pins cleared) and
// scripts/stamp-plugin-npm-pin.sh (pins). The stray-file test consults this
// list, like openCodeHandWrittenFiles.
func claudeCodeStampedFiles() []string {
	return []string{claudeCloudPluginRoot + cloudsession.PluginPinPath}
}

// pluginHookCmd is one command of a Claude Code hook group. Decoded
// strictly from the registrar's output, so a field the registrar adds
// fails generation instead of being dropped from the plugin.
type pluginHookCmd struct {
	Type    string `json:"type"`
	Command string `json:"command"`
	Timeout int    `json:"timeout,omitempty"`
}

// pluginHookGroup is one {matcher, hooks} group.
type pluginHookGroup struct {
	Matcher string          `json:"matcher,omitempty"`
	Hooks   []pluginHookCmd `json:"hooks"`
}

// claudePluginHooks turns the registrar's hooks into the plugin's: every
// registrar command `observer <args>` stays EXACTLY as the registrar wrote
// it (the local entries, byte for byte what the plugin shipped before cloud
// mode: no shell wrapper, so a Windows machine that runs hooks through
// PowerShell is unaffected; lane CCP-INT finding B1), and cloud mode adds
// separate entries beside them, in the group with their matcher: a
// --cloud-only capture entry for each event Rail S captures, a --cloud-gate
// entry for the gate-only events, and a --cloud-only entry per Rail S flush
// binding.
func claudePluginHooks(reg map[string]json.RawMessage) (map[string]json.RawMessage, error) {
	groups := map[string][]pluginHookGroup{}
	localArgs := map[string][]string{}
	for event, raw := range reg {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var gs []pluginHookGroup
		if err := dec.Decode(&gs); err != nil {
			return nil, fmt.Errorf("plugingen: claude-code hook %s: %w", event, err)
		}
		for gi := range gs {
			for _, h := range gs[gi].Hooks {
				rest, ok := strings.CutPrefix(h.Command, pathBinary+" ")
				if !ok || h.Type != "command" {
					return nil, fmt.Errorf("plugingen: claude-code hook %s: %q is not a PATH-resolved observer command", event, h.Command)
				}
				if _, seen := localArgs[event]; !seen {
					localArgs[event] = strings.Fields(rest)
				}
			}
		}
		groups[event] = gs
	}
	cloud, err := cloudsession.PluginCloudEntries(func(event string) ([]string, bool) {
		a, ok := localArgs[event]
		return a, ok
	})
	if err != nil {
		return nil, err
	}
	flushes, err := cloudsession.PluginFlushEntries()
	if err != nil {
		return nil, err
	}
	for _, f := range append(cloud, flushes...) {
		matcher := f.Matcher
		gs := groups[f.Event]
		placed := false
		for gi := range gs {
			if gs[gi].Matcher == matcher || (matcher == "" && gs[gi].Matcher == "*") {
				gs[gi].Hooks = append(gs[gi].Hooks, pluginHookCmd{Type: "command", Command: f.Command, Timeout: f.TimeoutSeconds})
				placed = true
				break
			}
		}
		if !placed {
			gs = append(gs, pluginHookGroup{Matcher: matcher, Hooks: []pluginHookCmd{{Type: "command", Command: f.Command, Timeout: f.TimeoutSeconds}}})
		}
		groups[f.Event] = gs
	}
	out := make(map[string]json.RawMessage, len(groups))
	for event, gs := range groups {
		raw, err := json.Marshal(gs)
		if err != nil {
			return nil, fmt.Errorf("plugingen: claude-code hook %s: %w", event, err)
		}
		out[event] = raw
	}
	return out, nil
}

// claudeCloudFiles renders the cloud-mode files the generator owns: the
// launcher, the installer and the hooks digest (over the rendered hooks
// file, so the plugin guard's baseline is exactly what ships).
func claudeCloudFiles(hooksJSON []byte) ([]outFile, error) {
	launcher, err := cloudsession.RenderPluginLauncher()
	if err != nil {
		return nil, err
	}
	setup, err := cloudsession.RenderPluginSetup(cloudsession.PluginSetupOptions{VendorKeys: vendorKeysBase64()})
	if err != nil {
		return nil, err
	}
	digest, err := cloudsession.RenderPluginHooksDigest(string(hooksJSON))
	if err != nil {
		return nil, err
	}
	return []outFile{
		{Path: claudeCloudPluginRoot + cloudsession.PluginLauncherPath, Data: []byte(launcher)},
		{Path: claudeCloudPluginRoot + cloudsession.PluginSetupPath, Data: []byte(setup)},
		{Path: claudeCloudPluginRoot + cloudsession.PluginHooksDigestPath, Data: []byte(digest)},
	}, nil
}

// vendorKeysBase64 are the vendor verification keys compiled into observer
// (internal/update), base64, newest first: a signature shipped inside the
// npm package is checked against them, as the Rail S installer does.
func vendorKeysBase64() []string {
	var out []string
	for _, k := range update.VendorPublicKeys() {
		out = append(out, base64.StdEncoding.EncodeToString(k))
	}
	return out
}

// errNoCloudCapture guards the README's event list.
var errNoCloudCapture = errors.New("plugingen: the claude-code agent row captures no event in the cloud")

// cloudCaptureEventList is the README's list of events captured in a cloud
// session, from the agent row.
func cloudCaptureEventList() (string, error) {
	ev := cloudsession.PluginCloudCaptureEvents()
	if len(ev) == 0 {
		return "", errNoCloudCapture
	}
	sort.Strings(ev)
	return strings.Join(ev, ", "), nil
}

// cloudEnvTable renders the README table of the variables cloud mode reads.
func cloudEnvTable() string {
	desc := map[string]string{
		cloudsession.EnvDestination: "`org` (your organization's server-managed settings) or `relay` (an individual's sealed relay). Anything else, or unset, keeps cloud mode silent.",
		cloudsession.EnvURL:         "The org destination's origin (https); the flush appends the ingest route.",
		cloudsession.EnvToken:       "The org cloud capture token (`sbocc_...`), sent as `Authorization: Bearer`.",
		cloudsession.EnvTokenFile:   "A file holding that token, instead of the variable.",
		cloudsession.EnvShare:       "`full_content` or `metadata_only`. Advisory for the org: the org decides each session's share from the claimed member. Unset is metadata only.",
		cloudsession.EnvRelayKey:    "The relay destination: your node's public key (`sborpk1_...`), which every envelope is sealed to.",
		cloudsession.EnvRelayURL:    "The relay origin; unset is `" + cloudsession.DefaultRelayURL + "`.",
		cloudsession.EnvRelayMAC:    "The relay destination: the sender secret your node generated and showed once; your node refuses a frame without it. Never sent to the relay.",
		cloudsession.EnvRelayToken:  "Not recommended: the relay put token, for an environment that cannot hold a network secret on the relay host.",
		cloudsession.EnvGuard:       "`capture` (the default; unset or anything else) only captures the gate events; `guard` runs the same guard decisions as on your machine.",
		cloudsession.EnvMCP:         "`1` lets the plugin's MCP server run in the cloud session (it costs the MCP tool schema on every turn).",
	}
	var b strings.Builder
	b.WriteString("| Variable | Meaning |\n|---|---|\n")
	for _, n := range cloudsession.PluginEnvNames() {
		fmt.Fprintf(&b, "| `%s` | %s |\n", n, desc[n])
	}
	return b.String()
}
