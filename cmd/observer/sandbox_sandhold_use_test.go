//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandbox"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote/sandhold"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
)

// sandholdUseEnv is the connect routes' environment with the real config
// under the temporary home (the plan reads the file, not the component
// stub), and a live apply that only counts.
func sandholdUseEnv(t *testing.T) (cfgPath, obs string, applied *int) {
	t.Helper()
	_, obs = sandholdConnectEnv(t)
	home, _ := os.UserHomeDir()
	cfgPath = filepath.Join(home, ".observer", "config.toml")
	n := 0
	saved := sandholdUseRouteIO
	sandholdUseRouteIO = func(configPath string) sandholdUseIO {
		io := sandholdUseIOFor(configPath, "dashboard")
		io.applyLive = func(context.Context) string { n++; return sandboxLiveApplied }
		return io
	}
	t.Cleanup(func() { sandholdUseRouteIO = saved })
	return cfgPath, obs, &n
}

// sandholdUsePlace reads the place view's "use".
func sandholdUsePlace(t *testing.T) sandholdUseView {
	t.Helper()
	code, _, raw := sandholdConnectCall(t, nil, http.MethodGet, "/api/terminal/sandbox/sandhold", "", false)
	if code != http.StatusOK {
		t.Fatalf("place: %d %s", code, raw)
	}
	var v struct {
		Use *sandholdUseView `json:"use"`
	}
	if err := json.Unmarshal([]byte(raw), &v); err != nil || v.Use == nil {
		t.Fatalf("place has no use view: %v %s", err, raw)
	}
	return *v.Use
}

func sandholdUsePost(t *testing.T, caller sandholdCaller, path, fp string) (int, map[string]any, string) {
	t.Helper()
	return sandholdConnectCall(t, caller, http.MethodPost, path, `{"fingerprint":"`+fp+`"}`, true)
}

// sandholdUseAgentCaller names every request an AI agent's (the profiles
// routes test has its own, sandholdAgentCaller).
func sandholdUseAgentCaller(context.Context, netip.AddrPort, netip.AddrPort) (string, string) {
	return dashapi.InitiatorAgent, "sess-1"
}

func sandholdUseSettings(t *testing.T, cfgPath string) (config.TerminalSandboxConfig, bool) {
	t.Helper()
	st, err := sandholdUseLoad(context.Background(), cfgPath, sandholdUseIOFor(cfgPath, "cli"))
	if err != nil {
		t.Fatal(err)
	}
	return st.cfg.Terminal.Sandbox, st.selected
}

// TestSandholdUseFreshInstall is the button on a fresh install end to end:
// the list it shows, the refusals (no confirm token, an agent, a stale
// list), the apply (four settings, a small file, applied live), a second
// press, and Stop using SandHold putting each back.
func TestSandholdUseFreshInstall(t *testing.T) {
	cfgPath, obs, applied := sandholdUseEnv(t)

	v := sandholdUsePlace(t)
	if v.InUse || v.CanUndo || len(v.Changes) != 4 || v.Fingerprint == "" {
		t.Fatalf("fresh install: %+v", v)
	}
	var settings []string
	for _, c := range v.Changes {
		settings = append(settings, c.Setting)
	}
	want := []string{sandholdUseKeyComponent, sandholdUseKeyEnabled, sandholdUseKeyBackends, sandholdUseKeyDefaultOn}
	if !slices.Equal(settings, want) {
		t.Fatalf("changes %v, want %v", settings, want)
	}
	if v.Changes[2].From != "[bwrap]" || v.Changes[2].To != "[sandhold, bwrap]" {
		t.Fatalf("backends change: %+v", v.Changes[2])
	}

	// No confirm token: refused before anything is read.
	if code, _, raw := sandholdConnectCall(t, nil, http.MethodPost, "/api/terminal/sandbox/sandhold/use", `{"fingerprint":"`+v.Fingerprint+`"}`, false); code != http.StatusForbidden {
		t.Fatalf("no confirm token: %d %s", code, raw)
	}
	// An agent's process: refused, nothing written.
	if code, m, raw := sandholdUsePost(t, sandholdUseAgentCaller, "/api/terminal/sandbox/sandhold/use", v.Fingerprint); code != http.StatusForbidden || m["code"] != "agent_initiated" {
		t.Fatalf("agent: %d %s", code, raw)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("an agent's refused Use SandHold wrote the config: %v", err)
	}
	// No fingerprint, and a stale one.
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use", ""); code != http.StatusBadRequest {
		t.Fatalf("no fingerprint: %d %s", code, raw)
	}
	if code, m, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use", "0123456789abcdef01234567"); code != http.StatusConflict || m["code"] != "stale" {
		t.Fatalf("stale: %d %s", code, raw)
	}

	code, m, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use", v.Fingerprint)
	if code != http.StatusOK {
		t.Fatalf("use: %d %s", code, raw)
	}
	if ch, _ := m["changed"].([]any); len(ch) != 4 {
		t.Fatalf("use answered changed %v", m["changed"])
	}
	if *applied != 1 {
		t.Fatalf("live apply ran %d times, want 1", *applied)
	}
	sb, selected := sandholdUseSettings(t, cfgPath)
	if !selected || !sb.Enabled || !sb.DefaultOn || !slices.Equal(sb.Backends, []string{"sandhold", "bwrap"}) {
		t.Fatalf("after use: selected %v %+v", selected, sb)
	}
	text, _ := os.ReadFile(cfgPath)
	if n := strings.Count(strings.TrimSpace(string(text)), "\n") + 1; n > 10 {
		t.Fatalf("Use SandHold wrote a %d-line config (re-serialized?):\n%s", n, text)
	}
	if v := sandholdUsePlace(t); !v.InUse || !v.CanUndo || len(v.Changes) != 0 || len(v.Undo) != 4 {
		t.Fatalf("in use: %+v", v)
	}

	// A second press has nothing to change.
	if code, m, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use", v.Fingerprint); code != http.StatusConflict || m["code"] != "nothing_to_change" {
		t.Fatalf("second use: %d %s", code, raw)
	}

	// Stop using SandHold: the person's too (it turns sandboxed launches
	// back off), bound to its own list.
	u := sandholdUsePlace(t)
	if code, m, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use/undo", u.Fingerprint+"x"); code != http.StatusConflict || m["code"] != "stale" {
		t.Fatalf("undo with the wrong list: %d %s", code, raw)
	}
	if code, m, raw := sandholdUsePost(t, sandholdUseAgentCaller, "/api/terminal/sandbox/sandhold/use/undo", u.UndoFingerprint); code != http.StatusForbidden || m["code"] != "agent_initiated" {
		t.Fatalf("an agent's undo: %d %s", code, raw)
	}
	if sb, selected := sandholdUseSettings(t, cfgPath); !selected || !sb.Enabled {
		t.Fatalf("an agent's refused undo changed the settings: selected %v %+v", selected, sb)
	}
	// Nothing turned the AI apps' sandboxes on here, so the undo does not
	// speak of them.
	if strings.Contains(u.Undo[0].Label, "AI apps") {
		t.Fatalf("undo label %q", u.Undo[0].Label)
	}
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use/undo", u.UndoFingerprint); code != http.StatusOK {
		t.Fatalf("undo: %d %s", code, raw)
	}
	sb, selected = sandholdUseSettings(t, cfgPath)
	if selected || sb.Enabled || sb.DefaultOn || len(sb.Backends) != 0 {
		t.Fatalf("after undo: selected %v %+v", selected, sb)
	}
	// Use SandHold created the file, so Stop using SandHold removes it.
	if text, err := os.ReadFile(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("undo left the file Use SandHold created (%v):\n%s", err, text)
	}
	if rec, err := sandholdUseLoadRecord(obs); err != nil || rec != nil {
		t.Fatalf("undo kept the record: %+v %v", rec, err)
	}
	if v := sandholdUsePlace(t); v.InUse || v.CanUndo || len(v.Changes) != 4 {
		t.Fatalf("after undo: %+v", v)
	}
	if code, m, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use/undo", u.UndoFingerprint); code != http.StatusConflict || m["code"] != "nothing_to_change" {
		t.Fatalf("second undo: %d %s", code, raw)
	}
}

// sandholdUseHandWritten is an operator's own config: comments, other
// sections, a backends list of their own.
const sandholdUseHandWritten = `# my observer config
[observer]
# keep the log quiet
log_level = "warn"

[terminal.sandbox]
# my order: bwrap first, then containers
backends = ["bwrap", "oci"]
`

// TestSandholdUseKeepsTheFile: Use SandHold edits only its keys in a
// hand-written file (comments kept, nothing re-serialized), and Stop using
// SandHold puts the operator's own backends list back exactly.
func TestSandholdUseKeepsTheFile(t *testing.T) {
	cfgPath, obs, _ := sandholdUseEnv(t)
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(sandholdUseHandWritten), 0o600); err != nil {
		t.Fatal(err)
	}
	v := sandholdUsePlace(t)
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use", v.Fingerprint); code != http.StatusOK {
		t.Fatalf("use: %d %s", code, raw)
	}
	text, _ := os.ReadFile(cfgPath)
	for _, keep := range []string{"# my observer config", "# keep the log quiet", "# my order: bwrap first, then containers", `log_level = "warn"`} {
		if !strings.Contains(string(text), keep) {
			t.Fatalf("Use SandHold dropped %q:\n%s", keep, text)
		}
	}
	if grew := strings.Count(string(text), "\n") - strings.Count(sandholdUseHandWritten, "\n"); grew > 6 {
		t.Fatalf("Use SandHold grew the file by %d lines (re-serialized?):\n%s", grew, text)
	}
	sb, _ := sandholdUseSettings(t, cfgPath)
	if !slices.Equal(sb.Backends, []string{"sandhold", "bwrap", "oci"}) {
		t.Fatalf("backends %v", sb.Backends)
	}

	u := sandholdUsePlace(t)
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use/undo", u.UndoFingerprint); code != http.StatusOK {
		t.Fatalf("undo: %d %s", code, raw)
	}
	text, _ = os.ReadFile(cfgPath)
	if string(text) != sandholdUseHandWritten {
		t.Fatalf("undo did not give the operator's file back byte for byte:\n%s", text)
	}
	if rec, _ := sandholdUseLoadRecord(obs); rec != nil {
		t.Fatalf("undo kept the record: %+v", rec)
	}
}

// TestSandholdUseUndoLeavesWhatThePersonChanged: a key the person changed
// again after Use SandHold stays as they set it; the undo names it.
func TestSandholdUseUndoLeavesWhatThePersonChanged(t *testing.T) {
	cfgPath, _, _ := sandholdUseEnv(t)
	v := sandholdUsePlace(t)
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use", v.Fingerprint); code != http.StatusOK {
		t.Fatalf("use: %d %s", code, raw)
	}
	// The person unchecks Run in sandbox by default in Settings.
	if err := sandboxSetupConfigWriter(cfgPath)(context.Background(), func(c *config.Config) error {
		c.Terminal.Sandbox.DefaultOn = false
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	u := sandholdUsePlace(t)
	if u.InUse || !u.CanUndo || len(u.Undo) != 3 || !slices.Contains(u.Kept, sandholdUseKeyDefaultOn) {
		t.Fatalf("after the person's change: %+v", u)
	}
	// Use SandHold again offers only that key back, keeping the first
	// record's earlier values.
	if len(u.Changes) != 1 || u.Changes[0].Setting != sandholdUseKeyDefaultOn {
		t.Fatalf("use again offers %+v", u.Changes)
	}
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use/undo", u.UndoFingerprint); code != http.StatusOK {
		t.Fatalf("undo: %d %s", code, raw)
	}
	sb, selected := sandholdUseSettings(t, cfgPath)
	if selected || sb.Enabled || sb.DefaultOn || len(sb.Backends) != 0 {
		t.Fatalf("after undo: selected %v %+v", selected, sb)
	}
}

// TestSandholdUseUndoPutsARemovalBack: a component the person had removed
// goes back on the remove list. Here the AI apps' sandboxes are on, so the
// undo says they go off with SandHold: they run only on SandHold (the one
// row that holds app boxes), though their own component stays selected.
func TestSandholdUseUndoPutsARemovalBack(t *testing.T) {
	cfgPath, _, _ := sandholdUseEnv(t)
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte("[components]\nadd = [\"terminals.sandbox\", \""+sandholdUseAppsComponent+"\"]\nremove = [\""+sandholdComponent+"\"]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v := sandholdUsePlace(t)
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use", v.Fingerprint); code != http.StatusOK {
		t.Fatalf("use: %d %s", code, raw)
	}
	if _, selected := sandholdUseSettings(t, cfgPath); !selected {
		t.Fatal("the component is not on after Use SandHold")
	}
	u := sandholdUsePlace(t)
	if len(u.Undo) == 0 || u.Undo[0].Setting != sandholdUseKeyComponent || !strings.Contains(u.Undo[0].Label, "sandboxes for your AI apps, which run on SandHold, go off too") {
		t.Fatalf("undo list %+v", u.Undo)
	}
	if code, _, raw := sandholdUsePost(t, nil, "/api/terminal/sandbox/sandhold/use/undo", u.UndoFingerprint); code != http.StatusOK {
		t.Fatalf("undo: %d %s", code, raw)
	}
	st, err := sandholdUseLoad(context.Background(), cfgPath, sandholdUseIOFor(cfgPath, "cli"))
	if err != nil {
		t.Fatal(err)
	}
	if st.selected || !slices.Equal(st.cfg.Components.Remove, []string{sandholdComponent}) || !slices.Contains(st.cfg.Components.Add, sandholdUseAppsComponent) {
		t.Fatalf("after undo: %+v", st.cfg.Components)
	}
}

// TestSandholdUseProbeFirst: the probe marks the row that heads the
// enabled backends list, so the picker can start on it.
func TestSandholdUseProbeFirst(t *testing.T) {
	cfg := config.Default().Terminal.Sandbox
	cfg.Enabled, cfg.Backends = true, []string{"sandhold", "bwrap"}
	ok := sandbox.Availability{Available: true, Verdict: sandbox.VerdictAvailable, Backend: "bwrap", BackendVersion: "0.9.0"}
	for _, row := range sandboxBackendList(cfg, ok, nil, vocab.TierInternet) {
		if row.First != (row.ID == "sandhold") {
			t.Fatalf("row %s first = %v", row.ID, row.First)
		}
	}
}

// TestSandboxUseCmd: the CLI prints the same list, makes nothing on a dry
// run, and asks for --yes where it cannot ask.
func TestSandboxUseCmd(t *testing.T) {
	cfgPath, _, _ := sandholdUseEnv(t)
	run := func(args ...string) (string, error) {
		cmd := newSandboxUseCmd()
		var out strings.Builder
		cmd.SetOut(&out)
		cmd.SetErr(&out)
		cmd.SetIn(strings.NewReader(""))
		cmd.SetArgs(append(args, "--config", cfgPath))
		err := cmd.Execute()
		return out.String(), err
	}
	out, err := run("sandhold", "--dry-run")
	if err != nil || !strings.Contains(out, "Use SandHold changes:") || !strings.Contains(out, "[bwrap] -> [sandhold, bwrap]") || !strings.Contains(out, "Dry run: nothing was changed.") {
		t.Fatalf("dry run: %v\n%s", err, out)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("a dry run wrote the config: %v", err)
	}
	if out, err := run("sandhold"); err == nil || !strings.Contains(err.Error(), "--yes") {
		t.Fatalf("no terminal, no --yes: %v\n%s", err, out)
	}
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("an unanswered run wrote the config: %v", err)
	}
	if _, err := run("e2b"); err == nil {
		t.Fatal("another backend was accepted")
	}
	if out, err := run("sandhold", "--undo"); err != nil || !strings.Contains(out, "Nothing to put back") {
		t.Fatalf("undo with nothing to undo: %v\n%s", err, out)
	}
}

// TestSandholdUseNextKnowsTheConnection: after Use SandHold a machine that is
// already connected (here through its organization) is told to open New
// Terminal, not to connect (org-path finding, 2026-12-02).
func TestSandholdUseNextKnowsTheConnection(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	sandholdUseNext(&b, dir)
	if !strings.Contains(b.String(), "Next: connect this machine") {
		t.Fatalf("not connected: %q", b.String())
	}
	// A key connection names the node's org too; only an org connection is
	// "through your organization".
	if err := sandholdSaveConnection(dir, sandhold.Connection{URL: "https://node.example", Org: "acme"}); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	sandholdUseNext(&b, dir)
	if s := b.String(); !strings.Contains(s, "already connected to SandHold node https://node.example. Next: open New Terminal.") {
		t.Fatalf("connected with a key: %q", s)
	}
	if err := sandholdSaveConnection(dir, sandhold.Connection{URL: "https://node.example", Org: "org_1", OrgIssuer: "https://org.example"}); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	sandholdUseNext(&b, dir)
	if s := b.String(); strings.Contains(s, "connect this machine") || !strings.Contains(s, "already connected to SandHold node https://node.example through your organization") {
		t.Fatalf("connected: %q", s)
	}
}
