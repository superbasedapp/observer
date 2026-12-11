//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/cfgfmt"
	"github.com/marmutapp/superbased-observer/internal/componentstate"
	"github.com/marmutapp/superbased-observer/internal/componentsvc"
	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
)

// The round-2 review of Use SandHold (v1.49.1): Stop using SandHold puts the
// file back byte for byte (M1), restores [components] surgically (M2),
// leaves nothing half-applied on a managed node (M3), reads and writes the
// person's file rather than the governed config (M4), refreshes a stale
// record (S1), refuses when the module is removed (S2) and serializes under
// one lock (S6).

// sandholdUseTestIO is Use SandHold's IO with componentsvc's real previews
// and apply, under a governance the test sets (*managed), and no live apply.
func sandholdUseTestIO(cfgPath string, managed *bool) sandholdUseIO {
	gov := func() componentstate.Governed {
		if managed != nil && *managed {
			return componentstate.Governed{OrgManaged: true, OrgName: "Acme", Source: "legacy_pinned"}
		}
		return componentstate.Governed{}
	}
	svc := func() (*componentsvc.Service, error) {
		return componentsvc.New(componentsvc.Options{ConfigPath: cfgPath, Governed: func(context.Context) componentstate.Governed { return gov() }})
	}
	return sandholdUseIO{
		governed:   func(context.Context, config.Config) componentstate.Governed { return gov() },
		components: svc,
	}
}

// sandholdUsePersonComponents makes a component change the way the person
// would in Components (componentsvc's preview, then its apply).
func sandholdUsePersonComponents(t *testing.T, io sandholdUseIO, ch componentsvc.Change) {
	t.Helper()
	ctx := context.Background()
	s, err := io.components()
	if err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(ctx, ch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Apply(ctx, ch, componentsvc.ApplyOptions{ExpectFingerprint: p.Fingerprint}); err != nil {
		t.Fatal(err)
	}
}

// sandholdUseWrite writes the config file (nothing when text is "absent").
func sandholdUseWrite(t *testing.T, cfgPath, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfgPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// sandholdUseRun applies Use SandHold as the person saw it.
func sandholdUseRun(t *testing.T, cfgPath, obs string, io sandholdUseIO) sandholdUseView {
	t.Helper()
	ctx := context.Background()
	v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
	if err != nil {
		t.Fatal(err)
	}
	if v.Refused != "" {
		t.Fatalf("refused: %s", v.Refused)
	}
	after, _, err := sandholdUseApply(ctx, cfgPath, obs, v.Fingerprint, io)
	if err != nil {
		t.Fatalf("use: %v", err)
	}
	return after
}

// sandholdUseStop runs Stop using SandHold as the person saw it.
func sandholdUseStop(t *testing.T, cfgPath, obs string, io sandholdUseIO) sandholdUseView {
	t.Helper()
	ctx := context.Background()
	v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
	if err != nil {
		t.Fatal(err)
	}
	after, _, err := sandholdUseUndo(ctx, cfgPath, obs, v.UndoFingerprint, io)
	if err != nil {
		t.Fatalf("undo (list %+v): %v", v.Undo, err)
	}
	return after
}

// TestSandholdUseUndoByteForByte (M1): Use SandHold then Stop using SandHold
// gives back the same file, byte for byte, whatever the file held: no file
// (it is removed again), a backends list in the person's own spelling, the
// legacy backend key, a hand-written file, keys set to false, a
// [components] block of their own, a file without a final line ending.
func TestSandholdUseUndoByteForByte(t *testing.T) {
	const absent = "\x00absent"
	pins := "[[terminal.sandbox.oci.install_script_pins]]\ntool = \"claude-code\"\nversion = \"1.0.0\"\nsha256 = \"" + strings.Repeat("a", 64) + "\"\n"
	cases := []struct {
		name, text string
		// setup, when set, changes the file after text is written, the
		// way the person would (through componentsvc); the undo must give
		// back the file as setup left it.
		setup func(t *testing.T, io sandholdUseIO)
	}{
		{"no file", absent, nil},
		{"only a backends list", "[terminal.sandbox]\nbackends = [\"bwrap\",\"oci\"]\n", nil},
		{"the legacy backend key", "[terminal.sandbox]\nbackend = \"bwrap\"\n", nil},
		{"a hand-written file", sandholdUseHandWritten, nil},
		{"keys set to false", "[terminal.sandbox]\nenabled = false\ndefault_on = false # off for now\n", nil},
		{"a components block of its own", "[components]\nadd = [\"terminals.sandbox\", \"" + sandholdUseAppsComponent + "\"]\nremove = [\"" + sandholdComponent + "\"]\n", nil},
		{"no final line ending", "[observer]\nlog_level = \"warn\"", nil},
		{"an explicit terminal table", "[terminal]\nenabled = true\n", nil},
		// Round 3 (A): a [header] Use SandHold adds over a sub-table goes
		// again, and a table dotted keys define gets dotted keys.
		{"only a sub-table of terminal.sandbox", "[terminal.sandbox.oci]\nallow_rootful = false\n", nil},
		{"a dotted top-level key", "terminal.sandbox.enabled = true\n", nil},
		{"dotted keys under [terminal]", "[terminal]\nsandbox.backends = [\"bwrap\"]\n", nil},
		// Round 4 (MUST 1): remove keeps its place in [components], above
		// add and below its comment, when Use SandHold empties it.
		{"remove then add, as componentsvc writes them", "[observer]\nlog_level = \"warn\"\n", func(t *testing.T, io sandholdUseIO) {
			sandholdUsePersonComponents(t, io, componentsvc.Change{Remove: []string{sandholdComponent}})
			sandholdUsePersonComponents(t, io, componentsvc.Change{Add: []string{"terminals.sandbox.oci"}})
		}},
		{"remove above add", "[components]\nremove = [\"" + sandholdComponent + "\"]\nadd = [\"terminals.sandbox.oci\"]\n", nil},
		{"remove above add after a distro", "[components]\ndistro = \"developer\"\nremove = [\"" + sandholdComponent + "\"]\nadd = [\"terminals.sandbox.oci\"]\n", nil},
		{"a comment above remove", "[components]\n# my removals\nremove = [\"" + sandholdComponent + "\"]\n", nil},
		// Round 4 (MUST 2): an array of tables under terminal.sandbox does
		// not hide the [terminal.sandbox] header Use SandHold adds.
		{"only an array of tables under terminal.sandbox", pins, nil},
		{"a sub-table and an array of tables", "[terminal.sandbox.oci]\nallow_rootful = false\n\n" + pins, nil},
		{"an array of tables, then another table", pins + "\n[observer]\nlog_level = \"warn\"\n", nil},
		{"its own header and an array of tables", "[terminal.sandbox]\nenabled = false\n\n" + pins, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfgPath, obs, _ := sandholdUseEnv(t)
			if tc.text != absent {
				sandholdUseWrite(t, cfgPath, tc.text)
			}
			io := sandholdUseTestIO(cfgPath, nil)
			want := tc.text
			if tc.setup != nil {
				tc.setup(t, io)
				b, err := os.ReadFile(cfgPath)
				if err != nil {
					t.Fatal(err)
				}
				want = string(b)
			}
			if v := sandholdUseRun(t, cfgPath, obs, io); !v.InUse || !v.CanUndo {
				t.Fatalf("after use: %+v", v)
			}
			if sb, selected := sandholdUseSettings(t, cfgPath); !selected || !sb.Enabled || !sb.DefaultOn || sb.Backends[0] != "sandhold" {
				t.Fatalf("not in use: selected %v %+v", selected, sb)
			}
			// The file Use SandHold leaves defines no table twice (TOML 1.0
			// forbids it; the decoder alone would not notice).
			mid, err := os.ReadFile(cfgPath)
			if err != nil {
				t.Fatal(err)
			}
			if twice, err := cfgfmt.TOMLDefinedTwice(mid); err != nil || len(twice) > 0 {
				t.Fatalf("Use SandHold defines %v twice (%v):\n%s", twice, err, mid)
			}
			if v := sandholdUseStop(t, cfgPath, obs, io); v.CanUndo || len(v.Kept) != 0 {
				t.Fatalf("after undo: %+v", v)
			}
			got, err := os.ReadFile(cfgPath)
			if tc.text == absent {
				if !os.IsNotExist(err) {
					t.Fatalf("the file Use SandHold created is still there (%v):\n%s", err, got)
				}
			} else if string(got) != want {
				t.Fatalf("not byte for byte:\nwant %q\ngot  %q", want, got)
			}
			if rec, err := sandholdUseLoadRecord(obs); err != nil || rec != nil {
				t.Fatalf("record after undo: %+v %v", rec, err)
			}
		})
	}
}

// TestSandholdUseUndoKeepsTheComponentsBlock (M2): with a component added by
// the person after Use SandHold, Stop using SandHold takes only
// terminals.sandbox.sandhold out of the add list. It never resets the block:
// no remove list appears, the person's components stay on, no other
// component is gained.
func TestSandholdUseUndoKeepsTheComponentsBlock(t *testing.T) {
	cfgPath, obs, _ := sandholdUseEnv(t)
	sandholdUseWrite(t, cfgPath, "[components]\nadd = [\"terminals.sandbox.oci\", \"terminals.sandbox\"]\n")
	io := sandholdUseTestIO(cfgPath, nil)
	sandholdUseRun(t, cfgPath, obs, io)
	// The person turns on another component in Components.
	sandholdUsePersonComponents(t, io, componentsvc.Change{Add: []string{sandholdUseAppsComponent}})
	v := sandholdUseStop(t, cfgPath, obs, io)
	if len(v.Kept) != 0 {
		t.Fatalf("kept %v", v.Kept)
	}
	st, err := sandholdUseLoad(context.Background(), cfgPath, io)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{sandholdUseAppsComponent, "terminals.sandbox", "terminals.sandbox.oci"}
	if st.selected || !slices.Equal(st.cfg.Components.Add, want) || len(st.cfg.Components.Remove) != 0 {
		t.Fatalf("after undo: selected %v %+v", st.selected, st.cfg.Components)
	}
	text, _ := os.ReadFile(cfgPath)
	if strings.Contains(string(text), "remove") || strings.Contains(string(text), "readopt") {
		t.Fatalf("undo rewrote [components]:\n%s", text)
	}
}

// TestSandholdUseManagedNode (M3): on a node whose organization manages its
// components, the real componentsvc refuses removing a component, so Use
// SandHold refuses to turn the component on (nothing written); with the
// component already on it changes only the three keys and puts them back
// byte for byte; and a Use made before the node was managed is undone for
// the three keys only, the component named as kept, nothing half-applied.
func TestSandholdUseManagedNode(t *testing.T) {
	ctx := context.Background()
	t.Run("refused up front", func(t *testing.T) {
		cfgPath, obs, _ := sandholdUseEnv(t)
		managed := true
		io := sandholdUseTestIO(cfgPath, &managed)
		// componentsvc's own refusal of the removal an undo would need.
		svc, _ := io.components()
		if p, err := svc.Preview(ctx, componentsvc.Change{Remove: []string{sandholdComponent}}); err != nil || len(p.ManagedRefused) == 0 {
			t.Fatalf("componentsvc does not refuse a removal on a managed node: %+v %v", p, err)
		}
		v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
		if err != nil || v.Refused == "" {
			t.Fatalf("view: %+v %v", v, err)
		}
		_, _, err = sandholdUseApply(ctx, cfgPath, obs, v.Fingerprint, io)
		var se *sandboxSetupError
		if !errors.As(err, &se) || se.status != http.StatusForbidden || se.code != dashapi.SandboxSetupCodeNotAllowedByOrg {
			t.Fatalf("apply: %v", err)
		}
		if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
			t.Fatalf("a refused Use SandHold wrote the config: %v", err)
		}
		if rec, _ := sandholdUseLoadRecord(obs); rec != nil {
			t.Fatalf("a refused Use SandHold kept a record: %+v", rec)
		}
	})
	t.Run("component already on", func(t *testing.T) {
		cfgPath, obs, _ := sandholdUseEnv(t)
		const orig = "[components]\nadd = [\"terminals.sandbox\", \"terminals.sandbox.sandhold\"]\n"
		sandholdUseWrite(t, cfgPath, orig)
		managed := true
		io := sandholdUseTestIO(cfgPath, &managed)
		v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
		if err != nil || v.Refused != "" || len(v.Changes) != 3 {
			t.Fatalf("view: %+v %v", v, err)
		}
		sandholdUseRun(t, cfgPath, obs, io)
		sandholdUseStop(t, cfgPath, obs, io)
		if got, _ := os.ReadFile(cfgPath); string(got) != orig {
			t.Fatalf("not byte for byte:\n%s", got)
		}
	})
	t.Run("managed after the Use", func(t *testing.T) {
		cfgPath, obs, _ := sandholdUseEnv(t)
		managed := false
		io := sandholdUseTestIO(cfgPath, &managed)
		sandholdUseRun(t, cfgPath, obs, io)
		managed = true
		v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
		if err != nil || len(v.Undo) != 3 || !slices.Contains(v.Kept, sandholdUseKeyComponent) || v.KeptWhy[sandholdUseKeyComponent] != sandholdKeptByOrg {
			t.Fatalf("view: %+v %v", v, err)
		}
		after := sandholdUseStop(t, cfgPath, obs, io)
		if !slices.Contains(after.Kept, sandholdUseKeyComponent) {
			t.Fatalf("the undo does not say what it left: %+v", after)
		}
		sb, selected := sandholdUseSettings(t, cfgPath)
		if !selected || sb.Enabled || sb.DefaultOn || len(sb.Backends) != 0 {
			t.Fatalf("after undo: selected %v %+v", selected, sb)
		}
		if got, _ := os.ReadFile(cfgPath); strings.Contains(string(got), "[terminal") {
			t.Fatalf("undo left Use SandHold's sandbox keys:\n%s", got)
		}
		if rec, _ := sandholdUseLoadRecord(obs); rec != nil {
			t.Fatalf("record after undo: %+v", rec)
		}
	})
}

// sandholdUsePin writes the organization's governance sidecar beside the
// default database (~/.observer).
func sandholdUsePin(t *testing.T, cfgPath, pinned string) {
	t.Helper()
	body := `{"schema":1,"state":"applied","pinned":{` + pinned + `}}`
	if err := os.WriteFile(filepath.Join(filepath.Dir(cfgPath), config.GovernanceSidecarFilename), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestSandholdUseReadsThePersonsFile (M4): with an organization's backends
// pin, Use SandHold changes the person's own list (oci kept), says what
// applies under the pin, and Stop using SandHold puts the person's list
// back; a pin that leaves SandHold out refuses it, nothing written.
func TestSandholdUseReadsThePersonsFile(t *testing.T) {
	ctx := context.Background()
	const orig = "[terminal.sandbox]\nbackends = [\"bwrap\", \"oci\"]\n"
	t.Run("a pin that keeps SandHold", func(t *testing.T) {
		cfgPath, obs, _ := sandholdUseEnv(t)
		sandholdUseWrite(t, cfgPath, orig)
		sandholdUsePin(t, cfgPath, `"terminal.sandbox.backends":["bwrap","sandhold"]`)
		io := sandholdUseTestIO(cfgPath, nil)
		v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
		if err != nil || v.Refused != "" {
			t.Fatalf("view: %+v %v", v, err)
		}
		var backends *sandholdUseChange
		for i := range v.Changes {
			if v.Changes[i].Setting == sandholdUseKeyBackends {
				backends = &v.Changes[i]
			}
		}
		if backends == nil || backends.From != "[bwrap, oci]" || backends.To != "[sandhold, bwrap, oci]" || !strings.Contains(v.Effective, "[sandhold, bwrap]") {
			t.Fatalf("changes %+v effective %q", v.Changes, v.Effective)
		}
		sandholdUseRun(t, cfgPath, obs, io)
		file, err := config.Load(config.LoadOptions{GlobalPath: cfgPath, GovernanceSidecar: config.NoGovernanceSidecar})
		if err != nil || !slices.Equal(file.Terminal.Sandbox.Backends, []string{"sandhold", "bwrap", "oci"}) {
			t.Fatalf("file backends %v %v", file.Terminal.Sandbox.Backends, err)
		}
		sandholdUseStop(t, cfgPath, obs, io)
		if got, _ := os.ReadFile(cfgPath); string(got) != orig {
			t.Fatalf("not the person's file:\n%s", got)
		}
	})
	t.Run("a pin that leaves SandHold out", func(t *testing.T) {
		cfgPath, obs, _ := sandholdUseEnv(t)
		sandholdUseWrite(t, cfgPath, orig)
		sandholdUsePin(t, cfgPath, `"terminal.sandbox.backends":["bwrap"]`)
		io := sandholdUseTestIO(cfgPath, nil)
		v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
		if err != nil || !strings.Contains(v.Refused, "leaves SandHold out") {
			t.Fatalf("view: %+v %v", v, err)
		}
		_, _, err = sandholdUseApply(ctx, cfgPath, obs, v.Fingerprint, io)
		var se *sandboxSetupError
		if !errors.As(err, &se) || se.code != dashapi.SandboxSetupCodeNotAllowedByOrg {
			t.Fatalf("apply: %v", err)
		}
		if got, _ := os.ReadFile(cfgPath); string(got) != orig {
			t.Fatalf("a refused Use SandHold changed the file:\n%s", got)
		}
	})
}

// TestSandholdUseRefreshesAStaleRecord (S1): the person turns everything
// back by hand to values of their own, then uses SandHold again: Stop using
// SandHold then puts back their values, not the first Use's.
func TestSandholdUseRefreshesAStaleRecord(t *testing.T) {
	ctx := context.Background()
	cfgPath, obs, _ := sandholdUseEnv(t)
	io := sandholdUseTestIO(cfgPath, nil)
	sandholdUseRun(t, cfgPath, obs, io)
	// By hand: the component off, sandboxing off, their own list, Run in
	// sandbox unchecked.
	sandholdUsePersonComponents(t, io, componentsvc.Change{Remove: []string{sandholdComponent}})
	if _, err := config.WriteKeyEdits(cfgPath, config.KeyEditPlan{Edits: []config.KeyEdit{
		{Path: sandholdUseKeyPaths[2], Present: true, Value: false},
		{Path: sandholdUseKeyPaths[3], Present: true, Value: []any{"oci"}},
		{Path: sandholdUseKeyPaths[4], Present: true, Value: false},
	}}); err != nil {
		t.Fatal(err)
	}
	between, _ := os.ReadFile(cfgPath)
	// The component's add key is back as it was (absent), so only the three
	// sandbox keys are the person's own now.
	if v, err := sandholdUsePlanView(ctx, cfgPath, obs, io); err != nil || v.CanUndo || len(v.Kept) != 3 {
		t.Fatalf("between: %+v %v", v, err)
	}
	sandholdUseRun(t, cfgPath, obs, io)
	sandholdUseStop(t, cfgPath, obs, io)
	if got, _ := os.ReadFile(cfgPath); string(got) != string(between) {
		t.Fatalf("the stale record clobbered the person's values:\nwant %q\ngot  %q", between, got)
	}
}

// TestSandholdUseModuleRemoved (S2): with the Sandboxes and VMs module on the
// remove list, adding SandHold by name would turn the whole module back on,
// so Use SandHold refuses and says to turn the module on in Components;
// nothing is written.
func TestSandholdUseModuleRemoved(t *testing.T) {
	ctx := context.Background()
	cfgPath, obs, _ := sandholdUseEnv(t)
	const orig = "[components]\nremove = [\"terminals.sandbox\"]\n"
	sandholdUseWrite(t, cfgPath, orig)
	io := sandholdUseTestIO(cfgPath, nil)
	v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
	if err != nil || !strings.Contains(v.Refused, "Sandboxes and VMs module") {
		t.Fatalf("view: %+v %v", v, err)
	}
	_, _, err = sandholdUseApply(ctx, cfgPath, obs, v.Fingerprint, io)
	var se *sandboxSetupError
	if !errors.As(err, &se) || se.status != http.StatusConflict || se.code != sandholdUseCodeRefused {
		t.Fatalf("apply: %v", err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != orig {
		t.Fatalf("a refused Use SandHold changed the file:\n%s", got)
	}
}

// TestSandholdUseOneAtATime (S6): two presses at once make one change; the
// other finds nothing to change, and the record is owner-only.
func TestSandholdUseOneAtATime(t *testing.T) {
	ctx := context.Background()
	cfgPath, obs, _ := sandholdUseEnv(t)
	io := sandholdUseTestIO(cfgPath, nil)
	v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg   sync.WaitGroup
		errs = make([]error, 2)
	)
	for i := range errs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, _, errs[i] = sandholdUseApply(ctx, cfgPath, obs, v.Fingerprint, io)
		}(i)
	}
	wg.Wait()
	ok, nothing := 0, 0
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, errSandholdUseNothing):
			nothing++
		default:
			t.Fatalf("press: %v", err)
		}
	}
	if ok != 1 || nothing != 1 {
		t.Fatalf("ok %d, nothing %d", ok, nothing)
	}
	fi, err := os.Stat(sandholdUseRecordPath(obs))
	if err != nil {
		t.Fatal(err)
	}
	if mode := fi.Mode().Perm(); mode&0o077 != 0 && os.PathSeparator == '/' {
		t.Fatalf("record mode %v", mode)
	}
	sandholdUseStop(t, cfgPath, obs, io)
	if _, err := os.Stat(cfgPath); !os.IsNotExist(err) {
		t.Fatalf("file after undo: %v", err)
	}
}
