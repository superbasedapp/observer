//go:build !sbo_omit_terminals_sandbox_sandhold && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
)

// The round-3 review of Use SandHold (v1.49.1): the component and the three
// keys are one proven write that never re-serializes the file (B), a file
// it cannot change in place is refused before anything is written (C), the
// record holds what the write leaves before the write (D), and the undo
// compares each key's text, so an annotated line is kept and a comment
// added above a key stays (E).

// sandholdUseRefusedUpFront checks that Use SandHold is refused for the
// file text with a reason containing want, writes nothing (no .bak either)
// and keeps no record.
func sandholdUseRefusedUpFront(t *testing.T, text, want string) {
	t.Helper()
	ctx := context.Background()
	cfgPath, obs, _ := sandholdUseEnv(t)
	sandholdUseWrite(t, cfgPath, text)
	io := sandholdUseTestIO(cfgPath, nil)
	v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
	if err != nil || !strings.Contains(v.Refused, want) {
		t.Fatalf("view: refused %q (%v), want %q", v.Refused, err, want)
	}
	_, _, err = sandholdUseApply(ctx, cfgPath, obs, v.Fingerprint, io)
	var se *sandboxSetupError
	if !errors.As(err, &se) || se.status != http.StatusConflict || se.code != sandholdUseCodeRefused || !strings.Contains(se.msg, want) {
		t.Fatalf("apply: %v", err)
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != text {
		t.Fatalf("a refused Use SandHold changed the file:\n%s", got)
	}
	if _, err := os.Stat(cfgPath + ".bak"); !os.IsNotExist(err) {
		t.Fatalf("a refused Use SandHold wrote a .bak: %v", err)
	}
	if rec, _ := sandholdUseLoadRecord(obs); rec != nil {
		t.Fatalf("a refused Use SandHold kept a record: %+v", rec)
	}
}

// TestSandholdUseNeverReserializes (B): a [components] block written as an
// inline table, or a file whose sandbox settings sit in inline tables,
// cannot take Use SandHold's change in place: it is refused with the reason
// before anything is written, so the person's file (its comments, its
// spelling, every unset default) is never re-rendered.
func TestSandholdUseNeverReserializes(t *testing.T) {
	t.Run("an inline components table", func(t *testing.T) {
		sandholdUseRefusedUpFront(t, "components = { add = [\"terminals.sandbox\"] }\n# keep me\n[observer]\nlog_level = \"warn\" # warn\n", "components is written there as an inline table (components = { ... })")
	})
	t.Run("an inline terminal table", func(t *testing.T) {
		sandholdUseRefusedUpFront(t, "terminal = { sandbox = { enabled = false } }\n# keep me\n", "terminal is written there as an inline table (terminal = { ... })")
	})
}

// TestSandholdUseInlineSandboxTable (C): an inline [terminal] sandbox table
// is refused before the component is written; once the person writes it as
// a section, Use SandHold works and Stop using SandHold turns the component
// back off and gives back their file byte for byte.
func TestSandholdUseInlineSandboxTable(t *testing.T) {
	const inline = "[terminal]\nsandbox = { enabled = false }\n"
	sandholdUseRefusedUpFront(t, inline, "terminal.sandbox is written there as an inline table (sandbox = { ... })")

	cfgPath, obs, _ := sandholdUseEnv(t)
	sandholdUseWrite(t, cfgPath, inline)
	io := sandholdUseTestIO(cfgPath, nil)
	if v, err := sandholdUsePlanView(context.Background(), cfgPath, obs, io); err != nil || v.Refused == "" {
		t.Fatalf("view: %+v %v", v, err)
	}
	// The person writes it as a section and tries again.
	const fixed = "[terminal.sandbox]\nenabled = false\n"
	sandholdUseWrite(t, cfgPath, fixed)
	sandholdUseRun(t, cfgPath, obs, io)
	if _, selected := sandholdUseSettings(t, cfgPath); !selected {
		t.Fatal("the component is not on after Use SandHold")
	}
	sandholdUseStop(t, cfgPath, obs, io)
	if _, selected := sandholdUseSettings(t, cfgPath); selected {
		t.Fatal("Stop using SandHold left the component on")
	}
	if got, _ := os.ReadFile(cfgPath); string(got) != fixed {
		t.Fatalf("not byte for byte:\nwant %q\ngot  %q", fixed, got)
	}
}

// TestSandholdUseRecordHoldsTheWrite (D): the record kept before the write
// already holds every key as the write leaves it (its text included) and
// the written file's sha256; a write that never ran leaves nothing to put
// back and nothing named as changed since.
func TestSandholdUseRecordHoldsTheWrite(t *testing.T) {
	ctx := context.Background()
	t.Run("after the write", func(t *testing.T) {
		cfgPath, obs, _ := sandholdUseEnv(t)
		sandholdUseWrite(t, cfgPath, sandholdUseHandWritten)
		io := sandholdUseTestIO(cfgPath, nil)
		sandholdUseRun(t, cfgPath, obs, io)
		rec, err := sandholdUseLoadRecord(obs)
		if err != nil || rec == nil {
			t.Fatalf("record: %+v %v", rec, err)
		}
		st, err := sandholdUseLoad(ctx, cfgPath, io)
		if err != nil {
			t.Fatal(err)
		}
		if rec.AfterSum != st.sum || len(rec.Keys) != 4 {
			t.Fatalf("record %+v, file sum %s", rec, st.sum)
		}
		for _, k := range rec.Keys {
			if k.After.Raw == "" || !st.rawKey(k.Key).SameText(k.After) {
				t.Fatalf("%s: recorded %+v, file %+v", k.Key, k.After, st.rawKey(k.Key))
			}
		}
	})
	t.Run("a write that never ran", func(t *testing.T) {
		cfgPath, obs, _ := sandholdUseEnv(t)
		sandholdUseWrite(t, cfgPath, sandholdUseHandWritten)
		io := sandholdUseTestIO(cfgPath, nil)
		st, err := sandholdUseLoad(ctx, cfgPath, io)
		if err != nil {
			t.Fatal(err)
		}
		plan := sandholdUsePlan(st)
		text, _, err := config.RenderKeyEdits(st.text, st.raw.Exists, plan)
		if err != nil {
			t.Fatal(err)
		}
		rec, err := sandholdUseStartRecord(st, nil, plan, text)
		if err != nil {
			t.Fatal(err)
		}
		if err := sandholdUseSaveRecord(obs, rec); err != nil {
			t.Fatal(err)
		}
		// The process stops here: the record is kept, the file not written.
		v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
		if err != nil || v.CanUndo || len(v.Kept) != 0 || v.InUse {
			t.Fatalf("view: %+v %v", v, err)
		}
		// Pressing Use SandHold again works and is undone exactly.
		sandholdUseRun(t, cfgPath, obs, io)
		sandholdUseStop(t, cfgPath, obs, io)
		if got, _ := os.ReadFile(cfgPath); string(got) != sandholdUseHandWritten {
			t.Fatalf("not byte for byte:\n%s", got)
		}
	})
}

// TestSandholdUseUndoComparesText (E): a comment the person adds on a line
// Use SandHold wrote makes that line theirs (kept, named); a comment they
// add above a line Use SandHold wrote stays when the line goes.
func TestSandholdUseUndoComparesText(t *testing.T) {
	ctx := context.Background()
	cfgPath, obs, _ := sandholdUseEnv(t)
	sandholdUseWrite(t, cfgPath, sandholdUseHandWritten)
	io := sandholdUseTestIO(cfgPath, nil)
	sandholdUseRun(t, cfgPath, obs, io)
	mid, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	edited := strings.Replace(string(mid), "enabled = true", "enabled = true # I want this on", 1)
	edited = strings.Replace(edited, "default_on = true", "# checked by SandHold\ndefault_on = true", 1)
	if edited == string(mid) || strings.Count(edited, "#") != strings.Count(string(mid), "#")+2 {
		t.Fatalf("the edit did not land:\n%s", mid)
	}
	sandholdUseWrite(t, cfgPath, edited)
	v, err := sandholdUsePlanView(ctx, cfgPath, obs, io)
	if err != nil || !slices.Equal(v.Kept, []string{sandholdUseKeyEnabled}) || v.KeptWhy[sandholdUseKeyEnabled] != sandholdKeptChanged {
		t.Fatalf("view: %+v %v", v, err)
	}
	sandholdUseStop(t, cfgPath, obs, io)
	got, _ := os.ReadFile(cfgPath)
	for _, want := range []string{"enabled = true # I want this on", "# checked by SandHold", "backends = [\"bwrap\", \"oci\"]", "# my order: bwrap first, then containers"} {
		if !strings.Contains(string(got), want) {
			t.Fatalf("lost %q:\n%s", want, got)
		}
	}
	if strings.Contains(string(got), "default_on") || strings.Contains(string(got), "sandhold") {
		t.Fatalf("Use SandHold's other lines are still there:\n%s", got)
	}
}
