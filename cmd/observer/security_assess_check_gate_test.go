//go:build !sbo_omit_security

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// The gate in the penetration test's self-check (secassess.EvaluateGate): which
// categories have few logged requests, how much is left, and a distinct "not done
// yet" status. The gate itself is held by internal/secassess; these cases hold
// what the command reads and prints.

// gateProject writes probe.json (with the gate block when gate is set) and a
// probes.jsonl with n answered requests in each category of perCat into the
// project's run folder.
func gateProject(t *testing.T, root string, budget int, gate *secassess.GateSettings, perCat map[string]int) {
	t.Helper()
	dir := filepath.Join(root, ".observer", "assessments", checkRun)
	cfg := map[string]any{"schema": secassess.ProbeConfigSchema, "run_id": checkRun, "origin": "http://127.0.0.1:3000", "budget": budget, "pace_rps": 5, "max_bytes": 65536}
	if gate != nil {
		cfg["gate"] = gate
	}
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(filepath.Join(dir, "probe.json"), append(b, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	n := 0
	for cat, count := range perCat {
		for i := 0; i < count; i++ {
			n++
			line, _ := json.Marshal(secassess.ProbeRecord{
				V: secassess.ProbeRecordVersion, ID: fmt.Sprintf("p%d", n), TS: "2026-12-17T10:00:00.000Z", Role: "attack", WSTG: cat,
				Method: "GET", Path: fmt.Sprintf("/r%d", n), ReqHeaders: []secassess.ProbeHeader{}, Sent: true, Status: 200, RespHeaders: []secassess.ProbeHeader{}, Cost: 1,
			})
			log.Write(line)
			log.WriteByte('\n')
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "probes.jsonl"), []byte(log.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSecurityAssessCheckGate(t *testing.T) {
	start := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	securityAssessCheckNow = func() time.Time { return start.Add(10 * time.Minute) }
	t.Cleanup(func() { securityAssessCheckNow = time.Now })
	pt := secassess.SchemaExample(secassess.SchemaInput{Contract: secassess.ContractPentest, RunID: checkRun, PromptVersion: "pt.9"})
	gate := &secassess.GateSettings{StartedAt: start.Format(time.RFC3339), TimeBoxMinutes: 45, Categories: []string{"INPV", "ATHZ", "SESS", "BUSL"}}
	cases := []struct {
		name    string
		budget  int
		gate    *secassess.GateSettings
		perCat  map[string]int
		wantErr error
		must    []string
		mustNot []string
	}{
		// Four categories on a 600 request, 45 minute run: the bar is the ceiling, 25.
		{
			"thin categories with room left", 600, gate,
			map[string]int{"INPV": 30, "ATHZ": 30},
			errSecurityAssessNotDone,
			[]string{"Read without anything", "Request log (Observer's own count from the request helper's log; quote these numbers in the report's limits, not your own count): 60 of 600 requests used, 540 left; about 35 of 45 minutes left.", "The bar: each test category needs at least 25 logged requests", "SESS: 0 of 25 (25 more requests)", "BUSL: 0 of 25 (25 more requests)", "Reaching the bar needs about 50 more requests in all.", "NOT DONE YET", "finished only when this check says DONE or the request budget is spent"},
			[]string{"INPV: ", "ATHZ: "},
		},
		// The 2026-12-17 benchmark: every category topped up to the old floor of 3 with
		// most of the budget left. It is not done.
		{
			"every category at the old floor of 3 is not done", 600, gate,
			map[string]int{"INPV": 3, "ATHZ": 3, "SESS": 3, "BUSL": 3},
			errSecurityAssessNotDone,
			[]string{"INPV: 3 of 25 (22 more requests)", "Reaching the bar needs about 88 more requests in all.", "NOT DONE YET"},
			[]string{"DONE: "},
		},
		{
			"every category covered", 600, gate,
			map[string]int{"INPV": 25, "ATHZ": 25, "SESS": 25, "BUSL": 25},
			nil,
			[]string{"DONE: every test category has reached the bar of logged requests"},
			[]string{"NOT DONE"},
		},
		{
			"budget spent", 40, gate,
			map[string]int{"INPV": 20, "ATHZ": 20},
			nil,
			[]string{"DONE: the request budget is spent", "Say in the report's limits which categories were not tested"},
			[]string{"NOT DONE"},
		},
		{
			"a run with no gate block says nothing about completeness", 600, nil,
			map[string]int{"INPV": 20},
			nil,
			[]string{"Read without anything"},
			[]string{"NOT DONE", "DONE:", "Request log"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, rel := checkProject(t, pt)
			gateProject(t, root, tc.budget, tc.gate, tc.perCat)
			out, err := runCheck(t, root, rel, "", false)
			if !errors.Is(err, tc.wantErr) || (tc.wantErr == nil && err != nil) {
				t.Fatalf("err = %v, want %v\n%s", err, tc.wantErr, out)
			}
			for _, m := range tc.must {
				if !strings.Contains(out, m) {
					t.Errorf("the output lacks %q:\n%s", m, out)
				}
			}
			for _, m := range tc.mustNot {
				if strings.Contains(out, m) {
					t.Errorf("the output has %q:\n%s", m, out)
				}
			}
		})
	}
}

// TestSecurityAssessCheckGateJSON: the JSON report carries the gate for a pen
// test with one and omits it for a threat model, and a file that would be
// refused keeps its own error (the validator's first, then the gate's).
func TestSecurityAssessCheckGateJSON(t *testing.T) {
	start := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	securityAssessCheckNow = func() time.Time { return start.Add(10 * time.Minute) }
	t.Cleanup(func() { securityAssessCheckNow = time.Now })
	gate := &secassess.GateSettings{StartedAt: start.Format(time.RFC3339), TimeBoxMinutes: 45, Categories: []string{"INPV", "SESS"}}
	pt := secassess.SchemaExample(secassess.SchemaInput{Contract: secassess.ContractPentest, RunID: checkRun, PromptVersion: "pt.9"})
	root, rel := checkProject(t, pt)
	gateProject(t, root, 600, gate, map[string]int{"INPV": 25})
	out, err := runCheck(t, root, rel, "", true)
	if !errors.Is(err, errSecurityAssessNotDone) {
		t.Fatalf("err = %v\n%s", err, out)
	}
	var js struct {
		Gate *secassess.GateResult `json:"gate"`
	}
	if jerr := json.Unmarshal([]byte(out), &js); jerr != nil || js.Gate == nil {
		t.Fatalf("no gate in the JSON: %v\n%s", jerr, out)
	}
	if js.Gate.State != secassess.GateNotDone || js.Gate.Why != secassess.GateWhyThin || len(js.Gate.Thin) != 1 || js.Gate.Thin[0] != "SESS" || js.Gate.RequestsLeft != 575 || js.Gate.Bar != 25 || js.Gate.MinutesLeft != 35 {
		t.Errorf("gate: %+v", js.Gate)
	}
	tm := secassess.SchemaExample(secassess.SchemaInput{Contract: secassess.ContractThreatModel, RunID: checkRun, PromptVersion: "tm.9"})
	root, rel = checkProject(t, tm)
	gateProject(t, root, 600, gate, map[string]int{"INPV": 9})
	if out, err = runCheck(t, root, rel, "", true); err != nil || strings.Contains(out, `"gate"`) {
		t.Errorf("a threat model has no gate: %v\n%s", err, out)
	}
	// A pen test the validator would refuse keeps the validator's error.
	bad := strings.Replace(pt, `"run_id":"`+checkRun+`"`, `"run_id":"0000000000000000"`, 1)
	root, rel = checkProject(t, bad)
	gateProject(t, root, 600, gate, map[string]int{"INPV": 9})
	if out, err = runCheck(t, root, rel, "", false); !errors.Is(err, errSecurityAssessCheck) || !strings.Contains(out, "NOT DONE YET") {
		t.Errorf("a refused file still says what is left: %v\n%s", err, out)
	}
}
