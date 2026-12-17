//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// TestSecurityAssessValidateRecordsTheModelUse: validating an agent run reads the
// models, the effort and a provider stop from Observer's own stored turns of the
// sessions the run made, keeps them in the stored copy the model view serves
// (names and the fallback unredacted), reads nothing for a run with no turns
// (never "no fallback"), and keeps the earlier reading when a later validation
// finds the turns gone.
func TestSecurityAssessValidateRecordsTheModelUse(t *testing.T) {
	h := newRelaxHarness(t, "")
	lines := make([]string, 30)
	for i := range lines {
		lines[i] = "x := 1"
	}
	lines[11] = "func Login(w http.ResponseWriter, r *http.Request) {"
	writeModelTestFile(t, h.root, "cmd/api/main.go", strings.Join(lines, "\n")+"\n")
	writeModelTestFile(t, h.root, secassess.ResultPaths(modelTestRun).Model, modelTestThreatModel)
	now := time.Now().UTC()
	if _, err := h.runs.Record(secassesssvc.Run{
		ID: modelTestRun, Kind: "threat_model", Tool: "claude-code", ProjectRootHash: h.hash, ProjectName: "api",
		Handle: "H-model", Seeded: true, Contract: string(secassess.ContractThreatModel), Phase: secassesssvc.PhaseStarted,
		TimeBoxMinutes: 60, Audit: string(secassess.AuditOff),
		CreatedAt: now.Add(-20 * time.Minute), ConfirmedAt: now.Add(-20 * time.Minute), EndedAt: now.Add(-5 * time.Minute),
	}, now); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.s.db().ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339Nano) }
	validated := func() securityAssessModelJS {
		t.Helper()
		if w := h.validate(modelTestRun, false, true); w.Code != 200 {
			t.Fatalf("validate: %d %s", w.Code, w.Body)
		}
		code, m := h.model(modelTestRun)
		if code != 200 {
			t.Fatalf("model: %d", code)
		}
		return m
	}

	// No turn was recorded: the copy carries no model use at all.
	if m := validated(); m.Record.Result.Report.ModelUse != nil {
		t.Fatalf("a run with no recorded turns carries a model use: %+v", m.Record.Result.Report.ModelUse)
	}

	// The agent's first session ran the chosen model until the provider stopped
	// it; a second session finished the work with an older model. A session long
	// before the run, and one of another tool, are not the run's.
	var project int64
	if err := h.s.db().QueryRowContext(ctx, `SELECT id FROM projects LIMIT 1`).Scan(&project); err != nil {
		t.Fatal(err)
	}
	session := func(id, tool string, started time.Duration) {
		exec(`INSERT INTO sessions (id, project_id, tool, started_at) VALUES (?, ?, ?, ?)`, id, project, tool, at(started))
	}
	turn := func(sid string, when time.Duration, model, stop string) {
		exec(`INSERT INTO api_turns (session_id, timestamp, provider, model, input_tokens, output_tokens, stop_reason, http_status) VALUES (?, ?, 'anthropic', ?, 1, 1, ?, 200)`, sid, at(when), model, stop)
	}
	session("mu-1", "claude-code", -19*time.Minute)
	session("mu-2", "claude-code", -17*time.Minute)
	session("mu-old", "claude-code", -3*time.Hour)
	session("mu-codex", "codex", -19*time.Minute)
	turn("mu-1", -19*time.Minute+time.Second, "claude-opus-5-5", "end_turn")
	turn("mu-1", -19*time.Minute+2*time.Second, "claude-opus-5-5", "refusal")
	for i := 0; i < 3; i++ {
		turn("mu-2", -17*time.Minute+time.Duration(i)*time.Second, "claude-opus-4-8", "end_turn")
	}
	turn("mu-old", -3*time.Hour, "claude-haiku-4-5", "end_turn")
	turn("mu-codex", -19*time.Minute, "gpt-5", "stop")
	for i := 0; i < 2; i++ {
		exec(`INSERT INTO actions (session_id, project_id, timestamp, action_type, tool, metadata, source_file, source_event_id) VALUES ('mu-1', ?, ?, 'run_command', 'claude-code', '{"effort_level":"xhigh"}', 'f', ?)`,
			project, at(-18*time.Minute), "mu-e"+string(rune('a'+i)))
	}

	want := func(m securityAssessModelJS) {
		t.Helper()
		u := m.Record.Result.Report.ModelUse
		if u == nil {
			t.Fatal("the stored copy carries no model use")
		}
		if len(u.Models) != 2 || u.Models[0] != (secassess.ModelCount{Model: "claude-opus-4-8", Turns: 3}) || u.Models[1] != (secassess.ModelCount{Model: "claude-opus-5-5", Turns: 1}) {
			t.Errorf("models %+v", u.Models)
		}
		if u.Effort != "xhigh" || u.Stops != 1 {
			t.Errorf("effort %q stops %d", u.Effort, u.Stops)
		}
		if f := u.Fallback; f == nil || f.From != "claude-opus-5-5" || f.To != "claude-opus-4-8" || f.Why != secassess.StopWhyRefusal {
			t.Errorf("fallback %+v", u.Fallback)
		}
	}
	m := validated()
	want(m)
	// What the browser is served (the display pass included) names the models.
	var served struct {
		Record struct {
			Result struct {
				Report json.RawMessage `json:"report"`
			} `json:"result"`
		} `json:"record"`
	}
	if err := json.Unmarshal(getRaw(t, h, "/api/security/assessments/model?run="+modelTestRun), &served); err != nil {
		t.Fatal(err)
	}
	use := string(served.Record.Result.Report)
	for _, must := range []string{`"model_use"`, `"claude-opus-4-8"`, `"claude-opus-5-5"`, `"xhigh"`, `"fallback"`, `"provider_refusal"`} {
		if !strings.Contains(use, must) {
			t.Errorf("the served report lacks %s", must)
		}
	}

	// The node pruned the turns: validating again keeps what was read before.
	exec(`DELETE FROM api_turns WHERE session_id LIKE 'mu-%'`)
	exec(`DELETE FROM actions WHERE session_id LIKE 'mu-%'`)
	want(validated())
}

// getRaw is the body of a GET answered 200.
func getRaw(t *testing.T, h *relaxHarness, url string) []byte {
	t.Helper()
	var out json.RawMessage
	if code := getAssessJSON(t, h.s.handleSecurityAssessModel, url, &out); code != 200 {
		t.Fatalf("GET %s: %d", url, code)
	}
	return out
}
