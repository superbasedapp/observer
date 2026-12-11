//go:build !sbo_omit_security && !sbo_omit_security_scan_sarif_import && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	vocab "github.com/marmutapp/superbased-observer/internal/sandboxvocab"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_answers_test.go keeps the box assessment's browser fixtures honest. The
// Playwright spec for the box (web/e2e/security-assessments-box.spec.ts) stubs the dashboard's
// assessment routes with answers; those answers must be the real handlers' answers, or the spec
// would pin the page to words no server says. This test drives the real handlers (the same fake
// sandbox node the end-to-end tests use) for every state the spec shows and compares what they
// answer with web/e2e/secassess-box-answers.json, after the parts that differ on every run (run
// ids, times, the project's hash and path, the plan's tokens) are replaced by placeholders.
//
// When a handler's words change this test fails and names the way to regenerate the file:
//
//	BOX_FIXTURES_WRITE=1 go test -count=1 -run TestBoxE2EFixtureAnswers ./cmd/observer
//
// Then read the diff: it is the change in what the page is shown.

// boxAnswersFile is the committed answers, relative to this package.
var boxAnswersFile = filepath.Join("..", "..", "web", "e2e", "secassess-box-answers.json")

// boxAnswerSkippedKeys are the keys dropped from a plan: the spec's page never reads them, and
// they are long.
var boxAnswerSkippedKeys = map[string]bool{"seeds": true, "allowed_tools": true, "candidates": true, "boundary": true, "target_typed": true}

// boxAnswerPlaceholders are the keys whose value differs on every run; the value becomes the
// placeholder.
var boxAnswerPlaceholders = map[string]string{
	"id":                "<id>",
	"run_id":            "<run>",
	"created_at":        "<time>",
	"ended_at":          "<time>",
	"started_at":        "<time>",
	"at":                "<time>",
	"project_root_hash": "<project>",
	"confirm_token":     "<token>",
	"root_path":         "<root>",
	"scope":             "<scope>",
}

var boxReportRunLine = regexp.MustCompile("Run `[0-9a-f]+`, started [0-9-]+ [0-9:]+ UTC\\.")

// normalizeBoxAnswer walks a decoded JSON value and replaces the parts that differ on every run.
// A key named "id" stays when its holder is a plan step, a sandbox row or a kind (a name the page
// reads); only a run's own id is a placeholder, which the callers set by hand.
func normalizeBoxAnswer(v any, under string) any {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, val := range x {
			if boxAnswerSkippedKeys[k] {
				continue
			}
			if ph, ok := boxAnswerPlaceholders[k]; ok {
				if _, isStr := val.(string); isStr && !(k == "id" && under != "run") && !(k == "at" && under != "import") {
					out[k] = ph
					continue
				}
			}
			next := under
			switch k {
			case "run":
				next = "run"
			case "import":
				next = "import"
			case "runs", "steps", "rows", "kinds":
				next = k
			}
			out[k] = normalizeBoxAnswer(val, next)
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, val := range x {
			child := under
			if under == "runs" {
				child = "run"
			}
			out[i] = normalizeBoxAnswer(val, child)
		}
		return out
	default:
		return v
	}
}

func decodeBoxAnswer(t *testing.T, raw []byte) any {
	t.Helper()
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("decode %s: %v", raw, err)
	}
	return v
}

// boxAnswerRun is the first run of a list answer, normalized.
func boxAnswerRun(t *testing.T, raw []byte) any {
	t.Helper()
	m, ok := decodeBoxAnswer(t, raw).(map[string]any)
	if !ok {
		t.Fatalf("list answer is not an object: %s", raw)
	}
	runs, _ := m["runs"].([]any)
	if len(runs) == 0 {
		t.Fatalf("list answer holds no run: %s", raw)
	}
	return normalizeBoxAnswer(runs[0], "run")
}

// boxAnswerKind is the box kind of a list answer.
func boxAnswerKind(t *testing.T, raw []byte) any {
	t.Helper()
	m, _ := decodeBoxAnswer(t, raw).(map[string]any)
	kinds, _ := m["kinds"].([]any)
	for _, k := range kinds {
		if km, ok := k.(map[string]any); ok && km["id"] == "box_assessment" {
			return normalizeBoxAnswer(k, "kinds")
		}
	}
	t.Fatalf("list answer has no box kind: %s", raw)
	return nil
}

func normalizeBoxReport(report string) string {
	return boxReportRunLine.ReplaceAllString(report, "Run `<run>`, started <time> UTC.")
}

// boxAnswerPinned are the components the fixture's answers assume are selected: the plan's
// dependency step says "osv-scanner is not installed" only when its component is selected, and
// says the component is not selected where an edition starts without it (the managed edition).
// The fixture is shared with a spec that runs against the default build, so the machine selects
// these two itself and the answers are the same in every edition. The ids are literals: this file
// builds under sets that leave out the packages that name them.
var boxAnswerPinned = []string{"security.scan.osv", "security.deps"}

// newBoxAnswerE2E is newBoxE2E (with the options of newBoxE2EWith, when given) for a machine the
// answers are read from: the pinned components are selected on it.
func newBoxAnswerE2E(t *testing.T, cfgBody string, rowsFor func(node *boxNode) []boxRowDef, opts ...boxE2EOptions) *boxE2E {
	t.Helper()
	var opt boxE2EOptions
	if len(opts) > 0 {
		opt = opts[0]
	}
	opt.ComponentsAdd = append(append([]string(nil), opt.ComponentsAdd...), boxAnswerPinned...)
	return newBoxE2EWith(t, cfgBody, rowsFor, opt)
}

// boxAnswerFiles are more project files: py python and rb ruby files, so the folder holds more
// files than the rules cover.
func boxAnswerFiles(py, rb int) map[string]string {
	m := map[string]string{}
	for i := 0; i < py; i++ {
		m[fmt.Sprintf("mod%03d.py", i)] = fmt.Sprintf("def f%d():\n    return %d\n", i, i)
	}
	for i := 0; i < rb; i++ {
		m[fmt.Sprintf("script%03d.rb", i)] = fmt.Sprintf("puts %d\n", i)
	}
	return m
}

type boxAnswerScenario struct {
	name     string
	cfg      string
	engine   func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw
	posture  *sandboxremote.Posture
	delErr   error
	doImport bool
	extra    map[string]string
	// withReport keeps the report text (the 1,500 finding report is 120 KiB and the spec never
	// reads it, so it is not kept).
	withReport bool
	// withDelete also deletes the run's evidence and keeps the answers.
	withDelete bool
}

// boxAnswers are the answers of the real handlers, normalized, by name.
type boxAnswers struct {
	Kind    any               `json:"kind"`
	KindOff any               `json:"kind_off"`
	Runs    map[string]any    `json:"runs"`
	Reports map[string]string `json:"reports"`
	Imports map[string]any    `json:"imports"`
	Deleted map[string]any    `json:"deleted"`
	Plans   map[string]any    `json:"plans"`
	Running any               `json:"running"`
	Stopped any               `json:"stopped_listed"`
}

// boxAnswersNow drives the handlers and collects what they answer.
func boxAnswersNow(t *testing.T) boxAnswers {
	t.Helper()
	out := boxAnswers{Runs: map[string]any{}, Reports: map[string]string{}, Imports: map[string]any{}, Deleted: map[string]any{}, Plans: map[string]any{}}
	sample := e2eSampleFinding
	three := func(t *testing.T, r *assessBoxRun) []dashapi.BoxFinding {
		return []dashapi.BoxFinding{
			sample(t, r),
			{Step: "sast", RuleID: "python.eval-request-input", Level: "error", Path: "app.py", Line: 2, Message: "eval of a request value"},
			{Step: "sast", RuleID: "python.eval-request-input", Level: "error", Path: "mod001.py", Line: 2, Message: "eval of a request value"},
			{Step: "sast", RuleID: "python.eval-request-input", Level: "warning", Path: "mod002.py", Line: 1, Message: "eval of a request value"},
		}
	}
	mk := func(files, given int, skipped map[string]int, outcome, reason string, canary bool, withFinds bool) func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
		return func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
			raw := dashapi.BoxStepRaw{
				Step: "sast", Ran: true, EngineOutcome: outcome, EngineReason: reason, EngineCanary: canary, Engine: "Opengrep", Version: "1.12.1",
				Files: files, FilesGiven: given, Skipped: skipped, Copied: len(r.m.Files), Seconds: 7,
			}
			if withFinds {
				raw.Findings = three(t, r)
			} else {
				raw.Findings = []dashapi.BoxFinding{sample(t, r)}
			}
			return raw
		}
	}
	extra := boxAnswerFiles(60, 57) // 117 + app.py + big.py + README.md = 120 files copied
	scens := []boxAnswerScenario{
		{name: "found3", cfg: "box_enabled = true\n", extra: extra, engine: mk(41, 0, nil, "findings", "", true, true), doImport: true, withReport: true, withDelete: true},
		{name: "none41", cfg: "box_enabled = true\n", extra: extra, engine: mk(41, 0, nil, "clean", "", true, false), withReport: true, withDelete: true},
		{name: "none38of40", cfg: "box_enabled = true\n", extra: extra, engine: mk(38, 40, map[string]int{secassess.BoxSkipPartial: 1, secassess.BoxSkipTooLarge: 1}, "clean", "", true, false)},
		{name: "found3of40", cfg: "box_enabled = true\n", extra: extra, engine: mk(38, 40, map[string]int{secassess.BoxSkipBinary: 2}, "findings", "", true, true)},
		{name: "outcap", cfg: "box_enabled = true\n", extra: extra, withReport: true, withDelete: true, engine: func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
			return dashapi.BoxStepRaw{Step: "sast", Ran: true, EngineOutcome: "failed", EngineReason: "output_cap", Engine: "Opengrep", Version: "1.12.1", Copied: len(r.m.Files), Seconds: 31}
		}},
		{name: "one1", cfg: "box_enabled = true\n", engine: func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
			return dashapi.BoxStepRaw{Step: "sast", Ran: true, EngineOutcome: "clean", EngineCanary: true, Engine: "Opengrep", Version: "1.12.1", Files: 1, Copied: 1, Findings: []dashapi.BoxFinding{sample(t, r)}}
		}},
		{name: "canarymissing", cfg: "box_enabled = true\n", extra: extra, engine: mk(41, 0, nil, "clean", "", false, false)},
		{name: "timeout", cfg: "box_enabled = true\n", extra: extra, withReport: true, engine: func(t *testing.T, r *assessBoxRun) dashapi.BoxStepRaw {
			return dashapi.BoxStepRaw{Step: "sast", Ran: true, EngineOutcome: "failed", EngineReason: "timeout", Engine: "Opengrep", Version: "1.12.1", Copied: len(r.m.Files), Seconds: 900}
		}},
		{name: "posturerefused", cfg: "box_enabled = true\n", extra: extra, withReport: true, posture: &sandboxremote.Posture{Network: "open", Isolation: vocab.ClassHWVM}},
		{name: "leftover", cfg: "box_enabled = true\n", extra: extra, engine: mk(41, 0, nil, "clean", "", true, false), delErr: errors.New("node unreachable")},
		{name: "many1500", cfg: "box_enabled = true\n", doImport: true, extra: map[string]string{"more.py": strings.Repeat("y = eval(request.args['b'])\n", 399)}},
	}
	for _, sc := range scens {
		sc := sc
		t.Run(sc.name, func(t *testing.T) {
			e := newBoxAnswerE2E(t, sc.cfg, nil, boxE2EOptions{ImportWired: true, ExtraFiles: sc.extra})
			if sc.engine != nil {
				saved := boxScanEngines["sast"]
				boxScanEngines["sast"] = e2eStubScanOf(func(r *assessBoxRun) dashapi.BoxStepRaw { return sc.engine(t, r) })
				t.Cleanup(func() { boxScanEngines["sast"] = saved })
			}
			if sc.posture != nil {
				e.node.posture = *sc.posture
			}
			if sc.delErr != nil {
				e.node.setDeleteErr(sc.delErr)
			}
			p := e.plan("")
			if code, raw := e.launch(p, true); code != http.StatusOK {
				t.Fatalf("launch = %d %s", code, raw)
			}
			e.waitEnded(p.RunID)
			time.Sleep(200 * time.Millisecond)
			if sc.doImport {
				code, raw := e.call(http.MethodPost, "/api/security/assessments/import", map[string]string{"run": p.RunID})
				if code != http.StatusOK {
					t.Fatalf("import = %d %s", code, raw)
				}
				m, _ := decodeBoxAnswer(t, raw).(map[string]any)
				out.Imports[sc.name] = normalizeBoxAnswer(m["run"], "run")
			}
			_, listRaw := e.call(http.MethodGet, "/api/security/assessments", nil)
			out.Runs[sc.name] = boxAnswerRun(t, listRaw)
			if sc.name == "found3" {
				out.Kind = boxAnswerKind(t, listRaw)
			}
			if sc.withReport {
				rcode, rraw := e.call(http.MethodGet, "/api/security/assessments/report?run="+p.RunID, nil)
				if rcode != http.StatusOK {
					t.Fatalf("report = %d %s", rcode, rraw)
				}
				out.Reports[sc.name] = normalizeBoxReport(string(rraw))
			}
			if sc.withDelete {
				dcode, draw := e.call(http.MethodPost, "/api/security/assessments/delete-data", map[string]string{"run": p.RunID})
				if dcode != http.StatusOK {
					t.Fatalf("delete-data = %d %s", dcode, draw)
				}
				m, _ := decodeBoxAnswer(t, draw).(map[string]any)
				out.Deleted[sc.name] = normalizeBoxAnswer(m["run"], "run")
			}
		})
	}

	plan := func(t *testing.T, e *boxE2E, query string) any {
		t.Helper()
		code, raw := e.call(http.MethodGet, "/api/security/assessments/plan?kind=box_assessment&project="+e.hash+query, nil)
		if code != http.StatusOK {
			t.Fatalf("plan%s = %d %s", query, code, raw)
		}
		return normalizeBoxAnswer(decodeBoxAnswer(t, raw), "")
	}
	t.Run("plans", func(t *testing.T) {
		missing := e2eFullDuties
		missing.IsoReadBack = false
		e := newBoxAnswerE2E(t, "box_enabled = true\n", func(node *boxNode) []boxRowDef {
			weak := e2eRow(node, missing, 200)
			weak.ID, weak.Label = "zz-weak", "Weak Sandbox Co"
			off := e2eRow(node, e2eFullDuties, 200)
			off.ID, off.Label, off.Connected = "zz-offline", "Offline Sandbox Co", false
			return []boxRowDef{e2eRow(node, e2eFullDuties, 200), weak, off}
		})
		out.Plans["several"] = plan(t, e, "")
		out.Plans["badsubdir"] = plan(t, e, "&subdir=../x")
		out.Plans["nodir"] = plan(t, e, "&subdir=nodir")
		out.Plans["weak"] = plan(t, e, "&sandbox=zz-weak")
		out.Plans["offline"] = plan(t, e, "&sandbox=zz-offline")
		out.Plans["sastonly"] = plan(t, e, "&steps=sast")
	})
	t.Run("plan-default", func(t *testing.T) {
		e := newBoxAnswerE2E(t, "box_enabled = true\n", nil)
		out.Plans["default"] = plan(t, e, "")
	})
	t.Run("plan-two", func(t *testing.T) {
		e := newBoxAnswerE2E(t, "box_enabled = true\n", func(node *boxNode) []boxRowDef {
			two := e2eRow(node, e2eFullDuties, 200)
			two.ID, two.Label = "zz-two", "Second Sandbox Co"
			return []boxRowDef{e2eRow(node, e2eFullDuties, 200), two}
		})
		out.Plans["two"] = plan(t, e, "")
	})
	t.Run("plan-norows", func(t *testing.T) {
		e := newBoxAnswerE2E(t, "box_enabled = true\n", func(node *boxNode) []boxRowDef { return nil })
		out.Plans["norows"] = plan(t, e, "")
	})
	t.Run("plan-off", func(t *testing.T) {
		e := newBoxAnswerE2E(t, "box_enabled = false\n", nil)
		out.Plans["off"] = plan(t, e, "")
		_, lraw := e.call(http.MethodGet, "/api/security/assessments", nil)
		out.KindOff = boxAnswerKind(t, lraw)
	})
	t.Run("running", func(t *testing.T) {
		e := newBoxAnswerE2E(t, "box_enabled = true\n", nil, boxE2EOptions{ImportWired: true, ExtraFiles: boxAnswerFiles(60, 57)})
		block := make(chan struct{})
		// The run is recorded as on its first step ("current":"sast") before its box is made,
		// read back and filled; the upload's counts and the box's posture are recorded only
		// then. What the spec shows is the run waiting on its first step with the box filled, so
		// the answer is read when the scan engine has been entered (the engine is called after
		// the upload hook returned), never by polling for the step's name, which is true while
		// the files are still going in (under -race that window is wide).
		reached := make(chan struct{})
		var enter sync.Once
		fake := e2eFakeScan(e.node, nil, block)
		scan := fake.run
		fake.run = func(ctx context.Context, r *assessBoxRun, s *boxSession) dashapi.BoxStepRaw {
			enter.Do(func() { close(reached) })
			return scan(ctx, r, s)
		}
		saved := boxScanEngines["sast"]
		boxScanEngines["sast"] = fake
		t.Cleanup(func() { boxScanEngines["sast"] = saved })
		p := e.plan("")
		if code, raw := e.launch(p, true); code != http.StatusOK {
			t.Fatalf("launch = %d %s", code, raw)
		}
		select {
		case <-reached:
		case <-time.After(15 * time.Second):
			t.Fatal("the run never reached its first step")
		}
		_, raw := e.call(http.MethodGet, "/api/security/assessments", nil)
		if !strings.Contains(string(raw), `"current":"sast"`) {
			t.Fatalf("the run is not on its first step while the scan engine runs: %s", raw)
		}
		out.Running = boxAnswerRun(t, raw)
		scode, sraw := e.call(http.MethodPost, "/api/security/assessments/stop", map[string]string{"run": p.RunID})
		if scode != http.StatusOK {
			t.Fatalf("stop = %d %s", scode, sraw)
		}
		e.waitEnded(p.RunID)
		time.Sleep(200 * time.Millisecond)
		_, l2 := e.call(http.MethodGet, "/api/security/assessments", nil)
		out.Stopped = boxAnswerRun(t, l2)
		close(block)
	})
	return out
}

// TestBoxE2EFixtureAnswers compares the real handlers' answers with the committed file the
// browser spec reads (see the file's comment for the way to regenerate it).
func TestBoxE2EFixtureAnswers(t *testing.T) {
	if _, err := os.Stat(filepath.Dir(boxAnswersFile)); err != nil {
		t.Skipf("the web sources are not in this tree: %v", err)
	}
	got := boxAnswersNow(t)
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(got); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("BOX_FIXTURES_WRITE") == "1" {
		if err := os.WriteFile(boxAnswersFile, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s (%d bytes)", boxAnswersFile, buf.Len())
		return
	}
	want, err := os.ReadFile(boxAnswersFile)
	if err != nil {
		t.Fatalf("read %s: %v (regenerate with BOX_FIXTURES_WRITE=1)", boxAnswersFile, err)
	}
	want = bytes.ReplaceAll(want, []byte("\r\n"), []byte("\n"))
	if !bytes.Equal(want, buf.Bytes()) {
		t.Fatalf("the real handlers' answers differ from %s: the spec's fixtures no longer say what the server says.\nFirst difference:\n%s\nRegenerate with: BOX_FIXTURES_WRITE=1 go test -count=1 -run TestBoxE2EFixtureAnswers ./cmd/observer\nthen read the diff (it is the change in what the page is shown) and re-run the spec.", boxAnswersFile, firstBoxAnswerDifference(want, buf.Bytes()))
	}
}

// firstBoxAnswerDifference names the first line where the committed file and the handlers'
// answers part, so a failure says what changed without a diff tool.
func firstBoxAnswerDifference(want, got []byte) string {
	wl := strings.Split(string(want), "\n")
	gl := strings.Split(string(got), "\n")
	for i := 0; i < len(wl) || i < len(gl); i++ {
		var w, g string
		if i < len(wl) {
			w = wl[i]
		}
		if i < len(gl) {
			g = gl[i]
		}
		if w != g {
			return fmt.Sprintf("line %d\n  committed: %s\n  handlers:  %s", i+1, w, g)
		}
	}
	return "(none found)"
}
