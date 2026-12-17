//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"go/ast"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// dueRunStoreWrites are the methods that change the run record: a run is born
// in Record or RecordGuarded, and the rest change one that exists.
var dueRunStoreWrites = map[string]bool{
	"Record": true, "RecordGuarded": true, "Mutate": true, "ClaimHeld": true, "ReleaseClaim": true,
	"SetImport": true, "SetValidation": true,
}

// dueReach walks the calls a function can make through this package's own
// functions (by name, as the launch-route pin does) and returns the first call
// that bad names, or "".
func dueReach(funcs map[string][]*ast.BlockStmt, start string, bad func(call *ast.CallExpr) string) string {
	seen := map[string]bool{}
	var walk func(name string) string
	walk = func(name string) string {
		if seen[name] {
			return ""
		}
		seen[name] = true
		for _, body := range funcs[name] {
			var hit string
			ast.Inspect(body, func(n ast.Node) bool {
				if hit != "" {
					return false
				}
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if b := bad(call); b != "" {
					hit = b
					return false
				}
				switch fn := call.Fun.(type) {
				case *ast.Ident:
					hit = walk(fn.Name)
				case *ast.SelectorExpr:
					if exprString(fn.X) == "s" {
						hit = walk(fn.Sel.Name)
					}
				}
				return hit == ""
			})
			if hit != "" {
				return hit
			}
		}
		return ""
	}
	return walk(start)
}

// TestDueStateStartsNoRun is the safety pin of the Due reminder: a person
// starts every assessment. No function behind the Due routes can reach a
// launch sink or write the run record, and the web code of the reminder never
// names a launch route. (The behaviour is pinned below, and end to end by
// TestSecurityAssessDueE2E.)
func TestDueStateStartsNoRun(t *testing.T) {
	funcs, _ := pkgFuncs(t)
	bad := func(allowSink map[string]bool) func(call *ast.CallExpr) string {
		return func(call *ast.CallExpr) string {
			switch fn := call.Fun.(type) {
			case *ast.Ident:
				if launchSinkFuncs[fn.Name] && !allowSink[fn.Name] {
					return fn.Name
				}
				if fn.Name == "benchmarkRunArgv" {
					return fn.Name
				}
			case *ast.SelectorExpr:
				if recv, ok := launchSinkSelectors[fn.Sel.Name]; ok && recv(exprString(fn.X)) {
					return exprString(fn.X) + "." + fn.Sel.Name
				}
				if dueRunStoreWrites[fn.Sel.Name] {
					return exprString(fn.X) + "." + fn.Sel.Name
				}
				if fn.Sel.Name == "NewRunID" {
					return "NewRunID"
				}
			}
			return ""
		}
	}
	// The list, the plan and the hold card read and change nothing.
	for _, start := range []string{"handleSecurityAssessDue", "handleSecurityAssessDuePlan", "securityAssessDueProjects", "securityAssessDuePlan", "securityAssessDueHeld"} {
		if len(funcs[start]) == 0 {
			t.Fatalf("%s is not in the package: the pin would be vacuous", start)
		}
		if hit := dueReach(funcs, start, bad(nil)); hit != "" {
			t.Errorf("%s reaches %s: the Due state must start nothing and write no run", start, hit)
		}
	}
	// The reminder route writes its own note and nothing else.
	if len(funcs["handleSecurityAssessDueReminder"]) == 0 {
		t.Fatal("handleSecurityAssessDueReminder is not in the package")
	}
	if hit := dueReach(funcs, "handleSecurityAssessDueReminder", bad(map[string]bool{"dueSetReminder": true})); hit != "" {
		t.Errorf("handleSecurityAssessDueReminder reaches %s: it may change the note and nothing else", hit)
	}
	// dueSetReminder itself only applies an action to the note.
	if hit := dueReach(funcs, "dueSetReminder", bad(nil)); hit != "" {
		t.Errorf("dueSetReminder reaches %s", hit)
	}

	// The web code of the reminder never posts to a route that starts anything:
	// it opens the normal start form, where a person presses Start.
	for _, rel := range []string{"components/secassess/AssessDue.tsx", "lib/secAssessDue.ts"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "web", "src", filepath.FromSlash(rel)))
		if err != nil {
			t.Fatal(err)
		}
		for _, route := range []string{"/api/security/assessments/launch", "/api/security/assessments/replay", "/api/security/assessments/fix", "/api/terminal", "/api/security/fix/launch", "/api/tools/launch", "/api/arena"} {
			if strings.Contains(string(raw), route) {
				t.Errorf("web/src/%s names %s: the Due reminder must only open the start form", rel, route)
			}
		}
	}
}

// TestDueRoutesStartNothing sends every Due route through the real handler (a
// person's click and an agent's ask) and checks that no run is recorded and the
// launch manager is never asked to start anything.
func TestDueRoutesStartNothing(t *testing.T) {
	h := newRelaxHarness(t, "due_after_days = 30\n")
	hold := newLLMRTHold(t, h)
	clock := dueE2ENow
	h.s.now = func() time.Time { return clock }
	hold.handler = h.s.Handler()
	d := &dueE2E{t: t, h: h, hold: hold, clock: &clock}
	run := secassesssvc.Run{
		ID: secassesssvc.NewRunID(), Kind: string(secassess.PentestLocal), Tool: "claude-code", ProjectRootHash: h.hash,
		Phase: secassesssvc.PhaseStarted, Target: "http://localhost:3000/", CreatedAt: dueE2ERunAt, ConfirmedAt: dueE2ERunAt,
		Validation: &secassesssvc.ValidationRecord{State: string(secassess.ValidationValid), At: dueE2ERunAt},
	}
	if _, err := h.runs.Record(run, dueE2ERunAt); err != nil {
		t.Fatal(err)
	}
	// The project folder is not a git repository: the release check reports it
	// could not run, and the days rule still makes the project Due.
	p := d.expect("a folder git cannot read, 41 days", secassess.DueStateDue, secassess.DueDays, "last pen test 41 days ago")
	if p.Verdict.ReleaseCheck == "" || p.Verdict.ReleaseWords == "" {
		t.Fatalf("the release check that could not run is not said: %+v", p.Verdict)
	}
	if rec := d.request("human_dashboard", http.MethodGet, "/api/security/assessments/due/plan?project="+h.hash, nil); rec.Code != http.StatusOK {
		t.Fatalf("plan: %d %s", rec.Code, rec.Body)
	}
	for _, action := range secassess.DueActions() {
		if rec := d.change("human_dashboard", action); rec.Code != http.StatusOK {
			t.Fatalf("a person's %s: %d %s", action, rec.Code, rec.Body)
		}
	}
	for _, action := range secassess.DueActions() {
		rec := d.change(dashapi.InitiatorAgent, action)
		var resp struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(rec.Body.Bytes(), &resp)
		if rec.Code != http.StatusAccepted || resp.Code != dashapi.PendingCodeConfirmRequired {
			t.Fatalf("an agent's %s: %d %s", action, rec.Code, rec.Body)
		}
	}
	if got := d.runCount(); got != 1 {
		t.Fatalf("%d runs in the record, want only the seeded one", got)
	}
	noLaunch(t, h)
}

// TestDueBetaWordsAreTheSameEverywhere: the one sentence on what the beta has
// not been tried against is the same on the server, the web mark and the docs.
func TestDueBetaWordsAreTheSameEverywhere(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	ts, err := os.ReadFile(filepath.Join(root, "web", "src", "lib", "secAssessDue.ts"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`DUE_BETA_WORDS =\s*"([^"]+)"`).FindSubmatch(ts)
	if m == nil {
		t.Fatal("DUE_BETA_WORDS not found in web/src/lib/secAssessDue.ts")
	}
	if string(m[1]) != securityAssessDueBetaWords {
		t.Errorf("the web sentence differs from the server's:\nweb:    %s\nserver: %s", m[1], securityAssessDueBetaWords)
	}
	doc, err := os.ReadFile(filepath.Join(root, "docs", "code-security.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(strings.Fields(string(doc)), " "), securityAssessDueBetaWords) {
		t.Errorf("docs/code-security.md does not carry the beta sentence")
	}
	if strings.ContainsAny(securityAssessDueBetaWords, "\u2014\u2013") {
		t.Errorf("the beta sentence has a dash")
	}
	// The held card's Remind me later words use the same number of days as the rule table.
	if secassess.DueRemindDays != 7 {
		t.Errorf("DueRemindDays = %d: the held card and the buttons say 7 days", secassess.DueRemindDays)
	}
}
