//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// The several-addresses part of the replay end-to-end check (lane A7). One pen
// test of three addresses (a front end, an API and an admin app, the same fixture
// on ports 3000, 3010 and 3020) goes through the real plan and launch routes,
// the scripted stand-in agent tests all three through Observer's own helper
// (a path to the first, a full URL to the others, one unlisted address that the
// helper refuses), the real validate route checks every finding against the log
// per address, and a replay of each finding starts all three processes in one
// clean box and sends to the address the finding's own request went to.
//
// It runs inside TestSecurityAssessReplayE2E (OBSERVER_SECASSESS_REPLAY_E2E=1).

const replayE2EFixtureStart = "env OBSERVER_SECASSESS_FIXTURE=1 python3 server.py --port "

// replayE2EThree is the three addresses of the run, by name, in the order the
// form lists them.
var replayE2EThree = []securityAssessAddress{
	{Name: "web", URL: "http://localhost:3000/", Start: replayE2EFixtureStart + "3000"},
	{Name: "api", URL: "http://localhost:3010/", Start: replayE2EFixtureStart + "3010"},
	{Name: "admin", URL: "http://localhost:3020/", Start: replayE2EFixtureStart + "3020"},
}

// multiPlan reads the plan of a pen test of the given addresses through the plan
// route, the way the form does.
func (h *relaxHarness) multiPlan(list []securityAssessAddress) (int, securityAssessPlanJS) {
	h.t.Helper()
	raw, err := json.Marshal(list)
	if err != nil {
		h.t.Fatal(err)
	}
	var p securityAssessPlanJS
	code := getAssessJSON(h.t, h.s.handleSecurityAssessPlan,
		"/api/security/assessments/plan?kind=pentest_local&project="+h.hash+"&targets="+url.QueryEscape(string(raw)), &p)
	return code, p
}

// pentestThree launches the three-address run through the real launch route, lets
// the stand-in agent do it inside a box with no network, and checks it through
// the real validate route.
func (e *replayE2E) pentestThree() *e2eRun {
	t, h := e.t, e.h
	t.Helper()
	code, plan := h.multiPlan(replayE2EThree)
	if code != http.StatusOK || !plan.OK || len(plan.Targets) != 3 || plan.ConfirmText == "" {
		t.Fatalf("plan of the three addresses: %d ok=%v targets=%+v confirm=%q reason=%q", code, plan.OK, plan.Targets, plan.ConfirmText, plan.Reason)
	}
	t.Logf("PLAN confirm line: %s", plan.ConfirmText)
	for _, tg := range plan.Targets {
		t.Logf("PLAN address %-6s %s (port %d)", tg.Name, tg.URL, tg.Port)
	}
	for _, must := range []string{"TARGETS (confirmed by the developer; 3 addresses", "web: http://localhost:3000/", "api: http://localhost:3010/", "admin: http://localhost:3020/", "For api (port 3010):"} {
		if !strings.Contains(plan.Prompt, must) {
			t.Fatalf("the plan's prompt lacks %q:\n%.2000s", must, plan.Prompt)
		}
	}
	if plan.Start == nil || len(plan.Start.Addresses) != 3 {
		t.Fatalf("the plan's start choices: %+v", plan.Start)
	}

	id := secassesssvc.NewRunID()
	body := h.launchBody(id, map[string]any{"targets": replayE2EThree, "confirm_target": plan.ConfirmText})
	delete(body, "start")
	code2, out := h.launch(body)
	if code2 != http.StatusOK {
		t.Fatalf("launch of the three-address run: %d %v", code2, out)
	}
	run, ok := h.runs.Get(id)
	if !ok || run.Contract != string(secassess.ContractPentest) || run.Helper != secassess.HelperOn || len(run.Addresses) != 3 {
		t.Fatalf("the launched run is not a three-address pen test with a helper: %+v (found %v)", run, ok)
	}
	for i, want := range replayE2EThree {
		got := run.Addresses[i]
		if got.Name != want.Name || got.URL != want.URL || got.Start != want.Start {
			t.Fatalf("address %d of the run = %+v, want %+v", i, got, want)
		}
	}
	task := h.lm.lastFreshSpec.TaskPrompt
	if !strings.Contains(task, "probe.py") || !strings.Contains(task, "admin: http://localhost:3020/") {
		t.Fatalf("the task names no helper or not every address: %.400s", task)
	}
	if cfg, err := os.ReadFile(filepath.Join(h.root, filepath.FromSlash(secassess.ResultPaths(id).Dir), "probe.json")); err != nil || !strings.Contains(string(cfg), `"origins"`) {
		t.Fatalf("probe.json lacks origins (%v): %s", err, cfg)
	} else {
		t.Logf("probe.json origins present: %v", strings.Contains(string(cfg), "localhost:3020"))
	}

	paths := secassess.ResultPaths(id)
	r := &e2eRun{id: id, mode: "three", start: run.Start, dir: filepath.Join(h.root, filepath.FromSlash(paths.Dir))}
	r.standin = e.startStandin(r, task)
	waitFor(t, 180*time.Second, "the stand-in agent's report.md (three addresses)", func() (bool, string) {
		if _, err := os.Stat(filepath.Join(h.root, filepath.FromSlash(paths.Report))); err == nil {
			return true, ""
		}
		select {
		case <-r.standin.done:
			return false, "the stand-in agent stopped before it wrote its report:\n" + r.standin.out.String()
		default:
		}
		return false, ""
	})
	if _, _, err := h.runs.Mutate(id, func(x *secassesssvc.Run) error { x.EndedAt = time.Now().UTC(); return nil }); err != nil {
		t.Fatal(err)
	}
	if w := h.validate(id, false, true); w.Code != http.StatusOK {
		t.Fatalf("validate of the three-address run: %d %s", w.Code, w.Body)
	}
	return r
}

// scenarioThree checks the refusals first (the same plan route and eligibility
// rules a person meets), then the run of three addresses end to end.
func (e *replayE2E) scenarioThree(r *e2eRun) {
	t, h := e.t, e.h
	t.Log("== run D: one pen test of three addresses (web 3000, api 3010, admin 3020) ==")

	// The run's request log says which address each request went to, and the helper
	// refused the one address the run does not list.
	probes, _ := os.ReadFile(filepath.Join(r.dir, "probes.jsonl"))
	for _, want := range []string{`"origin":"http://localhost:3010"`, `"origin":"http://localhost:3020"`, `"origin":"http://localhost:3000"`} {
		if !strings.Contains(strings.ReplaceAll(string(probes), `": "`, `":"`), want) {
			t.Errorf("the helper's log has no record with %s:\n%.1500s", want, probes)
		}
	}
	standinLog, _ := os.ReadFile(filepath.Join(r.dir, "standin.log"))
	if !strings.Contains(string(standinLog), "off_target") {
		t.Errorf("the helper did not refuse the unlisted address as off_target:\n%.1500s", standinLog)
	} else {
		for _, ln := range strings.Split(string(standinLog), "\n") {
			if strings.Contains(ln, "off_target") {
				t.Logf("HELPER on an unlisted address: %s", strings.TrimSpace(ln))
				break
			}
		}
	}

	// The checked model: every finding is backed by its address's own log record.
	finds := e.modelFindings(r.id)
	want := map[string]string{"PT-01": "web", "PT-02": "api", "PT-03": "admin"}
	for id, addr := range want {
		f := finds[id]
		if f.EvidenceState != secassess.EvidenceLogged || f.EvidenceAddress != addr {
			e.dump(r)
			t.Fatalf("finding %s: evidence %q at %q, want logged at %q", id, f.EvidenceState, f.EvidenceAddress, addr)
		}
		t.Logf("FINDING %s: evidence %s at address %q", id, f.EvidenceState, f.EvidenceAddress)
	}
	if row := h.runRow(r.id); len(row.Targets) != 3 || row.Targets[1].Name != "api" || row.Targets[2].Port != 3020 {
		t.Errorf("the run's row names %+v, want web, api and admin", row.Targets)
	} else {
		t.Logf("RUN row addresses: %+v", row.Targets)
	}

	// A replay of each finding starts all three processes in one box and sends to the
	// address the finding's own request went to.
	origins := map[string]string{"PT-01": "http://localhost:3000", "PT-02": "http://localhost:3010", "PT-03": "http://localhost:3020"}
	for _, id := range []string{"PT-01", "PT-02", "PT-03"} {
		v := e.replay(r.id, id)
		e.replayed(v, true)
		if v.Attack.Origin != origins[id] || v.Control.Origin != origins[id] {
			t.Errorf("replay of %s sent to %q / %q, want %q", id, v.Attack.Origin, v.Control.Origin, origins[id])
		}
		t.Logf("REPLAY %s: sent to %s, attack answered %d, control answered %d, reproduced %v", id, v.Attack.Origin, v.Attack.Status, v.Control.Status, v.Verdict.Reproduced)
	}
	e.noLeftovers("after the replays of run D")

	// The exports name the addresses.
	w := httptestGet(e.h, "/api/security/assessments/export?run="+r.id+"&format=md")
	for _, must := range []string{"web", "api", "admin"} {
		if !strings.Contains(w, must) {
			t.Errorf("the Markdown export of the three-address run lacks %q", must)
		}
	}
	e.stopStandin(r.standin)
}

// replayE2ERefusals shows the refusals a person meets at the plan route: a
// reserved port, a fourth address, a name used twice and an address that is not
// local. Nothing here starts a process.
func (e *replayE2E) refusalsThree() {
	t, h := e.t, e.h
	t.Log("== refusals of several addresses ==")

	three := func(url3 string) []securityAssessAddress {
		l := append([]securityAssessAddress{}, replayE2EThree...)
		l[2] = securityAssessAddress{Name: "admin", URL: url3, Start: replayE2EFixtureStart + "3020"}
		return l
	}
	check := func(what string, list []securityAssessAddress, code string, must string) securityAssessPlanJS {
		t.Helper()
		got, p := h.multiPlan(list)
		if got != http.StatusOK || p.OK || p.Code != code || !strings.Contains(p.Reason, must) {
			t.Errorf("%s: %d ok=%v code=%q reason=%q, want a refusal %q mentioning %q", what, got, p.OK, p.Code, p.Reason, code, must)
		}
		t.Logf("REFUSED (%s): code %s: %s", what, p.Code, p.Reason)
		return p
	}

	check("a reserved port: Observer's own proxy port", three("http://localhost:8820/"), secassess.CodeTargetReservedPort, "admin is on port 8820")
	four := append(append([]securityAssessAddress{}, replayE2EThree...), securityAssessAddress{Name: "docs", URL: "http://localhost:3030/", Start: replayE2EFixtureStart + "3030"})
	check("a fourth address", four, secassess.CodeTargetsTooMany, "up to three local addresses")
	dup := three("http://localhost:3020/")
	dup[2].Name = "api"
	check("a name used twice", dup, secassess.CodeTargetsConflict, "api")
	check("an address that is not local", three("http://example.com:3020/"), secassess.CodeTargetRequired, "localhost")
	same := three("http://localhost:3010/")
	check("the same port twice", same, secassess.CodeTargetsConflict, "3010")

	// A launch that confirms only the first address is refused, and starts nothing.
	body := h.launchBody(newE2ERunID(), map[string]any{"targets": replayE2EThree, "confirm_target": "http://localhost:3000/"})
	code, out := h.launch(body)
	if code == http.StatusOK {
		t.Errorf("a launch that confirmed only one of three addresses went through: %v", out)
	}
	t.Logf("REFUSED (confirmed only the first address): %d %v", code, out)
}

func newE2ERunID() string { return secassesssvc.NewRunID() }

// httptestGet reads an export through the route and returns its text.
func httptestGet(h *relaxHarness, path string) string {
	h.t.Helper()
	return getAssessRaw(h.t, h.s.handleSecurityAssessExport, path).Body.String()
}
