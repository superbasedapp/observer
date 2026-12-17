//go:build !sbo_omit_security

package dashboard

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// The sub-agents part of the replay end-to-end check (lane A7, step 2, beta). Two
// pen tests go through the real plan, launch, validate, model, list and export
// routes with the scripted stand-in agent in a box with no network, under a small
// request budget (10) and a pace of 10 a second:
//
//   - one planned with the choice ticked: the task holds the sentence once, the
//     stand-in reads it and starts three worker processes that all send requests
//     through the run's one helper, at once, more of them than the budget allows;
//     the one log must show one budget (10 requests sent, the rest refused as over
//     budget), unique ids in one sequence, and one pace between requests;
//   - one planned without it: no sentence, no worker, and no trace of the choice
//     on the run, the row, the model or the exports.
//
// It runs inside TestSecurityAssessReplayE2E (OBSERVER_SECASSESS_REPLAY_E2E=1).

const (
	subAgentsE2EBudget = 10
	subAgentsE2EPace   = 10
)

// subAgentsWorkersFile is what the stand-in writes about its workers.
type subAgentsWorkersFile struct {
	SentenceInTask bool `json:"sentence_in_task"`
	Workers        int  `json:"workers"`
	PerWorker      int  `json:"per_worker"`
	Attempts       int  `json:"attempts_by_workers"`
	Reports        []struct {
		Worker  int      `json:"worker"`
		Sent    []string `json:"sent"`
		Refused []struct {
			RC   int    `json:"rc"`
			Said string `json:"said"`
		} `json:"refused"`
	} `json:"reports"`
}

// pentestSubAgents runs one pen test of the workers stand-in, planned with or
// without the choice, and returns the run.
func (e *replayE2E) pentestSubAgents(tick bool) *e2eRun {
	t, h := e.t, e.h
	t.Helper()
	q := "&start=" + url.QueryEscape(replayE2EStartEnv)
	if tick {
		q += "&sub_agents=yes"
	}
	plan := h.plan(q)
	if !plan.OK || plan.SubAgents != tick || strings.Count(plan.Prompt, secassess.SubAgentsLine) != boolToInt(tick) {
		t.Fatalf("plan (tick=%v): ok=%v sub_agents=%v sentences=%d reason=%q", tick, plan.OK, plan.SubAgents, strings.Count(plan.Prompt, secassess.SubAgentsLine), plan.Reason)
	}
	t.Logf("PLAN tick=%v: sub_agents=%v, the sentence is in the prompt %d time(s)", tick, plan.SubAgents, strings.Count(plan.Prompt, secassess.SubAgentsLine))
	if tick {
		k := plan.Kind
		t.Logf("PLAN kind words: switch=%v beta=%q why-off=%q confirm=%q", k.SubAgents, k.SubAgentsBeta, k.SubAgentsOffWhy, k.SubAgentsConfirm)
		if !k.SubAgents || k.SubAgentsConfirm != secassess.SubAgentsConfirmWords || k.SubAgentsBeta != secassess.SubAgentsBetaWords || k.SubAgentsOffWhy != secassess.SubAgentsOffWhy {
			t.Fatalf("the plan's kind does not hand the form the words: %+v", k)
		}
	}

	body := h.launchBody(plan.RunID, map[string]any{"start": replayE2EStartEnv, "prompt_sha256": plan.PromptSHA256})
	if tick {
		body["sub_agents"] = true
	}
	code, out := h.launch(body)
	if code != http.StatusOK {
		t.Fatalf("launch (tick=%v): %d %v", tick, code, out)
	}
	id := plan.RunID
	run, ok := h.runs.Get(id)
	if !ok || run.SubAgents != tick || run.Helper != secassess.HelperOn {
		t.Fatalf("the stored run (tick=%v): sub_agents=%v helper=%q (found %v)", tick, run.SubAgents, run.Helper, ok)
	}
	task := h.lm.lastFreshSpec.TaskPrompt
	if got := strings.Count(task, secassess.SubAgentsLine); got != boolToInt(tick) {
		t.Fatalf("the task the agent got holds the sentence %d times (tick=%v)", got, tick)
	}
	t.Logf("LAUNCH tick=%v: run.SubAgents=%v, the task the agent got holds the sentence %d time(s)", tick, run.SubAgents, strings.Count(task, secassess.SubAgentsLine))
	cfg, err := os.ReadFile(filepath.Join(h.root, filepath.FromSlash(secassess.ResultPaths(id).Dir), "probe.json"))
	if err != nil || !strings.Contains(string(cfg), `"budget":`+itoa(subAgentsE2EBudget)) && !strings.Contains(string(cfg), `"budget": `+itoa(subAgentsE2EBudget)) {
		t.Fatalf("probe.json does not hold the budget of %d (%v): %s", subAgentsE2EBudget, err, cfg)
	}

	mode := "workers"
	r := &e2eRun{id: id, mode: mode, start: replayE2EStartEnv, dir: filepath.Join(h.root, filepath.FromSlash(secassess.ResultPaths(id).Dir))}
	r.standin = e.startStandin(r, task)
	paths := secassess.ResultPaths(id)
	waitFor(t, 120*time.Second, "the stand-in agent's report.md (sub-agents run)", func() (bool, string) {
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
		e.dump(r)
		t.Fatalf("validate of the sub-agents run (tick=%v): %d %s", tick, w.Code, w.Body)
	}
	return r
}

// scenarioSubAgents checks what the two runs did and what they say about it.
func (e *replayE2E) scenarioSubAgents() {
	t, h := e.t, e.h
	t.Log("== runs E and F: the sub-agents choice, ticked and not (request budget 10, pace 10 a second) ==")
	h.setConfig("pentest_request_budget = " + itoa(subAgentsE2EBudget) + "\npentest_pace_rps = " + itoa(subAgentsE2EPace) + "\n")
	defer h.setConfig("")

	on := e.pentestSubAgents(true)
	off := e.pentestSubAgents(false)

	// ---- the ticked run: the stand-in read the sentence and started its workers ----
	wf := e.workersFile(on)
	if !wf.SentenceInTask || wf.Workers != 3 {
		t.Fatalf("the stand-in did not read the sentence and start three workers: %+v", wf)
	}
	log := e.probeLog(on)
	sum := log.Summary()
	attempts := 2 + wf.Attempts // the lead agent's control and attack, then every worker request
	t.Logf("WORKERS: %d workers x %d requests = %d attempts by workers + 2 by the lead agent = %d attempts, one helper, budget %d", wf.Workers, wf.PerWorker, wf.Attempts, attempts, subAgentsE2EBudget)
	t.Logf("LOG (one probes.jsonl): %d records, %d sent (%d requests the target saw), %d refused", sum.Records, sum.Sent, sum.Requests, sum.Refused)
	if log.Problem != "" {
		t.Fatalf("the one log does not read like the helper's (%s): ids are not one sequence or the lines are not one file", log.Problem)
	}
	if attempts <= subAgentsE2EBudget {
		t.Fatalf("the stand-in made %d attempts, which does not exceed the budget of %d, so it proves nothing about one budget", attempts, subAgentsE2EBudget)
	}
	if sum.Records != attempts {
		t.Errorf("the one log holds %d records for %d attempts: a worker's request is missing from it", sum.Records, attempts)
	}
	if sum.Requests != subAgentsE2EBudget || sum.Sent != subAgentsE2EBudget {
		t.Errorf("the run sent %d requests (%d records), want exactly the one budget of %d across the lead agent and every worker", sum.Requests, sum.Sent, subAgentsE2EBudget)
	}
	seen := map[string]bool{}
	var prev time.Time
	minGap := time.Hour
	for _, rec := range log.Records {
		if seen[rec.ID] {
			t.Errorf("record id %s appears twice: two workers shared an id", rec.ID)
		}
		seen[rec.ID] = true
		if rec.Refused != "" && rec.Refused != "budget" {
			t.Errorf("record %s was refused as %q, want only budget refusals", rec.ID, rec.Refused)
		}
		if rec.Refused == "" && !rec.Sent {
			t.Errorf("record %s was neither sent nor refused", rec.ID)
		}
		ts, err := time.Parse(time.RFC3339Nano, rec.TS)
		if err != nil {
			t.Fatalf("record %s time %q: %v", rec.ID, rec.TS, err)
		}
		if rec.Sent && !prev.IsZero() && ts.Sub(prev) < minGap {
			minGap = ts.Sub(prev)
		}
		if rec.Sent {
			prev = ts
		}
	}
	if sum.Refused != attempts-subAgentsE2EBudget {
		t.Errorf("%d requests were refused, want %d (the attempts past the one budget)", sum.Refused, attempts-subAgentsE2EBudget)
	}
	t.Logf("PACE: the smallest gap between two sent requests across the workers was %v (one pace of %d a second is %v)", minGap.Round(time.Millisecond), subAgentsE2EPace, time.Second/subAgentsE2EPace)
	if minGap < time.Second/subAgentsE2EPace*8/10 {
		t.Errorf("two requests went out %v apart, faster than the one pace of %d a second", minGap, subAgentsE2EPace)
	}
	for _, rep := range wf.Reports {
		if len(rep.Refused) > 0 {
			t.Logf("HELPER to worker %d: %s (exit %d)", rep.Worker, rep.Refused[0].Said, rep.Refused[0].RC)
			break
		}
	}

	// ---- the run says so, everywhere ----
	if row := h.runRow(on.id); !row.SubAgents {
		t.Error("the ticked run's row does not carry the choice")
	}
	if c, m := h.model(on.id); c != http.StatusOK || !m.SubAgents {
		t.Errorf("the ticked run's model (findings context): %d sub_agents=%v", c, m.SubAgents)
	}
	md := e.export(on.id, "md")
	js := e.export(on.id, "json")
	if !strings.Contains(md, secassess.SubAgentsExportNote) {
		t.Errorf("the markdown export lacks the note on the choice")
	}
	if !strings.Contains(js, `"sub_agents": true`) {
		t.Errorf("the JSON export lacks sub_agents: true")
	}
	t.Logf("EXPORT markdown carries the note: %v; JSON carries sub_agents: %v", strings.Contains(md, secassess.SubAgentsExportNote), strings.Contains(js, `"sub_agents": true`))

	// ---- the untouched run: no sentence, no workers, no trace ----
	wo := e.workersFile(off)
	if wo.SentenceInTask || wo.Workers != 0 {
		t.Fatalf("the run planned without the choice has workers or the sentence: %+v", wo)
	}
	lo := e.probeLog(off)
	t.Logf("UNTOUCHED RUN: no sentence in the task, %d workers, %d records in its log", wo.Workers, len(lo.Records))
	if len(lo.Records) != 2 {
		t.Errorf("the untouched run's log holds %d records, want the lead agent's 2", len(lo.Records))
	}
	if row := h.runRow(off.id); row.SubAgents {
		t.Error("the untouched run's row carries the choice")
	}
	if c, m := h.model(off.id); c != http.StatusOK || m.SubAgents {
		t.Errorf("the untouched run's model: %d sub_agents=%v", c, m.SubAgents)
	}
	if md2, js2 := e.export(off.id, "md"), e.export(off.id, "json"); strings.Contains(md2, secassess.SubAgentsExportNote) || strings.Contains(js2, "sub_agents") {
		t.Errorf("the untouched run's exports mention the choice")
	}
	e.stopStandin(on.standin)
	e.stopStandin(off.standin)
}

func (e *replayE2E) readRun(r *e2eRun, name string) []byte {
	b, _ := os.ReadFile(filepath.Join(r.dir, name))
	return b
}

func (e *replayE2E) workersFile(r *e2eRun) subAgentsWorkersFile {
	e.t.Helper()
	var wf subAgentsWorkersFile
	if err := json.Unmarshal(e.readRun(r, "standin.workers.json"), &wf); err != nil {
		e.dump(r)
		e.t.Fatalf("standin.workers.json: %v", err)
	}
	return wf
}

func (e *replayE2E) probeLog(r *e2eRun) secassess.ProbeLog {
	e.t.Helper()
	return secassess.ParseProbeLog(e.readRun(r, "probes.jsonl"))
}

// export reads one export of a run through the real route.
func (e *replayE2E) export(run, format string) string {
	e.t.Helper()
	w := httptest.NewRecorder()
	e.h.s.handleSecurityAssessExport(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/export?run="+run+"&format="+format, nil))
	if w.Code != http.StatusOK {
		e.t.Fatalf("export %s of %s: %d %s", format, run, w.Code, w.Body)
	}
	return w.Body.String()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
