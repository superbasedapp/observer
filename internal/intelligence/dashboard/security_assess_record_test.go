//go:build !sbo_omit_security

package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
	"github.com/marmutapp/superbased-observer/internal/secrecord"
)

const recTestRun = "0123456789abcdef"

// TestSecurityAssessRecordDecide is the table of the launch decision, one case
// per row, and pins that a row that does not record never reads as recorded.
func TestSecurityAssessRecordDecide(t *testing.T) {
	pt, _ := secassess.KindByID(string(secassess.PentestLocal))
	tm, _ := secassess.KindByID(string(secassess.ThreatModel))
	bw := []secassess.BackendFact{{ID: "bwrap", RecordsLoopback: true}, {ID: "other"}}
	base := securityAssessRecordIn{Kind: pt, Cfg: config.SecurityAssessmentsConfig{Record: true}, Sandbox: true, Backend: "bwrap", Backends: bw, Tier: "proxy_only", GOOS: "linux", Ports: []int{3000}}
	rows := []struct {
		name   string
		mutate func(*securityAssessRecordIn)
		mode   string
		refuse bool
	}{
		{"recorded", func(*securityAssessRecordIn) {}, secrecord.ModeOn, false},
		{"internet tier is recorded too", func(in *securityAssessRecordIn) { in.Tier = "internet" }, secrecord.ModeOn, false},
		{"a kind that sends no requests", func(in *securityAssessRecordIn) { in.Kind = tm }, secrecord.ModeNone, false},
		{"not sandboxed", func(in *securityAssessRecordIn) { in.Sandbox = false }, secrecord.ModeNone, false},
		{"switched off", func(in *securityAssessRecordIn) { in.Cfg.Record = false }, secrecord.ModeOff, false},
		{"host tier is refused", func(in *securityAssessRecordIn) { in.Tier = "host" }, secrecord.ModeRefused, true},
		{"not linux", func(in *securityAssessRecordIn) { in.GOOS = "darwin" }, secrecord.ModeUnavailable, false},
		{"a backend with no recorder", func(in *securityAssessRecordIn) { in.Backend = "other" }, secrecord.ModeUnavailable, false},
		{"no backend", func(in *securityAssessRecordIn) { in.Backend = "" }, secrecord.ModeUnavailable, false},
		{"no port", func(in *securityAssessRecordIn) { in.Ports = nil }, secrecord.ModeUnavailable, false},
		{"the recorder cannot start", func(in *securityAssessRecordIn) {
			in.Probe = func() error { return errors.New("this machine does not allow a user namespace") }
		}, secrecord.ModeUnavailable, true},
		{"the recorder starts", func(in *securityAssessRecordIn) { in.Probe = func() error { return nil } }, secrecord.ModeOn, false},
		{"the probe is not asked when an earlier row decided", func(in *securityAssessRecordIn) {
			in.Cfg.Record = false
			in.Probe = func() error { panic("asked") }
		}, secrecord.ModeOff, false},
	}
	for _, r := range rows {
		in := base
		r.mutate(&in)
		out := securityAssessRecordDecide(in)
		if out.Mode != r.mode || out.Refuse != r.refuse {
			t.Errorf("%s: %+v, want mode %q refuse %v", r.name, out, r.mode, r.refuse)
		}
		if (out.Mode == secrecord.ModeRefused || out.Mode == secrecord.ModeUnavailable) && out.Why == "" {
			t.Errorf("%s: a run that is not recorded gives no reason", r.name)
		}
	}
	if !securityAssessRecordedKind(pt) {
		t.Fatal("the penetration test is not a recorded kind")
	}
	for _, id := range []secassess.ID{secassess.RedTeamLocal, secassess.PentestRetest} {
		if k, _ := secassess.KindByID(string(id)); !securityAssessRecordedKind(k) {
			t.Errorf("%s is not a recorded kind", id)
		}
	}
	if k, _ := secassess.KindByID(string(secassess.LLMRedTeamAgent)); securityAssessRecordedKind(k) {
		t.Error("the agent-driven LLM red team has no server of its own in the box and is not recorded")
	}
}

// recTestFile writes a recording of two requests into the run's side folder and
// returns the side data. tamper changes one byte of the second request's path.
func recTestFile(t *testing.T, tamper bool) *secassesssvc.SideData {
	t.Helper()
	dir := t.TempDir()
	side := secassesssvc.NewSideData(dir)
	file, _ := secassesssvc.RecordingPaths(dir, recTestRun)
	if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	w := secrecord.NewWriter(&buf, recTestRun, 0)
	at := time.Now().UTC()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(w.Append(secrecord.LineStart, at, secrecord.Start{V: 1, Run: recTestRun, Ports: []uint16{3000}, Tap: "af_packet_lo", Host: "linux"}))
	for i, path := range []string{"/a", "/b"} {
		must(w.Append(secrecord.KindExchange, at, secrecord.Exchange{
			Flow: "f1", N: i + 1, TS: at.Format(time.RFC3339Nano), State: secrecord.StateComplete,
			Req: &secrecord.Request{Method: "GET", Path: path}, Resp: &secrecord.Answer{Status: 200},
		}))
	}
	must(w.Append(secrecord.LineStats, at, secrecord.Stats{KernelPackets: 12, Exchanges: 2, Flows: 1}))
	must(w.Append(secrecord.LineEnd, at, secrecord.End{Reason: "box_exited"}))
	data := buf.Bytes()
	if tamper {
		data = bytes.Replace(data, []byte(`"/b"`), []byte(`"/c"`), 1)
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		t.Fatal(err)
	}
	probes := secassesssvc.ProbesRecord{Schema: secassesssvc.ProbesSchema, RunID: recTestRun, Probes: []secassess.ProbeRecord{
		{ID: "p1", TS: at.Format(time.RFC3339Nano), Method: "GET", Path: "/a", Sent: true, Status: 200},
		{ID: "p2", TS: at.Format(time.RFC3339Nano), Method: "GET", Path: "/never-sent", Sent: true, Status: 200},
		{ID: "p3", TS: at.Format(time.RFC3339Nano), Method: "GET", Path: "/x", Refused: "off_target"},
	}}
	blob, err := json.Marshal(probes)
	if err != nil {
		t.Fatal(err)
	}
	must(side.Put(recTestRun, secassesssvc.SideProbes, blob))
	return side
}

// TestSecurityAssessRecordingView reads a recording back through the same path
// the model route uses: the label, the counters and, next to each request of the
// agent's log, whether the recording holds it. A request the agent logged that
// the recording did not see reads as not seen, a request that was never sent is
// not matched, and a recording that does not match its hashes holds nothing.
func TestSecurityAssessRecordingView(t *testing.T) {
	run := secassesssvc.Run{ID: recTestRun, Kind: string(secassess.PentestLocal), RecordMode: secrecord.ModeOn}

	v := securityAssessRecordingView(recTestFile(t, false), run)
	if v == nil || v.State != secassess.RecordingRecorded || !v.ChainIntact || v.Counters == nil || v.Counters.Requests != 2 {
		t.Fatalf("a whole recording: %+v", v)
	}
	got := map[string]string{}
	for _, p := range v.Probes {
		got[p.ID] = p.State
	}
	if len(got) != 2 || got["p1"] != secrecord.MatchHeld || got["p2"] != secrecord.MatchNone {
		t.Errorf("probes: %v (p3 was refused and never sent, so it is not matched)", got)
	}

	v = securityAssessRecordingView(recTestFile(t, true), run)
	if v.State != secassess.RecordingDamaged || v.ChainIntact || v.ChainWhy == "" {
		t.Fatalf("a changed file: %+v", v)
	}
	for _, p := range v.Probes {
		if p.State != secrecord.MatchUnknown {
			t.Errorf("a damaged recording matched %s as %s", p.ID, p.State)
		}
	}

	off := run
	off.RecordMode = secrecord.ModeOff
	v = securityAssessRecordingView(recTestFile(t, false), off)
	if v.State != secassess.RecordingNotRecorded || v.Counters != nil {
		t.Errorf("recording switched off: %+v", v)
	}
	for _, p := range v.Probes {
		if p.State != secrecord.MatchUnknown {
			t.Errorf("a run that was not recorded matched %s as %s", p.ID, p.State)
		}
	}

	old := run
	old.RecordMode = ""
	if v = securityAssessRecordingView(recTestFile(t, false), old); v.State != secassess.RecordingNotRecorded || !strings.Contains(v.Detail, "without a recording") {
		t.Errorf("a run made before recording: %+v", v)
	}

	tm := secassesssvc.Run{ID: recTestRun, Kind: string(secassess.ThreatModel)}
	if v = securityAssessRecordingView(recTestFile(t, false), tm); v != nil {
		t.Errorf("a threat model has no recording view: %+v", v)
	}
}

// TestSecurityAssessRecordingWords pins that no sentence of the recording's view
// reads as a clearance: the note, the refusal words and the words of every match
// state avoid the words the module bans (verified, confirmed, clean and the
// rest of testdata/clearance_words.json).
func TestSecurityAssessRecordingWords(t *testing.T) {
	banned := []string{"verified", "confirmed", "clean", "certified", "secure", "safe", "passed", "compliant", "healthy", "all clear", "no issues"}
	texts := []string{secassess.RecordingNote, recordWhyHostTier, recordWhyOffHint, recordCannotWords, recordChoiceWords, recordWhyProbe}
	for _, st := range []string{secrecord.MatchHeld, secrecord.MatchStatusDiffers, secrecord.MatchRequestOnly, secrecord.MatchNone, secrecord.MatchNotReadable, secrecord.MatchUnknown} {
		texts = append(texts, secrecord.MatchWords(secrecord.Match{State: st, Status: 200}))
	}
	for _, row := range securityAssessRecordRows {
		texts = append(texts, row.Out(securityAssessRecordIn{Backend: "x"}).Why)
	}
	for _, mode := range []string{secrecord.ModeOn, secrecord.ModeOff, secrecord.ModeRefused, secrecord.ModeUnavailable, secrecord.ModeNone} {
		l := secrecord.LabelFor(mode, "", nil)
		texts = append(texts, l.Text, l.Detail, l.Words)
	}
	for _, s := range texts {
		low := strings.ToLower(s)
		for _, b := range banned {
			if strings.Contains(low, b) {
				t.Errorf("%q contains %q", s, b)
			}
		}
	}
}

// recordFakeProber is a sandbox prober that can also be asked whether the
// recorder starts (dashapi.RecordProber).
type recordFakeProber struct {
	fakeSandboxProber
	err   error
	calls int
}

func (f *recordFakeProber) ProbeRecording(context.Context, []int) error {
	f.calls++
	return f.err
}

// TestSecurityAssessRecordChoice walks a box whose recorder cannot start: the
// plan says so before the launch, a launch without the person's choice is
// refused with the reason, "Run without recording" starts it with no recorder,
// and the run then reads "Not recorded: <reason>" and never as recorded. A
// recorder that does start is used whatever the person chose.
func TestSecurityAssessRecordChoice(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the recording runs on Linux and WSL2 only")
	}
	const why = "this machine does not allow a user namespace"
	h := newRelaxHarness(t, "record = true\n")
	av := assessProbe("proxy_only", "claude-code")
	av.Backends[0].RecordsLoopback = true
	fp := &recordFakeProber{fakeSandboxProber: fakeSandboxProber{avail: av}, err: errors.New(why)}
	h.s.opts.SandboxProber = fp

	// The plan names the reason and the choice before anything starts, and a
	// second read inside the cache window does not start the recorder again.
	p := h.plan("")
	if p.Recording == nil || !p.Recording.Choice || p.Recording.Option != "Run without recording" || p.Recording.Code != secrecord.CodeProbeFailed ||
		p.Recording.Words != "Cannot be recorded here: The recorder could not start on this machine: "+why+"." {
		t.Fatalf("the plan's recording: %+v", p.Recording)
	}
	h.plan("")
	if fp.calls != 1 {
		t.Errorf("two plans started the recorder %d times, want once", fp.calls)
	}

	// No choice: refused, nothing started, with the reason and the fix key.
	code, out := h.launch(h.launchBody(secassesssvc.NewRunID(), nil))
	if code != http.StatusConflict || out["code"] != codeRecordRefused || out["record_code"] != secrecord.CodeProbeFailed ||
		!strings.HasPrefix(out["error"], "Cannot be recorded here: ") || !strings.Contains(out["error"], "Run without recording") || !strings.Contains(out["record_why"], why) {
		t.Fatalf("a launch without the choice: %d %v", code, out)
	}
	if h.lm.lastFreshSpec.Tool != "" {
		t.Fatalf("a refused launch reached the launcher: %+v", h.lm.lastFreshSpec)
	}

	// The choice: starts, with no recorder, and the run says why.
	id := secassesssvc.NewRunID()
	code, out = h.launch(h.launchBody(id, map[string]any{"run_without_recording": true}))
	if code != http.StatusOK {
		t.Fatalf("a launch with the choice: %d %v", code, out)
	}
	if h.lm.lastFreshSpec.Tool == "" || h.lm.lastFreshSpec.Record != nil {
		t.Fatalf("the launch should start with no recorder: %+v", h.lm.lastFreshSpec)
	}
	run, ok := h.runs.Get(id)
	if !ok || run.RecordMode != secrecord.ModeUnavailable || run.RecordCode != secrecord.CodeProbeFailed || !strings.Contains(run.RecordWhy, why) {
		t.Fatalf("the stored run: ok=%v %+v", ok, run)
	}
	side := secassesssvc.NewSideData(secassesssvc.SideDataPath(secassesssvc.Path(h.s.opts.DBPath)))
	v := securityAssessRecordingView(side, run)
	if v == nil || v.State != secassess.RecordingNotRecorded || v.Code != secrecord.CodeProbeFailed ||
		v.Words != "Not recorded: The recorder could not start on this machine: "+why {
		t.Fatalf("the run's recording view: %+v", v)
	}

	// A recorder that starts is used even when the person chose to run without one.
	fp.err = nil
	id = secassesssvc.NewRunID()
	if code, out = h.launch(h.launchBody(id, map[string]any{"run_without_recording": true})); code != http.StatusOK {
		t.Fatalf("a launch with a working recorder: %d %v", code, out)
	}
	if h.lm.lastFreshSpec.Record == nil {
		t.Errorf("the choice switched off a recording that could be made")
	}
}

// TestSecurityAssessRecordHeldWords pins that the held card says the choice in
// words, as a warning.
func TestSecurityAssessRecordHeldWords(t *testing.T) {
	ds := heldDetails(agentLaunchRoute{pattern: "/api/security/assessments/launch"}, "/api/security/assessments/launch", []byte(`{"assessment":"pentest_local","run_without_recording":true}`))
	for _, d := range ds {
		if d.Label == "run_without_recording" {
			if !d.Warn || !strings.Contains(d.Value, "Not recorded") {
				t.Fatalf("the held card's row: %+v", d)
			}
			return
		}
	}
	t.Fatalf("no row for the choice: %+v", ds)
}
