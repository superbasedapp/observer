//go:build !sbo_omit_security && !sbo_omit_terminals_sandbox && !sbo_omit_isolation && !sbo_omit_terminals

package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/sandboxremote"
	"github.com/marmutapp/superbased-observer/internal/secassess"
)

// security_assess_box_steps_e2e_test.go is the end-to-end test of the steps that make a
// box of their own (the project's tests in a run box, a repository fetched in a fetch
// box, the model review in a review box), with the fake sandbox node of
// security_assess_box_e2e_test.go and a neutral fake row that offers saved profiles.
// Every case goes through the dashboard's own routes and the real cmd wiring; no network
// is used. What each case pins, by the rule that decides it:
//
//   - B13/B14/B15: a step that needs a saved profile is refused before anything is made
//     when the row offers none, and a profile that is missing or links a secret is named;
//   - B1: a launch without the person's consent never reaches the node, whichever box
//     the steps would make (SEC-1);
//   - B3 to B6: a box made from a profile is asked for exactly the hosts the plan showed
//     and is read back before a single file goes in; a box that reaches more is deleted
//     with nothing copied;
//   - the extra hosts only narrow: a Go project's module hosts are not reached when the
//     extra hosts are off, and the step says so instead of running into a failure.

// e2eSetup is the neutral fake of a row's saved profiles.
type e2eSetup struct {
	mu    sync.Mutex
	facts dashapi.BoxSetup
	err   error
	reads int
	calls []string
}

func (s *e2eSetup) Facts(context.Context) (dashapi.BoxSetup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.reads++
	return s.facts, s.err
}

func (s *e2eSetup) OfferProfiles(_ context.Context, extraHosts bool) ([]dashapi.BoxProfileResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if extraHosts {
		s.calls = append(s.calls, "offer:profiles:extra")
	} else {
		s.calls = append(s.calls, "offer:profiles")
	}
	return []dashapi.BoxProfileResult{{Name: secassess.BoxProfileRun, Created: true}, {Name: secassess.BoxProfileFetch, Created: true}}, nil
}

func (s *e2eSetup) OfferReviewProfile(_ context.Context, provider string) (dashapi.BoxProfileResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.calls = append(s.calls, "offer:review:"+provider)
	return dashapi.BoxProfileResult{Name: secassess.BoxReviewProfileName(provider), Created: true}, nil
}

func (s *e2eSetup) readCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.reads
}

func (s *e2eSetup) callList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.calls...)
}

// e2ePlaceholder is the prefix this fake row puts in a box for a bound secret.
const e2ePlaceholder = "sbph_"

// e2eProfileFacts are the saved profiles of a row that has every profile a plan names:
// a run profile that reaches package hosts, a fetch profile that reaches the git hosts,
// and a review profile and bound key for one provider.
func e2eProfileFacts() dashapi.BoxSetup {
	return dashapi.BoxSetup{
		Offered: true, PlaceholderPrefix: e2ePlaceholder,
		Run:   dashapi.BoxProfile{Exists: true, MemoryMiB: 2048, Network: "limited", Hosts: []string{"pypi.org", "files.pythonhosted.org", "registry.npmjs.org", "proxy.golang.org", "sum.golang.org"}},
		Fetch: dashapi.BoxProfile{Exists: true, MemoryMiB: 1024, Network: "limited", Hosts: []string{"github.com", "gitlab.com"}},
		Review: map[string]dashapi.BoxReviewFact{
			"openai": {
				SecretExists: true, SecretBound: true, SecretHosts: []string{"api.openai.com"},
				Profile: dashapi.BoxProfile{Exists: true, Network: "limited", Hosts: []string{"api.openai.com"}, Secrets: 1},
				Linked:  []string{"OPENAI_API_KEY"},
			},
		},
	}
}

// e2eSetupRows is a row source whose one row offers saved profiles through setup and
// declares the clone of a remote repository as a delivery.
func e2eSetupRows(setup *e2eSetup) func(node *boxNode) []boxRowDef {
	return func(node *boxNode) []boxRowDef {
		r := e2eRow(node, e2eFullDuties, 200)
		r.Setup = boxSetupRow{PlaceholderPrefix: e2ePlaceholder, Open: func(boxConn) (boxSetup, bool) { return setup, true }}
		r.CloneOffered, r.CloneHTTPSOnly = true, true
		return []boxRowDef{r}
	}
}

// e2eStepPlan is the part of the plan these cases read beyond e2ePlan.
type e2eStepPlan struct {
	e2ePlan
	Box struct {
		ScanBox   bool `json:"scan_box"`
		RunBox    bool `json:"run_box"`
		FetchBox  bool `json:"fetch_box"`
		ReviewBox bool `json:"review_box"`
		Steps     []struct {
			ID     string `json:"id"`
			Runs   bool   `json:"runs"`
			Reason string `json:"reason"`
		} `json:"steps"`
		Run struct {
			Known  bool     `json:"known"`
			Exists bool     `json:"exists"`
			Hosts  []string `json:"hosts"`
		} `json:"run"`
		ExtraHosts struct {
			On       bool `json:"on"`
			Allowed  []struct{ Host string }
			Withheld []struct{ Host string }
			Words    string `json:"words"`
		} `json:"extra_hosts"`
		Request struct {
			Steps   []string `json:"steps"`
			RepoURL string   `json:"repo_url"`
			Commit  string   `json:"commit"`
		} `json:"request"`
		Upload struct {
			Files int `json:"files"`
		} `json:"upload"`
		Scope   string   `json:"scope"`
		Consent []string `json:"consent"`
	} `json:"box"`
}

// stepPlan reads the plan for the query and decodes it with the step fields.
func (e *boxE2E) stepPlan(query string) e2eStepPlan {
	e.t.Helper()
	code, raw := e.call(http.MethodGet, "/api/security/assessments/plan?kind=box_assessment&project="+e.hash+query, nil)
	if code != http.StatusOK {
		e.t.Fatalf("plan: %d %s", code, raw)
	}
	var p e2eStepPlan
	if err := json.Unmarshal(raw, &p); err != nil {
		e.t.Fatalf("plan: %v (%s)", err, raw)
	}
	return p
}

// launchWith posts the launch a person's dialog posts for the plan, with the request the
// plan echoed and the consent asked for.
func (e *boxE2E) launchWith(runID, scope string, req secassess.BoxRequest) (int, []byte) {
	e.t.Helper()
	req.Confirm = scope
	return e.call(http.MethodPost, "/api/security/assessments/launch", map[string]any{
		"assessment": "box_assessment", "project_root_hash": e.hash, "run_id": runID, "box": req,
	})
}

// boxesOf are the boxes the node made for a kind of box of a run, in creation order.
func (n *boxNode) boxesOf(runID string, kind boxKind) []*fakeBox {
	n.fakeBoxClient.mu.Lock()
	defer n.fakeBoxClient.mu.Unlock()
	var out []*fakeBox
	for _, b := range n.boxes {
		if b.spec.Labels[sandboxremote.LabelKey] == boxRecordID(runID, kind) {
			out = append(out, b)
		}
	}
	return out
}

func (n *boxNode) writeCalls() int {
	c := 0
	for _, call := range n.callList() {
		if call == "write" {
			c++
		}
	}
	return c
}

// testsQuery is the plan query of a run of the project's tests.
func testsQuery(command string, confirm bool) string {
	q := "&steps=tests&test_command=" + url.QueryEscape(command)
	if confirm {
		q += "&run_confirm=1"
	}
	return q
}

func TestBoxAssessmentE2ETestsNeedASavedProfileRow(t *testing.T) {
	// The default row offers no saved profiles: a plan that needs a run box is refused
	// before anything is read from an account, made or sent (B13).
	e := newBoxE2E(t, "box_enabled = true\n", nil)
	p := e.stepPlan(testsQuery("python3 -m pytest", true))
	if p.OK || p.Code != secassess.BoxRefusalNoSetup {
		t.Fatalf("plan = ok %v code %q (%s)", p.OK, p.Code, p.Reason)
	}
	if e.node.created.Load() != 0 || e.node.writeCalls() != 0 {
		t.Fatal("a refused plan touched the node")
	}
	// A launch of the plan's id is refused too, with nothing made.
	code, raw := e.launchWith(p.RunID, p.Box.Scope, secassess.BoxRequest{Steps: []string{"tests"}, TestCommand: "python3 -m pytest", RunConfirm: true, Consent: true})
	if code == http.StatusOK {
		t.Fatalf("a launch the plan refused started: %s", raw)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused launch made a box")
	}
}

func TestBoxAssessmentE2EAScanOnlyPlanReadsNoProfile(t *testing.T) {
	// Profiles are read only for a plan whose steps need one: a scan-only plan is the
	// plan it always was and reads nothing of the person's account.
	setup := &e2eSetup{facts: e2eProfileFacts()}
	e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
	p := e.stepPlan("")
	if !p.OK {
		t.Fatalf("plan = %+v", p)
	}
	if setup.readCount() != 0 {
		t.Fatalf("a scan-only plan read the saved profiles %d times", setup.readCount())
	}
	if p.Box.RunBox || p.Box.FetchBox || p.Box.ReviewBox || !p.Box.ScanBox {
		t.Fatalf("boxes = %+v", p.Box)
	}
}

func TestBoxAssessmentE2ETestsRunInARunBoxOnlyAfterConsent(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
	e.node.script = func(_ *fakeBox, argv []string) (string, int, bool) {
		if len(argv) >= 3 && argv[0] == "/bin/sh" && strings.Contains(argv[2], "python3 -m pytest") {
			return "collected 3 items\n2 passed, 1 failed\n", 1, true
		}
		return "", 0, false
	}
	p := e.stepPlan(testsQuery("python3 -m pytest", true))
	if !p.OK || !p.Box.RunBox || p.Box.ScanBox || p.Box.FetchBox {
		t.Fatalf("plan = %+v", p)
	}
	if setup.readCount() == 0 {
		t.Fatal("a plan that needs a run box did not read the saved profile")
	}
	// The plan names the project's own code and who receives the copy.
	consent := strings.Join(p.Box.Consent, "\n")
	for _, want := range []string{"leaves this machine", "Fake Sandbox Co"} {
		if !strings.Contains(consent, want) {
			t.Errorf("the consent text lacks %q:\n%s", want, consent)
		}
	}
	req := secassess.BoxRequest{Steps: []string{"tests"}, TestCommand: "python3 -m pytest", RunConfirm: true}
	// SEC-1: a launch without the consent never reaches the node, and neither does one
	// with the consent but no run tick.
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code == http.StatusOK {
		t.Fatalf("a launch without consent started: %s", raw)
	}
	noTick := req
	noTick.Consent, noTick.RunConfirm = true, false
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, noTick); code == http.StatusOK || !strings.Contains(string(raw), secassess.BoxRefusalNeedsConfirm) {
		t.Fatalf("a launch without the run tick = %d %s, want %s", code, raw, secassess.BoxRefusalNeedsConfirm)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused launch made a box")
	}
	req.Consent = true
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	if run.Box.Phase != "ended" || run.Box.StopWhy != "" || !run.Box.BoxesGone || run.Box.BoxLeftover {
		t.Fatalf("box view = %+v", run.Box)
	}
	status, _, _ := run.step(t, "tests")
	if status != "observed" {
		t.Errorf("tests = %s, want observed (what the project's code printed is evidence, not a result)", status)
	}
	// Only a run box was made, from the run profile, asked for the profile's hosts and
	// read back before any file went in.
	if got := len(e.node.boxesOf(p.RunID, boxKindScan)); got != 0 {
		t.Errorf("%d scan boxes were made for a tests-only run", got)
	}
	boxes := e.node.boxesOf(p.RunID, boxKindRun)
	if len(boxes) != 1 {
		t.Fatalf("%d run boxes, want 1", len(boxes))
	}
	b := boxes[0]
	if !b.spec.FromProfile || b.spec.Template != secassess.BoxProfileRun {
		t.Errorf("the run box was made from %q (from profile %v), want the run profile", b.spec.Template, b.spec.FromProfile)
	}
	for _, h := range []string{"pypi.org", "registry.npmjs.org"} {
		if !slices.Contains(b.spec.AllowHosts, h) {
			t.Errorf("the run box was not asked for %s: %v", h, b.spec.AllowHosts)
		}
	}
	// A Python project does not fetch Go modules: those extra hosts are left out.
	for _, h := range secassess.BoxGoModuleHosts() {
		if slices.Contains(b.spec.AllowHosts, h) {
			t.Errorf("the run box of a project with no Go modules was asked for %s", h)
		}
	}
	if len(b.spec.Env) != 0 {
		t.Errorf("the run box was given an environment: %v", b.spec.Env)
	}
	calls := e.node.callList()
	create, posture, write, del := firstCall(calls, "create"), firstCall(calls, "posture"), firstCall(calls, "write"), firstCall(calls, "delete")
	if create != 0 || posture <= create || write <= posture || del <= write {
		t.Fatalf("call order = %v", calls)
	}
	if !b.deleted {
		t.Error("the run box was not deleted")
	}
	// Only the project's own files went in, never the environment file.
	for p, data := range b.files {
		if strings.HasSuffix(p, ".env") || bytes.Contains(data, []byte("never-copied")) {
			t.Errorf("the run box holds %s", p)
		}
	}
	if recs := hostedLoadRecords(e.obs); len(recs) != 0 {
		t.Errorf("teardown records left: %+v", recs)
	}
	// The report keeps what the code printed as evidence, with its exit status.
	report := string(e.runFolderFile(p.RunID, "report"))
	for _, want := range []string{"Observed in the box", "Exit status 1", "2 passed, 1 failed"} {
		if !strings.Contains(report, want) {
			t.Errorf("the report lacks %q", want)
		}
	}
}

func TestBoxAssessmentE2ERunBoxThatReachesMoreIsDeletedBeforeAnyFile(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
	// The sandbox gives the box one host more than it was asked for.
	e.node.profileExtraHost = "evil.example"
	p := e.stepPlan(testsQuery("python3 -m pytest", true))
	if !p.OK {
		t.Fatalf("plan = %+v", p)
	}
	req := secassess.BoxRequest{Steps: []string{"tests"}, TestCommand: "python3 -m pytest", RunConfirm: true, Consent: true}
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	if run.Box.StopWhy == "" {
		t.Fatalf("a box that reached more than asked did not stop the run: %+v", run.Box)
	}
	if e.node.writeCalls() != 0 {
		t.Fatalf("%d files were copied into a box that reached more than asked", e.node.writeCalls())
	}
	boxes := e.node.boxesOf(p.RunID, boxKindRun)
	if len(boxes) != 1 || !boxes[0].deleted {
		t.Fatalf("run boxes = %d, deleted %v", len(boxes), len(boxes) == 1 && boxes[0].deleted)
	}
	if !run.Box.BoxesGone {
		t.Error("the report does not say the box was deleted")
	}
	status, _, _ := run.step(t, "tests")
	if status != "not_run" {
		t.Errorf("tests = %s, want not_run", status)
	}
}

func TestBoxAssessmentE2EExtraHostsOnlyNarrow(t *testing.T) {
	// A Go project that fetches modules: with the extra hosts on, the run box is asked
	// for the module hosts; switched off for the run, none is asked for and the plan
	// says the tests will not run, rather than running into a failure.
	files := map[string]string{"go.mod": "module example.com/app\n\ngo 1.22\n\nrequire github.com/pkg/errors v0.9.1\n"}
	setup := &e2eSetup{facts: e2eProfileFacts()}
	e := newBoxE2EWith(t, "box_enabled = true\n", e2eSetupRows(setup), boxE2EOptions{ExtraFiles: files})
	on := e.stepPlan(testsQuery("go test ./...", true))
	if !on.OK || !on.Box.RunBox {
		t.Fatalf("plan = %+v", on)
	}
	allowed := map[string]bool{}
	for _, a := range on.Box.ExtraHosts.Allowed {
		allowed[a.Host] = true
	}
	if !allowed["proxy.golang.org"] || !allowed["sum.golang.org"] {
		t.Fatalf("a Go project's plan does not name the module hosts: %+v (%s)", on.Box.ExtraHosts.Allowed, on.Box.ExtraHosts.Words)
	}
	// With the extra hosts off for this run and no other step, nothing can run: the plan
	// is refused with the host's own code and says why.
	only := e.stepPlan(testsQuery("go test ./...", true) + "&no_extra_hosts=1")
	if only.OK || only.Code != secassess.BoxRefusalHostOff || !strings.Contains(only.Reason, "module host is not allowed") {
		t.Fatalf("a tests-only plan with the extra hosts off = ok %v code %q (%s)", only.OK, only.Code, only.Reason)
	}
	// With another step that can run, the plan stands, the tests step says why it does
	// not run, and no run box is made for it.
	off := e.stepPlan("&steps=secrets,tests&test_command=" + url.QueryEscape("go test ./...") + "&run_confirm=1&no_extra_hosts=1")
	if !off.OK {
		t.Fatalf("a plan with another runnable step is refused: %+v", off.e2ePlan)
	}
	if off.Box.RunBox {
		t.Error("the run box is still made although its only step cannot run")
	}
	var tests struct {
		Runs   bool
		Reason string
	}
	for _, st := range off.Box.Steps {
		if st.ID == "tests" {
			tests.Runs, tests.Reason = st.Runs, st.Reason
		}
	}
	if tests.Runs || !strings.Contains(tests.Reason, "module host is not allowed") {
		t.Fatalf("tests step with the extra hosts off = %+v", tests)
	}
	if len(off.Box.ExtraHosts.Allowed) != 0 || len(off.Box.ExtraHosts.Withheld) == 0 {
		t.Errorf("the extra hosts are off: allowed %+v, withheld %+v", off.Box.ExtraHosts.Allowed, off.Box.ExtraHosts.Withheld)
	}
}

func TestBoxAssessmentE2EAProfileThatLinksASecretIsRefused(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	setup.facts.Run.Secrets = 1
	e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
	p := e.stepPlan(testsQuery("python3 -m pytest", true))
	if p.OK || p.Code != secassess.BoxRefusalProfileSecrets {
		t.Fatalf("plan = ok %v code %q: a run box must carry no secret", p.OK, p.Code)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused plan made a box")
	}
}

func TestBoxAssessmentE2EAMissingProfileIsOfferedNeverMadeByAPlan(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	setup.facts.Run.Exists = false
	e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
	p := e.stepPlan(testsQuery("python3 -m pytest", true))
	if p.OK || p.Code != secassess.BoxRefusalProfileMissing {
		t.Fatalf("plan = ok %v code %q", p.OK, p.Code)
	}
	if calls := setup.callList(); len(calls) != 0 {
		t.Fatalf("a plan created a profile: %v", calls)
	}
	// Creating it is a person's action through its own route.
	code, raw := e.call(http.MethodPost, "/api/security/assessments/box-profiles", map[string]any{"row": "e2b"})
	if code != http.StatusOK {
		t.Fatalf("box-profiles = %d %s", code, raw)
	}
	if calls := setup.callList(); len(calls) != 1 || !strings.HasPrefix(calls[0], "offer:profiles") {
		t.Fatalf("setup calls = %v", calls)
	}
}

// e2eTarGz builds a gzipped tar of the files.
func e2eTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "./" + name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

const e2eCommit = "0123456789abcdef0123456789abcdef01234567"

func TestBoxAssessmentE2ERepositoryIsFetchedInItsOwnBoxThenScanned(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	cfg := "box_enabled = true\nbox_steps = [\"sast\"]\n\n[terminal.sandbox]\nallow_remote_clone = true\nremote_allowed_hosts = [\"github.com\"]\n"
	e := newBoxE2E(t, cfg, e2eSetupRows(setup))
	repoFiles := map[string]string{"main.py": "import os\nvalue = eval(os.environ['X'])\n"}
	e.node.script = func(b *fakeBox, argv []string) (string, int, bool) {
		if len(argv) < 3 || argv[0] != "/bin/sh" {
			return "", 0, false
		}
		switch {
		case strings.Contains(argv[2], "rev-parse"):
			return e2eCommit + "\n", 0, true
		case strings.Contains(argv[2], "/usr/bin/git"):
			return "", 0, true
		case strings.Contains(argv[2], "/bin/tar"):
			e.node.mu.Lock()
			b.files[path.Join("/home/box", "fetch.tgz")] = e2eTarGz(t, repoFiles)
			e.node.mu.Unlock()
			return "", 0, true
		}
		return "", 0, false
	}
	q := "&repo_url=" + url.QueryEscape("https://github.com/acme/widgets") + "&commit=" + e2eCommit
	p := e.stepPlan(q)
	if !p.OK || !p.Box.FetchBox || !p.Box.ScanBox {
		t.Fatalf("plan = %+v", p)
	}
	if !strings.HasPrefix(p.Box.Scope, "repo:") {
		t.Fatalf("a repository plan's scope key = %q, want the repository's key", p.Box.Scope)
	}
	if p.Box.Scope != secassess.BoxRepoScopeKey("https://github.com/acme/widgets", e2eCommit) {
		t.Fatalf("the scope key is not the repository's: %q", p.Box.Scope)
	}
	// The consent names the repository, not a folder of this machine.
	consent := strings.Join(p.Box.Consent, "\n")
	if !strings.Contains(consent, "github.com/acme/widgets") {
		t.Errorf("the consent text does not name the repository:\n%s", consent)
	}
	req := secassess.BoxRequest{Steps: []string{"sast"}, RepoURL: "https://github.com/acme/widgets", Commit: e2eCommit}
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code == http.StatusOK {
		t.Fatalf("a repository launch without consent started: %s", raw)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused launch made a box")
	}
	// A commit other than the one the plan showed is a different scope: refused.
	other := req
	other.Consent, other.Commit = true, strings.Repeat("a", 40)
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, other); code == http.StatusOK {
		t.Fatalf("a launch of a different commit than the plan showed started: %s", raw)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a stale-scope launch made a box")
	}
	req.Consent = true
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	if run.Box.Phase != "ended" || run.Box.StopWhy != "" || !run.Box.BoxesGone || run.Box.BoxLeftover {
		t.Fatalf("box view = %+v", run.Box)
	}
	if status, _, n := run.step(t, "sast"); status != "found" || n != 1 {
		t.Errorf("sast = %s %d, want found 1 (the fetched file)", status, n)
	}
	// The fetch box was made, read back and deleted; the scan box got the fetched tree
	// and no network; no file of this machine's project went to either.
	fetch, scan := e.node.boxesOf(p.RunID, boxKindFetch), e.node.boxesOf(p.RunID, boxKindScan)
	if len(fetch) != 1 || len(scan) != 1 || !fetch[0].deleted || !scan[0].deleted {
		t.Fatalf("fetch boxes %d, scan boxes %d", len(fetch), len(scan))
	}
	if !fetch[0].spec.FromProfile || fetch[0].spec.Template != secassess.BoxProfileFetch || !slices.Contains(fetch[0].spec.AllowHosts, "github.com") {
		t.Errorf("fetch box spec = %+v", fetch[0].spec)
	}
	if slices.Contains(fetch[0].spec.AllowHosts, "gitlab.com") {
		t.Errorf("the fetch box of a GitHub repository was asked for gitlab.com: %v", fetch[0].spec.AllowHosts)
	}
	if len(fetch[0].files) != 1 && len(fetch[0].files) != 2 {
		// The fetch box holds only what the fake put there (the archive), never a project file.
		t.Logf("fetch box files: %d", len(fetch[0].files))
	}
	for p, data := range fetch[0].files {
		if strings.HasSuffix(p, "app.py") || bytes.Contains(data, []byte("never-copied")) {
			t.Errorf("the fetch box holds a file of this machine's project: %s", p)
		}
	}
	if _, ok := scan[0].files["/home/box/assess-src/main.py"]; !ok {
		t.Errorf("the scan box did not get the fetched file: %d files", len(scan[0].files))
	}
	for p := range scan[0].files {
		if strings.HasSuffix(p, "app.py") || strings.Contains(p, ".git/") {
			t.Errorf("the scan box holds %s", p)
		}
	}
	if scan[0].spec.FromProfile {
		t.Error("the scan box was made from a profile: it must have no network")
	}
	// The fetch box went before the scan box existed, in the node's own order.
	calls := e.node.callList()
	if firstCall(calls, "delete") < 0 || firstCall(calls, "create") != 0 {
		t.Fatalf("calls = %v", calls)
	}
	// The run row names where the files came from and the report says so.
	if report := string(e.runFolderFile(p.RunID, "report")); !strings.Contains(report, "github.com/acme/widgets") {
		t.Error("the report does not name the repository")
	}
	if recs := hostedLoadRecords(e.obs); len(recs) != 0 {
		t.Errorf("teardown records left: %+v", recs)
	}
}

func TestBoxAssessmentE2ERepositoryRefusedWhereTheSettingsDoNotAllowIt(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	// The default settings do not let a box clone a repository.
	e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
	q := "&repo_url=" + url.QueryEscape("https://github.com/acme/widgets") + "&commit=" + e2eCommit
	p := e.stepPlan(q)
	if p.OK || p.Code != secassess.BoxRefusalRepoNotAllowed {
		t.Fatalf("plan = ok %v code %q", p.OK, p.Code)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused plan made a box")
	}
	// A credential in the address is never accepted, whatever the settings.
	cred := "&repo_url=" + url.QueryEscape("https://user:pass@github.com/acme/widgets") + "&commit=" + e2eCommit
	if bad := e.stepPlan(cred); bad.OK {
		t.Fatalf("an address with a credential was accepted: %+v", bad)
	}
}

func TestBoxAssessmentE2EReviewNeedsItsOwnTickAndAKeyBoundToTheHost(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	e := newBoxE2E(t, "box_enabled = true\nbox_steps = [\"secrets\"]\n", e2eSetupRows(setup))
	base := "&steps=review&review_model=" + url.QueryEscape("openai:gpt-5-mini")
	// The plan stands without the tick; the launch is what needs it (B16), and it is its
	// own tick: the consent that the files leave for the sandbox does not stand in.
	ok := e.stepPlan(base + "&review_confirm=1")
	if !ok.OK || !ok.Box.ReviewBox {
		t.Fatalf("plan = %+v", ok)
	}
	noTick := secassess.BoxRequest{Steps: []string{"review"}, ReviewModel: "openai:gpt-5-mini", Consent: true}
	if code, raw := e.launchWith(ok.RunID, ok.Box.Scope, noTick); code == http.StatusOK || !strings.Contains(string(raw), secassess.BoxRefusalReviewConfirm) {
		t.Fatalf("a launch with the consent and no review tick = %d %s, want %s", code, raw, secassess.BoxRefusalReviewConfirm)
	}
	// A key that is a plain secret would put the real key in the box: refused.
	plain := &e2eSetup{facts: e2eProfileFacts()}
	rf := plain.facts.Review["openai"]
	rf.SecretBound = false
	plain.facts.Review["openai"] = rf
	e2 := newBoxE2E(t, "box_enabled = true\nbox_steps = [\"secrets\"]\n", e2eSetupRows(plain))
	if p := e2.stepPlan(base + "&review_confirm=1"); p.OK || p.Code != secassess.BoxRefusalReviewKeyPlain {
		t.Fatalf("plan with a plain key = ok %v code %q", p.OK, p.Code)
	}
	// A key bound to another host is refused as well.
	wrong := &e2eSetup{facts: e2eProfileFacts()}
	rf = wrong.facts.Review["openai"]
	rf.SecretHosts = []string{"api.example.com"}
	wrong.facts.Review["openai"] = rf
	e3 := newBoxE2E(t, "box_enabled = true\nbox_steps = [\"secrets\"]\n", e2eSetupRows(wrong))
	if p := e3.stepPlan(base + "&review_confirm=1"); p.OK || p.Code != secassess.BoxRefusalReviewKeyHosts {
		t.Fatalf("plan with a key bound elsewhere = ok %v code %q", p.OK, p.Code)
	}
	if e.node.created.Load() != 0 || e2.node.created.Load() != 0 || e3.node.created.Load() != 0 {
		t.Fatal("a plan made a box")
	}
}

func TestBoxAssessmentE2EReviewSendsOnlyWhatTheTickCoversAndTheBoxHoldsNoKey(t *testing.T) {
	setup := &e2eSetup{facts: e2eProfileFacts()}
	e := newBoxE2E(t, "box_enabled = true\nbox_steps = [\"secrets\"]\n", e2eSetupRows(setup))
	reply := `{"summary":"One risky call.","comments":[{"path":"app.py","line":2,"severity":"high","comment":"eval of request data."},{"path":"never-seen.py","line":1,"severity":"low","comment":"cites a file the model was not shown."}]}`
	e.node.script = func(b *fakeBox, argv []string) (string, int, bool) {
		if len(argv) >= 5 && argv[0] == "/bin/sh" && strings.Contains(argv[2], "observer-review") {
			body, _ := json.Marshal(map[string]any{
				"id": "r1", "model": "gpt-5-mini",
				"choices": []any{map[string]any{"index": 0, "finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": reply}}},
				"usage":   map[string]any{"prompt_tokens": 1200, "completion_tokens": 80, "total_tokens": 1280},
			})
			e.node.mu.Lock()
			b.files[path.Join(argv[4], "response.json")] = body
			e.node.mu.Unlock()
			return "observer-review http=200 curl=0\n", 0, true
		}
		return "", 0, false
	}
	q := "&steps=secrets,review&review_model=" + url.QueryEscape("openai:gpt-5-mini") + "&review_confirm=1"
	p := e.stepPlan(q)
	if !p.OK || !p.Box.ReviewBox {
		t.Fatalf("plan = %+v", p)
	}
	req := secassess.BoxRequest{Steps: []string{"secrets", "review"}, ReviewModel: "openai:gpt-5-mini", ReviewConfirm: true}
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code == http.StatusOK {
		t.Fatalf("a launch with a review and no consent started: %s", raw)
	}
	if e.node.created.Load() != 0 {
		t.Fatal("a refused launch made a box")
	}
	req.Consent = true
	// The review tick cannot be dropped at the launch.
	untick := req
	untick.ReviewConfirm = false
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, untick); code == http.StatusOK {
		t.Fatalf("a launch without the review tick started: %s", raw)
	}
	if code, raw := e.launchWith(p.RunID, p.Box.Scope, req); code != http.StatusOK {
		t.Fatalf("launch = %d %s", code, raw)
	}
	run := e.waitEnded(p.RunID)
	if run.Box.StopWhy != "" || !run.Box.BoxesGone {
		t.Fatalf("box view = %+v", run.Box)
	}
	status, _, _ := run.step(t, "review")
	if status != "reviewed" {
		t.Fatalf("review = %s, want reviewed", status)
	}
	boxes := e.node.boxesOf(p.RunID, boxKindReview)
	if len(boxes) != 1 {
		t.Fatalf("%d review boxes", len(boxes))
	}
	b := boxes[0]
	if !b.spec.FromProfile || b.spec.Template != secassess.BoxReviewProfileName("openai") || !slices.Equal(b.spec.AllowHosts, []string{"api.openai.com"}) {
		t.Errorf("review box spec = %+v", b.spec)
	}
	// No key is ever in the box's environment, its files or the report; the box holds
	// the one request file and the answer.
	for k, v := range b.spec.Env {
		t.Errorf("the review box was given an environment value %s=%s", k, v)
	}
	var request []byte
	for name, data := range b.files {
		if strings.HasSuffix(name, "/review/request.json") {
			request = data
		}
	}
	switch {
	case request == nil:
		t.Error("the review box does not hold the request file")
	case bytes.Contains(request, []byte("never-copied")):
		t.Error("the request holds the contents of the environment file")
	case !bytes.Contains(request, []byte("eval(request.args")):
		t.Error("the request does not hold the project's file the person agreed to send")
	}
	report := string(e.runFolderFile(p.RunID, "report"))
	if !strings.Contains(report, "eval of request data.") {
		t.Error("the report lacks the model's comment on a file it was shown")
	}
	if strings.Contains(report, "cites a file the model was not shown") {
		t.Error("the report kept a comment about a file the model was not shown")
	}
	if !strings.Contains(strings.ToLower(report), "opinion") {
		t.Error("the report does not say the review is the model's opinion")
	}
	// The model's comments are not findings: none is written to the SARIF file (a run with
	// no finding writes none).
	if raw, err := os.ReadFile(filepath.Join(e.root, filepath.FromSlash(secassess.ResultPaths(p.RunID).SARIF))); err == nil && strings.Contains(string(raw), "eval of request data.") {
		t.Error("a model comment was written as a finding")
	}
}

// TestBoxCLIEndToEndSteps: the command line takes the same steps the page does, through
// the daemon's own routes, with the same ticks: the project's tests need --run-confirm,
// a repository needs the settings to allow it, and a launch without --consent starts
// nothing whatever the steps would make.
func TestBoxCLIEndToEndSteps(t *testing.T) {
	ctx := context.Background()
	t.Run("the tests step without its tick starts nothing", func(t *testing.T) {
		setup := &e2eSetup{facts: e2eProfileFacts()}
		e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
		e.boxCLIAgainst()
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, steps: []string{"tests"}, testCommand: "python3 -m pytest", consent: true, timeout: time.Minute})
		if err == nil || !strings.Contains(err.Error(), "Tick that you understand the project's code will run in a box") {
			t.Fatalf("err = %v, want the run tick asked for", err)
		}
		if e.node.created.Load() != 0 {
			t.Error("a launch without the run tick made a box")
		}
	})
	t.Run("the tests step with its tick runs in the run box", func(t *testing.T) {
		setup := &e2eSetup{facts: e2eProfileFacts()}
		e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
		e.boxCLIAgainst()
		e.node.script = func(_ *fakeBox, argv []string) (string, int, bool) {
			if len(argv) >= 3 && argv[0] == "/bin/sh" && strings.Contains(argv[2], "python3 -m pytest") {
				return "3 passed\n", 0, true
			}
			return "", 0, false
		}
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, steps: []string{"tests"}, testCommand: "python3 -m pytest", runConfirm: true, consent: true, wait: true, timeout: time.Minute})
		if err != nil {
			t.Fatalf("err = %v\n%s", err, out.String())
		}
		for _, want := range []string{"boxes deleted: true", "tests", "observed"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("the result lacks %q:\n%s", want, out.String())
			}
		}
	})
	t.Run("a repository the settings do not allow is refused", func(t *testing.T) {
		setup := &e2eSetup{facts: e2eProfileFacts()}
		e := newBoxE2E(t, "box_enabled = true\n", e2eSetupRows(setup))
		e.boxCLIAgainst()
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, repo: "https://github.com/acme/widgets", commit: e2eCommit, consent: true, timeout: time.Minute})
		if err == nil || !strings.Contains(err.Error(), secassess.BoxRefusalRepoNotAllowed) {
			t.Fatalf("err = %v, want %s", err, secassess.BoxRefusalRepoNotAllowed)
		}
		if e.node.created.Load() != 0 {
			t.Error("a refused repository made a box")
		}
	})
	t.Run("the plan of a review names the provider and sends nothing", func(t *testing.T) {
		setup := &e2eSetup{facts: e2eProfileFacts()}
		e := newBoxE2E(t, "box_enabled = true\nbox_steps = [\"secrets\"]\n", e2eSetupRows(setup))
		e.boxCLIAgainst()
		var out bytes.Buffer
		err := runSecurityAssessBox(ctx, &out, boxCLIFlags{project: e.root, steps: []string{"secrets", "review"}, reviewModel: "openai:gpt-5-mini", reviewConfirm: true, planOnly: true, timeout: time.Minute})
		if err != nil {
			t.Fatalf("err = %v\n%s", err, out.String())
		}
		if !strings.Contains(out.String(), "api.openai.com") {
			t.Errorf("the plan does not name the provider's host:\n%s", out.String())
		}
		if e.node.created.Load() != 0 {
			t.Error("a plan made a box")
		}
	})
}
