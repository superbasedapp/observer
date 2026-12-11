//go:build !sbo_omit_security

package dashboard

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/marmutapp/superbased-observer/internal/config"
	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/secassess"
	"github.com/marmutapp/superbased-observer/internal/secassesssvc"
)

// boxRun is the run id the launches of this file use.
const boxRun = "0123456789abcdef"

// security_assess_box_extra_test.go: the box assessment's run box, repository fetch,
// model review and extra hosts, on the dashboard side. The fake seam is the same one
// the scan box tests use: a made-up row, no sandbox, no network.

// setupBoxRow is a row whose saved profiles exist: the run profile reaches the package
// hosts and the Go module hosts, the fetch profile the git hosts, and the OpenAI review
// profile exists with its key bound to the provider's host.
func setupBoxRow() dashapi.BoxRowFact {
	row := fitBoxRow()
	var runHosts []string
	for _, p := range secassess.BoxProfileOffers() {
		if p.Name == secassess.BoxProfileRun {
			runHosts = p.Allow
		}
	}
	row.Setup = dashapi.BoxSetup{
		Offered:           true,
		Run:               dashapi.BoxProfile{Exists: true, MemoryMiB: 2048, Network: "limited", Hosts: runHosts},
		Fetch:             dashapi.BoxProfile{Exists: true, MemoryMiB: 1024, Network: "limited", Hosts: append([]string(nil), secassess.BoxGitHosts...)},
		PlaceholderPrefix: "ph-",
		Review: map[string]dashapi.BoxReviewFact{
			"openai": {
				SecretExists: true, SecretBound: true, SecretHosts: []string{"api.openai.com"}, Linked: []string{"OPENAI_API_KEY"},
				Profile: dashapi.BoxProfile{Exists: true, MemoryMiB: 1024, Network: "limited", Hosts: []string{"api.openai.com"}, Secrets: 1},
			},
		},
	}
	return row
}

// setupBoxHarness is the box harness with a row whose profiles exist and a Go project.
func setupBoxHarness(t *testing.T, cfg string) (*relaxHarness, *fakeBox) {
	t.Helper()
	h, f := boxHarness(t, cfg)
	f.facts.Rows = []dashapi.BoxRowFact{setupBoxRow()}
	f.facts.GoModules = true
	f.facts.RemoteCloneAllowed, f.facts.RepoHostListed = true, true
	return h, f
}

const goTestsQuery = "&steps=sast,tests&test_command=go%20test%20./...&run_confirm=1"

func boxStep(p securityAssessPlanJS, id string) securityAssessBoxStepJS {
	for _, s := range p.Box.Steps {
		if s.ID == id {
			return s
		}
	}
	return securityAssessBoxStepJS{}
}

// The tests step plans a second box and the plan names the extra hosts that box
// reaches; switching them off (for the run, or in Settings) says the tests are not run
// and why.
func TestSecurityAssessBoxPlanNamesTheExtraHosts(t *testing.T) {
	h, _ := setupBoxHarness(t, "")
	p := h.planFor("box_assessment", goTestsQuery)
	if !p.OK || p.Box == nil || !p.Box.RunBox || !p.Box.ScanBox || p.Box.FetchBox || p.Box.ReviewBox {
		t.Fatalf("plan: %v %s %s %+v", p.OK, p.Code, p.Reason, p.Box)
	}
	x := p.Box.ExtraHosts
	if !x.On || len(x.Allowed) != 2 || !strings.Contains(x.Words, "Allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)") {
		t.Fatalf("extra hosts: %+v", x)
	}
	if !p.Box.Run.Known || !p.Box.Run.Exists {
		t.Fatalf("the run profile was read and exists: %+v", p.Box.Run)
	}
	// The run box and the scan box each have their own lifetime: the sum is the plan's.
	if p.Box.Minutes <= 15 {
		t.Errorf("minutes %d are not the sum over the boxes", p.Box.Minutes)
	}
	// This run's choice: the tests are not run and say why.
	p = h.planFor("box_assessment", goTestsQuery+"&no_extra_hosts=1")
	tests := boxStep(p, "tests")
	if !p.OK || p.Box.RunBox || tests.Runs || !strings.Contains(tests.Reason, "module host is not allowed") {
		t.Fatalf("off for this run: %v %s %s %+v %+v", p.OK, p.Code, p.Reason, p.Box.ExtraHosts, tests)
	}
	if p.Box.ExtraHosts.On || p.Box.ExtraHosts.OffBySetting || !p.Box.Request.NoExtraHosts {
		t.Fatalf("off for this run: %+v", p.Box.ExtraHosts)
	}
	// The setting: read as it is on disk now, with no restart.
	h.setConfig("box_enabled = true\nbox_extra_hosts = false\n")
	p = h.planFor("box_assessment", goTestsQuery)
	if p.Box.ExtraHosts.On || !p.Box.ExtraHosts.OffBySetting || !strings.Contains(p.Box.ExtraHosts.Words, "in Settings") {
		t.Fatalf("setting: %+v", p.Box.ExtraHosts)
	}
}

// A plan whose steps need no saved profile reads none: the profile facts are "not
// read", never "missing", and no step offers to create anything.
func TestSecurityAssessBoxPlanReadsNoProfileForAScanOnlyRun(t *testing.T) {
	h, _ := setupBoxHarness(t, "")
	p := h.planFor("box_assessment", "&steps=sast")
	if !p.OK || p.Box == nil {
		t.Fatalf("plan: %v %s %s", p.OK, p.Code, p.Reason)
	}
	if p.Box.Run.Known || p.Box.Fetch.Known || p.Box.CanOfferProfiles || p.Box.RunBox || p.Box.FetchBox || p.Box.ReviewBox {
		t.Fatalf("a scan-only plan reads profiles: %+v %+v %v", p.Box.Run, p.Box.Fetch, p.Box.CanOfferProfiles)
	}
}

// The tests step is not offered when the row cannot make a box from a saved profile:
// the refusal is the plan's, and no box is made.
func TestSecurityAssessBoxTestsNeedASetupRow(t *testing.T) {
	h, f := boxHarness(t, "")
	p := h.planFor("box_assessment", goTestsQuery)
	if p.OK || p.Box == nil || p.Code != secassess.BoxRefusalNoSetup {
		t.Fatalf("a row without saved profiles plans the tests: %v %s %+v", p.OK, p.Code, p.Box)
	}
	if f.count() != 0 {
		t.Errorf("a plan made %d runs", f.count())
	}
}

// A launch hands the seam the run box's hosts, the person's ticks and the choice about
// the extra hosts; the report names the hosts the run allowed. SEC-1: the same consent
// as the scan box is needed, and a run without it never reaches the seam.
func TestSecurityAssessBoxLaunchCarriesTheRunBox(t *testing.T) {
	h, f := setupBoxHarness(t, "")
	base := f.run
	f.run = func(ctx context.Context, in dashapi.BoxRunIn, hk dashapi.BoxRunHooks) dashapi.BoxRunOut {
		out := base(ctx, in, hk)
		// The run box the job made, read back as the profile it was asked from.
		out.More = []dashapi.BoxPosture{{Box: "run", Network: "limited", Isolation: "hw_vm", Hosts: in.RunHosts, Accepted: true}}
		if !in.NoExtraHosts {
			out.ExtraHosts = []string{"proxy.golang.org", "sum.golang.org"}
		}
		return out
	}
	// No consent: refused, never run.
	code, body := h.boxLaunch(boxRun, map[string]any{"steps": []string{"sast", "tests"}, "test_command": "go test ./...", "run_confirm": true, "confirm": "scope-1"})
	if code == http.StatusOK || f.count() != 0 {
		t.Fatalf("a launch without consent: %d %v (%d runs)", code, body, f.count())
	}
	code, body = h.boxLaunch(boxRun, consentedBox(map[string]any{"steps": []string{"sast", "tests"}, "test_command": "go test ./...", "run_confirm": true}))
	if code != http.StatusOK {
		t.Fatalf("launch: %d %v", code, body)
	}
	h.boxWait()
	if f.count() != 1 {
		t.Fatalf("seam: %d runs", f.count())
	}
	in := f.runs[0]
	if in.TestCommand != "go test ./..." || in.NoExtraHosts || len(in.RunHosts) == 0 || in.PlaceholderPrefix != "ph-" {
		t.Fatalf("the seam was handed %+v", in)
	}
	for _, host := range in.RunHosts {
		if strings.Contains(host, "*") || host == "" {
			t.Errorf("run host %q", host)
		}
	}
	rw := httptest.NewRecorder()
	h.s.handleSecurityAssessReport(rw, httptest.NewRequest(http.MethodGet, "/api/security/assessments/report?run="+boxRun, nil))
	if !strings.Contains(rw.Body.String(), "that this run allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)") {
		t.Fatalf("report:\n%s", rw.Body.String())
	}
	// Off for the run: the seam is told and the report says so.
	const run2 = "0123456789abcdee"
	code, body = h.boxLaunch(run2, consentedBox(map[string]any{"steps": []string{"sast"}, "no_extra_hosts": true}))
	if code != http.StatusOK {
		t.Fatalf("launch 2: %d %v", code, body)
	}
	h.boxWait()
	if f.count() != 2 || !f.runs[1].NoExtraHosts {
		t.Fatalf("seam 2: %+v", f.runs)
	}
	rw = httptest.NewRecorder()
	h.s.handleSecurityAssessReport(rw, httptest.NewRequest(http.MethodGet, "/api/security/assessments/report?run="+run2, nil))
	if !strings.Contains(rw.Body.String(), "Extra hosts were switched off for this run") {
		t.Fatalf("report 2:\n%s", rw.Body.String())
	}
}

// SEC-2: the box_enabled switch stays the first rule for every step; the run box is
// no way around it.
func TestSecurityAssessBoxRunBoxRespectsTheSwitch(t *testing.T) {
	h, f := setupBoxHarness(t, "box_enabled = false\n")
	code, body := h.boxLaunch(boxRun, consentedBox(map[string]any{"steps": []string{"sast", "tests"}, "test_command": "go test ./...", "run_confirm": true}))
	if code == http.StatusOK || f.count() != 0 {
		t.Fatalf("a launch with the switch off: %d %v (%d runs)", code, body, f.count())
	}
	if body["code"] != secassess.BoxRefusalOff {
		t.Errorf("code %v", body["code"])
	}
}

// A repository run needs the settings to allow it and a pinned commit; its scope key is
// a digest of the address and the commit (the plan's dialog sends it back).
func TestSecurityAssessBoxRepositoryPlan(t *testing.T) {
	h, f := setupBoxHarness(t, "")
	const sha = "0123456789abcdef0123456789abcdef01234567"
	q := "&steps=sast&repo_url=https%3A%2F%2Fgithub.com%2Facme%2Fapp.git&commit=" + sha
	p := h.planFor("box_assessment", q)
	if !p.OK || p.Box == nil || !p.Box.FetchBox || !p.Box.ScanBox {
		t.Fatalf("plan: %v %s %s %+v", p.OK, p.Code, p.Reason, p.Box)
	}
	// The seam is asked about the repository (it computes the scope key and the size of
	// the fetched copy from it).
	last := f.queries[len(f.queries)-1]
	if last.RepoURL != "https://github.com/acme/app.git" || last.Commit != sha {
		t.Fatalf("the seam was asked %+v", last)
	}
	// An unpinned commit is refused and makes no box.
	p = h.planFor("box_assessment", "&steps=sast&repo_url=https%3A%2F%2Fgithub.com%2Facme%2Fapp.git&commit=main")
	if p.OK && p.Box != nil && p.Box.FetchBox {
		t.Fatalf("a branch name plans a fetch: %+v", p.Box)
	}
}

// The model review: a request that names a model gets the review step, the plan names
// the model's host and the review box, and the review needs its own tick.
func TestSecurityAssessBoxReviewPlan(t *testing.T) {
	h, _ := setupBoxHarness(t, "")
	p := h.planFor("box_assessment", "&review_model=openai:gpt-5")
	if p.Box == nil {
		t.Fatalf("plan: %v %s %s", p.OK, p.Code, p.Reason)
	}
	if !boxStep(p, "review").Selected {
		t.Errorf("a review model did not select the review step: %+v", p.Box.Request)
	}
	if len(p.Box.Review.Providers) == 0 || len(p.Box.Review.Limits) == 0 {
		t.Fatalf("the review block is empty: %+v", p.Box.Review)
	}
	var seen bool
	for _, pr := range p.Box.Review.Providers {
		if pr.ID == "openai" {
			seen = true
			if pr.Host != "api.openai.com" || pr.Key != "ready" {
				t.Errorf("provider %+v", pr)
			}
		}
	}
	if !seen {
		t.Errorf("no openai provider in %+v", p.Box.Review.Providers)
	}
}

// The profiles route is a person's action: it needs the switch, the confirm header, and
// hands the seam the row and provider the person named.
func TestSecurityAssessBoxProfilesRoute(t *testing.T) {
	h, f := setupBoxHarness(t, "")
	post := func(body string, confirm bool) *httptest.ResponseRecorder {
		var m map[string]any
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatal(err)
		}
		return postAssess(t, h.s.handleSecurityAssessBoxProfiles, "/api/security/assessments/box-profiles", m, confirm)
	}
	if w := post(`{"row":"zz-fake"}`, false); w.Code == http.StatusOK || len(f.offered) != 0 {
		t.Fatalf("without the confirm header: %d %s", w.Code, w.Body)
	}
	w := post(`{"row":"zz-fake"}`, true)
	if w.Code != http.StatusOK || len(f.offered) != 1 || f.offered[0] != "zz-fake" {
		t.Fatalf("offer: %d %s (%v)", w.Code, w.Body, f.offered)
	}
	var out struct {
		Profiles []dashapi.BoxProfileResult `json:"profiles"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || len(out.Profiles) != 2 || !out.Profiles[0].Created {
		t.Fatalf("answer: %s (%v)", w.Body, err)
	}
	w = post(`{"row":"zz-fake","review":"openai"}`, true)
	if w.Code != http.StatusOK || len(f.reviewOffered) != 1 || f.reviewOffered[0] != "zz-fake/openai" {
		t.Fatalf("review offer: %d %s (%v)", w.Code, w.Body, f.reviewOffered)
	}
	// A free provider has no key to link and a made-up one is no provider.
	for _, id := range []string{"zen-free", "nope"} {
		if w := post(`{"row":"zz-fake","review":"`+id+`"}`, true); w.Code == http.StatusOK {
			t.Errorf("review %q was offered: %s", id, w.Body)
		}
	}
	// SEC-2: with the switch off nothing is created.
	h.setConfig("box_enabled = false\n")
	before := len(f.offered)
	if w := post(`{"row":"zz-fake"}`, true); w.Code == http.StatusOK || len(f.offered) != before {
		t.Fatalf("with the switch off: %d %s", w.Code, w.Body)
	}
}

// The review's dollar figure is shown only when the developer's cost display shows
// dollars: with tokens, the run row carries no figure at all.
func TestSecurityAssessBoxResultsHideDollarsInTokenMode(t *testing.T) {
	in := []secassesssvc.BoxStepRec{{
		Step: "review", Status: "done", Model: "openai:gpt-5", Comments: 2,
		Cost: &secassess.BoxReviewCost{Paid: true, Priced: true, USD: 0.1234, PromptTokens: 1000, CompletionTokens: 200},
	}}
	tokens := boxResultsView(in, false, "OpenAI")
	if len(tokens) != 1 || tokens[0].Cost == nil || tokens[0].Cost.USD != 0 || tokens[0].Cost.Priced {
		t.Fatalf("token mode: %+v", tokens)
	}
	if strings.Contains(tokens[0].CostWords, "$") {
		t.Errorf("token mode words carry a dollar figure: %q", tokens[0].CostWords)
	}
	dollars := boxResultsView(in, true, "OpenAI")
	if dollars[0].Cost == nil || dollars[0].Cost.USD != 0.1234 || !strings.Contains(dollars[0].CostWords, "$") {
		t.Fatalf("dollar mode: %+v", dollars[0])
	}
}

// The launch and end audit rows carry closed words and counts for the source, the review
// and the extra hosts, and never an address, a commit, a model or a host.
func TestSecurityAssessBoxAuditRowsAreClosedWords(t *testing.T) {
	run := secassesssvc.Run{ID: "0123456789abcdef", Kind: string(secassess.BoxAssessment), Box: &secassesssvc.BoxRecord{
		Planned: []string{"sast", "review"}, Source: "repository", Repo: "https://github.com/acme/app.git", Commit: "0123456789abcdef0123456789abcdef01234567",
		ReviewModel: "openai:gpt-5", ExtraHosts: []string{"proxy.golang.org"}, More: []secassess.BoxPostureRecord{{Box: "fetch"}},
	}}
	line := securityAssessBoxLaunchDetail(run, config.DefaultSecurityAssessmentsConfig())
	for _, want := range []string{"source=repository", "review=on"} {
		if !strings.Contains(line, want) {
			t.Errorf("launch line lacks %q: %s", want, line)
		}
	}
	end := securityAssessBoxEndDetail(run)
	if !strings.Contains(end, "extra_hosts=on") || !strings.Contains(end, "boxes=2") {
		t.Errorf("end line: %s", end)
	}
	for _, line := range []string{line, end} {
		for _, secret := range []string{"github.com", "acme", "0123456789abcdef0123", "gpt-5", "openai", "golang.org"} {
			if strings.Contains(line, secret) {
				t.Errorf("an audit row carries %q: %s", secret, line)
			}
		}
	}
}

// The plan's JSON keys are what the web reads (a Go round trip hides a renamed key).
func TestSecurityAssessBoxExtraHostsJSONKeys(t *testing.T) {
	src, err := os.ReadFile("../../../web/src/lib/secAssessBox.ts")
	if err != nil {
		t.Skip("no web tree")
	}
	h, _ := setupBoxHarness(t, "")
	w := httptest.NewRecorder()
	h.s.handleSecurityAssessPlan(w, httptest.NewRequest(http.MethodGet, "/api/security/assessments/plan?kind=box_assessment&project="+h.hash+goTestsQuery, nil))
	for _, k := range []string{`"extra_hosts":{`, `"allowed":[`, `"words":"Allowed: proxy.golang.org`, `"why":"Go modules for your tests"`} {
		if !strings.Contains(w.Body.String(), k) {
			t.Errorf("the plan lacks %s", k)
		}
	}
	for _, k := range []string{"extra_hosts?: BoxExtraHosts", "off_by_setting?: boolean", "allowed: BoxExtraHost[]", "no_extra_hosts?: boolean"} {
		if !strings.Contains(string(src), k) {
			t.Errorf("the web does not read %q", k)
		}
	}
}
