package secassess

import (
	"slices"
	"strings"
	"testing"
)

// hostTestPrefix is the placeholder prefix the test sandbox puts in a box's
// environment for a secret it keeps bound to a host (the rules read it from the
// row's facts, never from a constant).
const hostTestPrefix = "bx-ph-"

// boxGoodFacts are facts a plan with the run, fetch and review boxes passes on: one
// fit row that makes boxes from profiles, the profiles in place, 240 minutes of the
// day free.
func boxGoodFacts() BoxFacts {
	row := fitRow("zz-fake")
	row.DailyMinutes = 240
	row.Setup = BoxSetupFacts{
		Offered: true, PlaceholderPrefix: hostTestPrefix,
		Run:   BoxProfileFact{Exists: true, MemoryMiB: 2048, Network: "limited"},
		Fetch: BoxProfileFact{Exists: true, MemoryMiB: 1024, Network: "limited", Hosts: []string{"github.com", "gitlab.com"}},
	}
	return BoxFacts{
		Rows: []BoxRowFacts{row}, ProjectOnDisk: true, ScopeKey: "scope-1", MinIsoRank: 4,
		Engines: map[BoxStep]BoxEngineFact{BoxSAST: {Available: true}, BoxSCA: {Available: true}, BoxIaC: {Available: true}, BoxDAST: {Available: true}},
	}
}

func TestBoxRunFetchGateRules(t *testing.T) {
	run := BoxRequest{Consent: true, RunConfirm: true, Confirm: "scope-1", TestCommand: "make test", AppStart: "python app.py", AppPort: 5000, DASTAccept: true}
	sha := strings.Repeat("a", 40)
	cases := []struct {
		name   string
		mut    func(f *BoxFacts, r *BoxRequest)
		launch bool
		ok     bool
		rule   string
		code   string
	}{
		{"defaults run", func(f *BoxFacts, r *BoxRequest) {}, false, true, "", ""},
		{"tests and an app scan", func(f *BoxFacts, r *BoxRequest) { r.Steps = []string{"sast", "tests", "dast"} }, true, true, "", ""},
		{"a folder with a repository", func(f *BoxFacts, r *BoxRequest) {
			r.Subdir, r.RepoURL, r.Commit = "crates/app", "https://github.com/a/b", sha
		}, false, false, "B11", BoxRefusalBadRepo},
		{"branch is not a commit", func(f *BoxFacts, r *BoxRequest) { r.RepoURL, r.Commit = "https://github.com/a/b", "main" }, false, false, "B11", BoxRefusalBadRepo},
		{"clone not allowed", func(f *BoxFacts, r *BoxRequest) { r.RepoURL, r.Commit = "https://github.com/a/b", sha }, false, false, "B11", BoxRefusalRepoNotAllowed},
		{"clone allowed but the host is not listed", func(f *BoxFacts, r *BoxRequest) {
			f.RemoteCloneAllowed = true
			r.RepoURL, r.Commit = "https://github.com/a/b", sha
		}, false, false, "B11", BoxRefusalRepoHost},
		{"a repository on a listed host", func(f *BoxFacts, r *BoxRequest) {
			f.RemoteCloneAllowed, f.RepoHostListed, f.ProjectOnDisk = true, true, false
			r.RepoURL, r.Commit = "https://github.com/a/b", sha
		}, false, true, "", ""},
		{"the fetch profile is missing", func(f *BoxFacts, r *BoxRequest) {
			f.RemoteCloneAllowed, f.RepoHostListed = true, true
			f.Rows[0].Setup.Fetch = BoxProfileFact{}
			r.RepoURL, r.Commit = "https://github.com/a/b", sha
		}, false, false, "B12", BoxRefusalProfileMissing},
		{"the fetch profile does not reach the host", func(f *BoxFacts, r *BoxRequest) {
			f.RemoteCloneAllowed, f.RepoHostListed = true, true
			r.RepoURL, r.Commit = "https://github.com/a/b", sha
			f.Rows[0].Setup.Fetch.Hosts = []string{"gitlab.com"}
		}, false, false, "B12", BoxRefusalRepoHost},
		{"the run profile is missing", func(f *BoxFacts, r *BoxRequest) {
			r.Steps = []string{"tests"}
			f.Rows[0].Setup.Run = BoxProfileFact{}
		}, false, false, "B12", BoxRefusalProfileMissing},
		{"a profile that links a secret", func(f *BoxFacts, r *BoxRequest) {
			r.Steps = []string{"tests"}
			f.Rows[0].Setup.Run.Secrets = 1
		}, false, false, "B12", BoxRefusalProfileSecrets},
		{"a row that makes no boxes from a profile", func(f *BoxFacts, r *BoxRequest) {
			r.Steps = []string{"tests"}
			f.Rows[0].Setup = BoxSetupFacts{}
		}, false, false, "B12", BoxRefusalNoSetup},
		{"profiles that could not be read", func(f *BoxFacts, r *BoxRequest) {
			r.Steps = []string{"tests"}
			f.Rows[0].Setup.ReadErr = "the sandbox did not answer"
		}, false, false, "B12", BoxRefusalSetupUnreadable},
		{"the scan steps need no profile", func(f *BoxFacts, r *BoxRequest) {
			f.Rows[0].Setup = BoxSetupFacts{}
		}, true, true, "", ""},
		{"tests without a command", func(f *BoxFacts, r *BoxRequest) { r.Steps, r.TestCommand = []string{"tests"}, "" }, false, false, "B13", BoxRefusalNeedsInput},
		{"an app scan without a port", func(f *BoxFacts, r *BoxRequest) { r.Steps, r.AppPort = []string{"dast"}, 80 }, false, false, "B13", BoxRefusalNeedsInput},
		{"an app path with a quote", func(f *BoxFacts, r *BoxRequest) { r.Steps, r.AppPath = []string{"dast"}, "/a'b" }, false, false, "B13", BoxRefusalNeedsInput},
		{"the app scan program is missing", func(f *BoxFacts, r *BoxRequest) {
			r.Steps = []string{"dast"}
			delete(f.Engines, BoxDAST)
		}, false, false, "B6", BoxRefusalNoSteps},
		{"the day's minutes do not cover the boxes", func(f *BoxFacts, r *BoxRequest) {
			r.Steps = []string{"sast", "tests"}
			f.Rows[0].UsedMinutes = 200
		}, false, false, "B8", BoxRefusalDailyCap},
		{"launch without consent", func(f *BoxFacts, r *BoxRequest) { r.Consent = false }, true, false, "B9", BoxRefusalNeedsConsent},
		{"launch of a run box without the run tick", func(f *BoxFacts, r *BoxRequest) { r.Steps, r.RunConfirm = []string{"tests"}, false }, true, false, "B16", BoxRefusalNeedsConfirm},
		{"launch of an app scan without its tick", func(f *BoxFacts, r *BoxRequest) { r.Steps, r.DASTAccept = []string{"dast"}, false }, true, false, "B16", BoxRefusalNeedsConfirm},
		{"launch with a stale scope", func(f *BoxFacts, r *BoxRequest) { r.Confirm = "old" }, true, false, "B10", BoxRefusalStaleScope},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, r := boxGoodFacts(), run
			r.Steps = []string{"sast"}
			tc.mut(&f, &r)
			g := BoxEligible(f, r, tc.launch)
			if g.OK != tc.ok || g.Rule != tc.rule || g.Code != tc.code {
				t.Fatalf("got ok=%v rule=%q code=%q reason=%q, want ok=%v rule=%q code=%q", g.OK, g.Rule, g.Code, g.Reason, tc.ok, tc.rule, tc.code)
			}
		})
	}
}

func TestBoxGateNamesTheBoxesAndWhatEachMayReach(t *testing.T) {
	f := boxGoodFacts()
	f.Rows[0].Setup.Run.Hosts = []string{"deb.debian.org", "proxy.golang.org", "sum.golang.org"}
	f.Rows[0].Setup.Fetch.Hosts = []string{"github.com", "gitlab.com", "bitbucket.org"}
	f.RemoteCloneAllowed, f.RepoHostListed, f.ProjectOnDisk = true, true, false
	r := BoxRequest{Steps: []string{"sast", "tests"}, TestCommand: "make test", RepoURL: "https://github.com/a/b", Commit: strings.Repeat("c", 40)}
	g := BoxEligible(f, r, false)
	if !g.OK || !g.Box || !g.RunBox || !g.FetchBox || g.ReviewBox {
		t.Fatalf("the boxes: %+v", g)
	}
	if g.Ask.Net != BoxNetNone {
		t.Fatalf("the scan box is asked for no network: %+v", g.Ask)
	}
	// A repository's Go-ness is not known before the fetch, so the run box keeps the Go
	// module hosts; the fetch box keeps only the repository's own host.
	if g.RunAsk.Net != BoxNetLimited || !slices.Equal(g.RunAsk.AllowHosts, []string{"deb.debian.org", "proxy.golang.org", "sum.golang.org"}) {
		t.Fatalf("run ask: %+v", g.RunAsk)
	}
	if g.FetchAsk.Net != BoxNetLimited || !slices.Equal(g.FetchAsk.AllowHosts, []string{"github.com"}) {
		t.Fatalf("fetch ask: %+v", g.FetchAsk)
	}
	want := g.Row.Minutes + BoxRunMinutes + BoxFetchMinutes
	if g.Minutes != want {
		t.Fatalf("minutes %d, want %d", g.Minutes, want)
	}
}

func TestBoxRunBoxStepsAreObservedNeverScans(t *testing.T) {
	for _, id := range []BoxStep{BoxTests, BoxDAST} {
		row, ok := BoxStepByID(string(id))
		if !ok || !row.RunsCode() || row.Trust != BoxTrustObserved || row.Default || row.NeedsBox {
			t.Fatalf("%s: %+v", id, row)
		}
	}
	for _, id := range []BoxStep{BoxSAST, BoxSCA, BoxIaC, BoxSecrets} {
		if row, _ := BoxStepByID(string(id)); row.RunsCode() || row.Trust != BoxTrustScan {
			t.Fatalf("%s must never run the project's code: %+v", id, row)
		}
	}
	if row, _ := BoxStepByID(string(BoxReview)); row.Trust != BoxTrustModel || row.Default {
		t.Fatalf("review: %+v", row)
	}
}

func TestBoxConsentLinesNameEveryBoxAndWhatLeaves(t *testing.T) {
	f := boxGoodFacts()
	f.ManifestCount, f.ManifestBytes = 12, 4096
	f.Rows[0].Setup.Run.Hosts = []string{"deb.debian.org", "proxy.golang.org", "sum.golang.org"}
	f.GoModules = true
	req := BoxRequest{Steps: []string{"sast", "tests"}, TestCommand: "go test ./...", RunConfirm: true, Consent: true, Confirm: "scope-1"}
	g := BoxEligible(f, req, true)
	if !g.OK {
		t.Fatalf("%+v", g)
	}
	text := strings.Join(BoxConsentLines(g, f, "demo"), "\n")
	for _, want := range []string{
		"a copy of the project demo leaves this machine for the sandbox provider Fake sandbox zz-fake: 12 files",
		"Your project's own code runs in a separate run box",
		"deb.debian.org, proxy.golang.org, sum.golang.org",
		"Extra hosts beyond the strict list are allowed for this run. Allowed: proxy.golang.org, sum.golang.org (Go modules for your tests)",
		"Every box is deleted when the run ends",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the consent lacks %q:\n%s", want, text)
		}
	}
	// A repository names itself and its host; the folder's copy line is not there.
	f.RemoteCloneAllowed, f.RepoHostListed, f.ProjectOnDisk = true, true, false
	f.Rows[0].Setup.Fetch.Hosts = []string{"github.com"}
	req.Steps, req.RepoURL, req.Commit = []string{"sast"}, "https://github.com/a/b", strings.Repeat("d", 40)
	g = BoxEligible(f, req, true)
	if !g.OK {
		t.Fatalf("%+v", g)
	}
	text = strings.Join(BoxConsentLines(g, f, "demo"), "\n")
	for _, want := range []string{"The repository https://github.com/a/b at commit " + strings.Repeat("d", 40), "clones it from github.com"} {
		if !strings.Contains(text, want) {
			t.Errorf("the repository consent lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "a copy of the project demo leaves") {
		t.Errorf("a repository run claims a copy of the project's folder:\n%s", text)
	}
	// A review-only run copies no file: only the selection leaves.
	rf, rr := reviewGoodFacts(), reviewReq()
	g = BoxEligible(rf, rr, true)
	if !g.OK {
		t.Fatalf("%+v", g)
	}
	text = strings.Join(BoxConsentLines(g, rf, "demo"), "\n")
	if strings.Contains(text, "a copy of the project") || !strings.Contains(text, "A bounded selection of the files, checked for secrets first, is sent through a separate review box to integrate.api.nvidia.com") {
		t.Errorf("the review consent:\n%s", text)
	}
}

func TestBoxObservedStepsKeepEvidenceNeverAResult(t *testing.T) {
	raw := []BoxStepRaw{
		{Step: BoxTests, Ran: true, Exit: 0, HasExit: true, Evidence: []string{"ok  all tests passed", strings.Repeat("x", 500)}, Seconds: 3},
		{Step: BoxDAST, Ran: true, Exit: 0, HasExit: true, Findings: []BoxFinding{{Step: BoxDAST, RuleID: "exposed-panel", Path: "admin", Level: "warning", Message: "token=abc123 reachable"}}},
		{Step: BoxTests, Ran: false, NotRunReason: "box_failed"},
	}
	res := BoxAssemble(BoxAssembleIn{Raw: raw, Nonce: "0123456789abcdef", Redact: func(s string) string { return strings.ReplaceAll(s, "abc123", "[redacted]") }})
	if res[0].Status != BoxStatusObserved || !res[0].HasExit || len(res[0].Evidence) != 2 || len([]rune(res[0].Evidence[1])) > BoxMaxEvidenceLine {
		t.Fatalf("tests: %+v", res[0])
	}
	if res[1].Status != BoxStatusObserved || len(res[1].Findings) != 1 || strings.Contains(res[1].Findings[0].Message, "abc123") {
		t.Fatalf("app scan: %+v", res[1])
	}
	if res[2].Status != BoxStatusNotRun || res[2].Reason != "box_failed" {
		t.Fatalf("not run: %+v", res[2])
	}
	// An observed finding is evidence, never a SARIF result a scan's importer could count.
	if data, n, _ := BoxSARIF(res, nil); n != 0 || data != nil {
		t.Fatalf("observed findings reached the SARIF file: %s", data)
	}
	md := BoxReportMarkdown(BoxDoc{RunID: "r1", Steps: res, BoxesDeleted: true}, nil)
	for _, want := range []string{"## Observed in the box (evidence from code that could have lied)", "Exit status 0", "`exposed-panel`", BoxObservedLimits[0]} {
		if !strings.Contains(md, want) {
			t.Errorf("the report lacks %q:\n%s", want, md)
		}
	}
	if strings.Contains(md, "abc123") {
		t.Errorf("a secret reached the report:\n%s", md)
	}
}

func TestBoxLimitsForNamesTheCodeThatRan(t *testing.T) {
	def := BoxLimitsFor([]BoxStep{BoxSAST, BoxSecrets})
	if strings.Contains(strings.Join(def, "\n"), BoxObservedLimits[0]) {
		t.Fatalf("a scan-only run speaks of code that ran: %v", def)
	}
	with := BoxLimitsFor([]BoxStep{BoxSAST, BoxTests, BoxReview})
	text := strings.Join(with, "\n")
	for _, want := range []string{BoxObservedLimits[0], BoxReviewLimits[0], "A model wrote the review section"} {
		if !strings.Contains(text, want) {
			t.Errorf("the limits lack %q:\n%s", want, text)
		}
	}
	if !strings.HasPrefix(with[len(with)-1], "Every finding is a flag") {
		t.Errorf("the last limit moved: %q", with[len(with)-1])
	}
}

func TestBoxRunWordsReadAsNoClearance(t *testing.T) {
	banned := rdBannedPattern(t)
	var texts []string
	f := boxGoodFacts()
	f.ManifestCount, f.ManifestBytes = 3, 2048
	g := BoxEligible(f, BoxRequest{Steps: []string{"sast", "tests", "dast"}, TestCommand: "make test", AppStart: "python app.py", AppPort: 5000, RunConfirm: true, DASTAccept: true, Consent: true, Confirm: "scope-1"}, true)
	if !g.OK {
		t.Fatalf("%+v", g)
	}
	texts = append(texts, BoxConsentLines(g, f, "demo")...)
	for _, c := range []string{
		BoxRefusalHostOff, BoxRefusalHostMissing, BoxReasonHostNotAllowed, "fetch_failed", "no_findings_file", "app_not_ready", "key_absent",
		"key_not_placeholder", "model_unreachable", "model_key_refused", "model_rate_limited", "model_bad_request", "model_unavailable",
		"model_unreadable", "model_refused", "review_no_model", "model_empty_answer", "model_reasoning_limit", "model_reply_limit", "review_no_files",
		BoxRefusalReviewProfile,
	} {
		texts = append(texts, BoxReasonWords(c))
	}
	for _, st := range []BoxStatus{BoxStatusObserved, BoxStatusReviewed} {
		texts = append(texts, BoxStatusWordsCount(st, "", 2))
	}
	texts = append(texts, BoxObservedLimits...)
	texts = append(texts, BoxReviewLimits...)
	for _, s := range BoxSteps() {
		texts = append(texts, s.Title, s.Words)
	}
	for _, s := range texts {
		if m := banned.FindString(s); m != "" {
			t.Errorf("%q reads as a clearance (%q)", s, m)
		}
	}
}
