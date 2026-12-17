//go:build !sbo_omit_security

package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/dashapi"
	"github.com/marmutapp/superbased-observer/internal/policy"
	"github.com/marmutapp/superbased-observer/internal/secfinding"
	"github.com/marmutapp/superbased-observer/internal/secposture"
	"github.com/marmutapp/superbased-observer/internal/secupgrade"
	"github.com/marmutapp/superbased-observer/internal/store"
)

// fakeUpgradeResults is fakeUpgradeTrials with the result actions: it
// records what was asked and answers a fixed state.
type fakeUpgradeResults struct {
	fakeUpgradeTrials
	asked *[]string
}

func (f fakeUpgradeResults) ResultState(_ context.Context, id string) (dashapi.UpgradeResultState, error) {
	return dashapi.UpgradeResultState{
		TrialID: id, RefState: secupgrade.RefPresent, Ref: "refs/observer/sandbox/" + id, DefaultBranch: "upgrade/ejs-3.1.10",
		ResultActions: secupgrade.DecideResult(secupgrade.ResultFacts{RefState: secupgrade.RefPresent, TrialHead: "h", FolderHead: "h", FolderClean: true}),
	}, nil
}

func (f fakeUpgradeResults) CreateBranch(_ context.Context, id, name string) (dashapi.UpgradeResultDone, error) {
	*f.asked = append(*f.asked, "branch "+id+" "+name)
	return dashapi.UpgradeResultDone{Branch: name, Words: "Created branch " + name + "."}, nil
}

func (f fakeUpgradeResults) ApplyToFolder(_ context.Context, id string) (dashapi.UpgradeResultDone, error) {
	*f.asked = append(*f.asked, "apply "+id)
	return dashapi.UpgradeResultDone{Applied: true, Words: "applied"}, nil
}

func (f fakeUpgradeResults) Forget(_ context.Context, id string) (dashapi.UpgradeResultDone, error) {
	*f.asked = append(*f.asked, "forget "+id)
	return dashapi.UpgradeResultDone{}, dashapi.ErrUpgradeResultRefused
}

func (f fakeUpgradeResults) PullRequestArgv(_ context.Context, id, branch string) ([]string, error) {
	*f.asked = append(*f.asked, "pr "+id+" "+branch)
	return []string{"sh", "-c", "true"}, nil
}

// TestSecurityUpgradeResultRoutes, on the ejs 2.7.4 sample: the state read
// says both ejs findings are open; each action needs the confirm token and
// reaches the runner with the trial id; a refusal is a 409; and once a scan
// no longer reports either finding, the state says the finding cleared and
// no ejs finding remains.
func TestSecurityUpgradeResultRoutes(t *testing.T) {
	s, root := newTestServer(t)
	lm := &fakeLaunchManager{}
	s.opts.LaunchManager = lm
	st := store.New(s.db())
	ctx := context.Background()
	hash := secposture.ProjectRootHash(root)
	var ids []string
	for _, cve := range []string{"CVE-2022-29078", "CVE-2024-33883"} {
		id, _, err := st.UpsertSecFinding(ctx, secfinding.Normalize(secfinding.Finding{
			LocalKey: "dep-ejs-" + cve, Rule: secfinding.Rule{ID: cve, Pack: "osv"},
			Category: policy.FindingVulnerableDependency, Severity: policy.FindingSeverityHigh, Confidence: policy.FindingConfidenceHigh,
			Baseline: policy.FindingBaselineNew, Project: secfinding.Project{RootHash: hash},
			Location: secfinding.Location{RelPath: "package-lock.json"}, EvidenceRedacted: "npm ejs@2.7.4",
			Message: "Known vulnerability in a npm dependency (" + cve + ").", Status: policy.FindingStatusOpen,
		}), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	var asked []string
	trial := dashapi.UpgradeTrial{
		ID: "T1", FindingID: ids[0], State: "done", ProjectRoot: root,
		Finding: secupgrade.Finding{Ecosystem: "npm", Name: "ejs", Version: "2.7.4", Suggested: "3.1.10"},
		Verdict: secupgrade.Verdict{Code: secupgrade.ResultSame},
	}
	s.opts.UpgradeTrials = fakeUpgradeResults{fakeUpgradeTrials{trials: map[string]dashapi.UpgradeTrial{"T1": trial}}, &asked}

	state := func() securityUpgradeResultJS {
		t.Helper()
		w := httptest.NewRecorder()
		s.handleSecurityUpgradeResult(w, httptest.NewRequest(http.MethodGet, "/api/security/upgrade/result?id=T1", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("state: %d %s", w.Code, w.Body)
		}
		var out securityUpgradeResultJS
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	got := state()
	if got.ConfirmToken == "" || got.ProjectRootHash != hash || got.FindingStatus != "open" || got.PackageOpen != 2 ||
		got.PackageWords != "2 open findings for ejs remain in this project." || !got.CanApply || got.CanFix {
		t.Fatalf("state before: %+v", got)
	}

	post := func(h http.HandlerFunc, path string, body map[string]any, confirm bool) *httptest.ResponseRecorder {
		t.Helper()
		b, _ := json.Marshal(body)
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(b))
		r.Header.Set("Content-Type", "application/json")
		if confirm {
			r.Header.Set(remoteConfirmHeader, "tok")
			r.AddCookie(&http.Cookie{Name: remoteConfirmCookie, Value: "tok"})
		}
		w := httptest.NewRecorder()
		h(w, r)
		return w
	}
	if w := post(s.handleSecurityUpgradeResultApply, "/api/security/upgrade/result/apply", map[string]any{"id": "T1"}, false); w.Code == http.StatusOK || len(asked) != 0 {
		t.Fatalf("apply without the confirm token: %d, asked %v", w.Code, asked)
	}
	if w := post(s.handleSecurityUpgradeResultApply, "/api/security/upgrade/result/apply", map[string]any{"id": "T1"}, true); w.Code != http.StatusOK {
		t.Fatalf("apply: %d %s", w.Code, w.Body)
	}
	if w := post(s.handleSecurityUpgradeResultBranch, "/api/security/upgrade/result/branch", map[string]any{"id": "T1", "name": "upgrade/ejs-3.1.10"}, true); w.Code != http.StatusOK {
		t.Fatalf("branch: %d %s", w.Code, w.Body)
	}
	if w := post(s.handleSecurityUpgradeResultForget, "/api/security/upgrade/result/forget", map[string]any{"id": "T1"}, true); w.Code != http.StatusConflict {
		t.Fatalf("a refusal: %d %s, want 409", w.Code, w.Body)
	}
	w := post(s.handleSecurityUpgradeResultPR, "/api/security/upgrade/result/pull-request", map[string]any{"id": "T1", "branch": "upgrade/ejs-3.1.10"}, true)
	if w.Code != http.StatusOK || lm.lastSetupSpec.Label != "upgrade-pr:T1" || !lm.lastSetupSpec.Exclusive {
		t.Fatalf("pull request: %d %s %+v", w.Code, w.Body, lm.lastSetupSpec)
	}
	if strings.Join(asked, "|") != "apply T1|branch T1 upgrade/ejs-3.1.10|forget T1|pr T1 upgrade/ejs-3.1.10" {
		t.Fatalf("asked %v", asked)
	}

	// Scan again: the scan no longer reports either ejs finding.
	for _, id := range ids {
		if _, err := st.CloseSecFindingNotReproduced(ctx, id, time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	got = state()
	if got.FindingWords != "The last scan no longer finds this finding." || got.PackageOpen != 0 ||
		got.PackageWords != "No open finding for ejs remains in this project." {
		t.Fatalf("state after the scan: %+v", got)
	}
}
