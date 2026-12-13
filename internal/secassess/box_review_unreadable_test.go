package secassess

import (
	"strings"
	"testing"
)

// TestBoxSecretListFailureRefusesOnlyTheReview: the sandbox's secret list is read for the
// keys of the model review and for nothing else. When it could not be read, a plan that
// holds the review is refused (never planned with every key read as absent), and a plan
// of tests, the app scan, a repository fetch or the scan steps is planned as usual.
func TestBoxSecretListFailureRefusesOnlyTheReview(t *testing.T) {
	sha := strings.Repeat("a", 40)
	run := BoxRequest{Consent: true, RunConfirm: true, Confirm: "scope-1", TestCommand: "make test", AppStart: "python app.py", AppPort: 5000, DASTAccept: true}
	for _, tc := range []struct {
		name string
		mut  func(f *BoxFacts, r *BoxRequest)
	}{
		{"tests only", func(f *BoxFacts, r *BoxRequest) { r.Steps = []string{"tests"} }},
		{"the app scan only", func(f *BoxFacts, r *BoxRequest) { r.Steps = []string{"dast"} }},
		{"the scan steps", func(f *BoxFacts, r *BoxRequest) { r.Steps = []string{"sast", "sca", "iac"} }},
		{"a repository fetch", func(f *BoxFacts, r *BoxRequest) {
			f.RemoteCloneAllowed, f.RepoHostListed, f.ProjectOnDisk = true, true, false
			r.Steps = []string{"sast"}
			r.RepoURL, r.Commit = "https://github.com/a/b", sha
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f, r := reviewGoodFacts(), run
			f.Rows[0].Setup.ReviewErr = "read the sandbox's secrets: the node answered 500"
			tc.mut(&f, &r)
			if g := BoxEligible(f, r, false); !g.OK {
				t.Fatalf("a plan with no review was refused for the secret list: rule=%q code=%q reason=%q", g.Rule, g.Code, g.Reason)
			}
		})
	}
	t.Run("the model review", func(t *testing.T) {
		f, r := reviewGoodFacts(), reviewReq()
		if g := BoxEligible(f, r, false); !g.OK {
			t.Fatalf("the control plan is refused: %q %q", g.Code, g.Reason)
		}
		f.Rows[0].Setup.ReviewErr = "read the sandbox's secrets: the node answered 500"
		g := BoxEligible(f, r, false)
		if g.OK || g.Rule != "B15" || g.Code != BoxRefusalSetupUnreadable || !strings.Contains(g.Reason, "the node answered 500") {
			t.Fatalf("ok=%v rule=%q code=%q reason=%q, want a B15 box_setup_unreadable refusal with the words", g.OK, g.Rule, g.Code, g.Reason)
		}
		// Never "the key is missing": that would send a person to create one that may be there.
		if strings.Contains(g.Reason, "has no secret named") {
			t.Errorf("an unreadable list reads as a missing key: %q", g.Reason)
		}
	})
}
