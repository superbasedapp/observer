package planechoice

import (
	"strings"
	"testing"
)

// TestGuidanceTableEveryStateHasNextStepAndLink pins decision D8 (apps seam
// 2.9): every unavailable or refused state names why, the next step and a
// deep link (a dashboard route, a Settings anchor or a docs URL), one row
// per state, and the dashboard mirror (web/src/lib/guidance.ts) carries the
// same states and links.
func TestGuidanceTableEveryStateHasNextStepAndLink(t *testing.T) {
	want := map[GuidanceState]string{
		GuidanceAppsNotInBuild:      "https://superbased.app/docs/getting-started/install#edition-installer",
		GuidanceNoAppConfigured:     "/apps",
		GuidanceCodingOff:           "/settings/components",
		GuidanceCodingAppsOnly:      "/settings?section=observability",
		GuidanceNoCodingSessions:    "https://superbased.app/docs/getting-started/quickstart",
		GuidanceAppsOnlyRefused:     "/settings?section=observability",
		GuidanceCapabilityMismatch:  "https://superbased.app/docs/getting-started/install",
		GuidanceKeyNotBound:         "https://superbased.app/docs/sdk/quickstart-machine",
		GuidanceServiceMismatch:     "https://superbased.app/docs/sdk/quickstart-machine",
		GuidanceSignOutJudgedRemove: "/policies",
	}
	rows := GuidanceRows()
	if len(rows) != len(want) {
		t.Fatalf("table has %d rows, want %d", len(rows), len(want))
	}
	seen := map[GuidanceState]bool{}
	for _, g := range rows {
		if seen[g.State] {
			t.Fatalf("state %s listed twice", g.State)
		}
		seen[g.State] = true
		if g.Why == "" || g.Next == "" {
			t.Errorf("%s: a state must say why and the next step", g.State)
		}
		if strings.Contains(strings.ToLower(g.Why), "not available") && g.Next == "" {
			t.Errorf("%s: dead end", g.State)
		}
		if g.Link != want[g.State] {
			t.Errorf("%s: link %q, want %q", g.State, g.Link, want[g.State])
		}
		if !strings.HasPrefix(g.Link, "/") && !strings.HasPrefix(g.Link, "https://") {
			t.Errorf("%s: link %q is neither a route nor a URL", g.State, g.Link)
		}
	}
	g, ok := GuidanceFor(GuidanceAppsNotInBuild)
	if !ok || g.Command != InstallDeveloperUnix || g.CommandWindows != InstallDeveloperWindows {
		t.Fatalf("not-in-build guidance carries no per-OS install command: %+v", g)
	}
	if _, ok := GuidanceFor("nope"); ok {
		t.Fatal("unknown state resolved")
	}
}

// TestKeyNotBoundGuidanceIsTheSignInCommand (finding AE-2): on a machine,
// an unbound key is most often the member's own sign-in key, which any
// member binds with observer sdk sign-in --app; the row names that command
// and still names setup and the organization's page for the other keys.
func TestKeyNotBoundGuidanceIsTheSignInCommand(t *testing.T) {
	g, ok := GuidanceFor(GuidanceKeyNotBound)
	if !ok || g.Command != "observer sdk sign-in --app <service.name>" {
		t.Fatalf("key_not_bound command = %q", g.Command)
	}
	for _, want := range []string{"superbased-sdk setup", "Apps & SDKs", "any member"} {
		if !strings.Contains(g.Next, want) {
			t.Errorf("key_not_bound next lacks %q: %q", want, g.Next)
		}
	}
}

// TestWithOrgPublishedMarksStale pins served_apps' stale rule (apps seam
// 2.12): stale = policy_version < org_published_version.
func TestWithOrgPublishedMarksStale(t *testing.T) {
	got := WithOrgPublished([]ServedApp{{Service: "a", PolicyVersion: 12}, {Service: "b", PolicyVersion: 11}, {Service: "c"}}, 12)
	if got[0].Stale || !got[1].Stale || !got[2].Stale || got[1].OrgPublishedVersion != 12 {
		t.Fatalf("got %+v", got)
	}
	if out := WithOrgPublished([]ServedApp{{Service: "a"}}, 0); out[0].Stale {
		t.Fatal("signed-out machine marked an app stale")
	}
}
