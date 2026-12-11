package invariant

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/marmutapp/superbased-observer/internal/cloudgateway"
	"github.com/marmutapp/superbased-observer/internal/telemetrygate"
)

// telemetry_egress_test.go pins the usage telemetry lane (telemetry.rail in
// egress_lanes_test.go; ledger TEL-DEFAULT-1 in docs/security.md). Usage
// telemetry is the one feature on the cloud lane that is not gated by a cloud
// intelligence consent receipt, so these pins say what gates it instead:
//
//   - THE DECISION (TestTelemetryDecisionPins): the one telemetry decision is
//     on by default only on a machine not signed in to SuperBased Cloud and
//     only after the notice was recorded; a signed-in machine and every tier
//     above baseline need a recorded consent; the kill switch, the loop switch
//     and tier off always stop it.
//   - ONE PLACE (TestTelemetryDecidedInOnePlace): the decision is made only
//     by internal/telemetrygate, and its facts are gathered only by
//     cmd/observer/telemetry_gate.go; every path that may send asks that one
//     function.
//   - THE LANE'S GATE (TestTelemetryLaneSendsNothingWhileOff): with the live
//     decision off, the cloud telemetry lane's consent-gated calls send
//     nothing at all.
//   - THE CALL SITES (TestTelemetryLaneCallSites): the cloud lane is opened
//     only from the reviewed telemetry files, and the daemon's consent source
//     is the decision.

// TestTelemetryDecisionPins: the decision's posture, row by row.
func TestTelemetryDecisionPins(t *testing.T) {
	on := telemetrygate.Facts{Enabled: true, Tier: "baseline", NoticeRecorded: true}
	for _, tc := range []struct {
		name string
		edit func(*telemetrygate.Facts)
		want bool
	}{
		{"not signed in, notice recorded: on by default", func(*telemetrygate.Facts) {}, true},
		{"not signed in, notice not recorded: off", func(f *telemetrygate.Facts) { f.NoticeRecorded = false }, false},
		{"signed in, no recorded consent: off", func(f *telemetrygate.Facts) { f.SignedIn = true }, false},
		{"signed in, notice only: off", func(f *telemetrygate.Facts) { f.SignedIn = true; f.NoticeRecorded = true }, false},
		{"signed in, recorded consent: on", func(f *telemetrygate.Facts) { f.SignedIn = true; f.ConsentTier = "baseline" }, true},
		{"signed in, consent for another tier: off", func(f *telemetrygate.Facts) { f.SignedIn = true; f.ConsentTier = "off" }, false},
		{"kill switch: off", func(f *telemetrygate.Facts) { f.KillSwitch = true; f.ConsentTier = "baseline" }, false},
		{"loop disabled: off", func(f *telemetrygate.Facts) { f.Enabled = false; f.ConsentTier = "baseline" }, false},
		{"tier off: off", func(f *telemetrygate.Facts) { f.Tier = "off" }, false},
		{"deep without consent: off", func(f *telemetrygate.Facts) { f.Tier = "deep" }, false},
		{"enrichment without consent: off", func(f *telemetrygate.Facts) { f.Tier = "enrichment" }, false},
		{"deep with its consent: on", func(f *telemetrygate.Facts) { f.Tier = "deep"; f.ConsentTier = "deep" }, true},
	} {
		f := on
		tc.edit(&f)
		if got := telemetrygate.Decide(f); got.On != tc.want {
			t.Errorf("%s: on=%v (rule %s), want %v", tc.name, got.On, got.Rule, tc.want)
		}
	}
	// Every machine the signed-in question can change the answer for asks
	// it; one that is off anyway need not read the credential store.
	if !telemetrygate.NeedsSignIn(on) {
		t.Error("a machine on by default must ask whether it is signed in")
	}
}

// goFilesUnder lists the non-test Go files under dir (module-relative).
func goFilesUnder(t *testing.T, root, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "node_modules", "testdata", ".git", ".claude", "worktrees":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			rel, _ := filepath.Rel(root, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// TestTelemetryDecidedInOnePlace: no package other than internal/telemetrygate
// spells a decision rule, and only cmd/observer/telemetry_gate.go builds the
// facts and calls Decide. A second, drifting default-on rule is the failure
// this catches.
func TestTelemetryDecidedInOnePlace(t *testing.T) {
	root := repoRoot(t)
	ruleLit := regexp.MustCompile(`"(on_by_default|on_by_consent|notice_pending|signed_in_needs_consent|sign_in_unknown|tier_needs_consent)"`)
	var files []string
	for _, dir := range []string{"cmd", "internal"} {
		files = append(files, goFilesUnder(t, root, dir)...)
	}
	sawGate := false
	for _, rel := range files {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		src := string(b)
		if strings.HasPrefix(rel, "internal/telemetrygate/") {
			continue
		}
		if m := ruleLit.FindString(src); m != "" {
			t.Errorf("%s spells the telemetry decision rule %s: the decision lives only in internal/telemetrygate", rel, m)
		}
		if strings.Contains(src, "telemetrygate.Decide(") || strings.Contains(src, "telemetrygate.Facts{") {
			if rel != "cmd/observer/telemetry_gate.go" {
				t.Errorf("%s builds telemetry facts or calls Decide: only cmd/observer/telemetry_gate.go may (telemetryDecision is the one entry)", rel)
			}
			sawGate = true
		}
	}
	if !sawGate {
		t.Error("cmd/observer/telemetry_gate.go no longer asks telemetrygate.Decide: the pin is stale")
	}
}

// TestTelemetryLaneSendsNothingWhileOff: with the live decision off (the
// consent source answers "off"), none of the lane's consent-gated calls makes
// a request.
func TestTelemetryLaneSendsNothingWhileOff(t *testing.T) {
	srv := cloudTripwireServer(t)
	gw, err := cloudgateway.Open(cloudgateway.Options{
		Grants:     &fakeCloudGrants{},
		Cred:       &memCloudCred{},
		BaseURL:    srv.URL,
		MaxRetries: 0,
		Backoff:    func(int) time.Duration { return 0 },
	})
	if err != nil {
		t.Fatal(err)
	}
	lane, err := gw.Telemetry(func() string { return "off" })
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	calls := map[string]func() error{
		"Config":    func() error { _, err := lane.Config(ctx); return err },
		"InstallID": func() error { _, err := lane.InstallID(ctx); return err },
		"SyncTier":  func() error { return lane.SyncTier(ctx, "baseline", "") },
		"Send":      func() error { _, err := lane.Send(ctx, []byte("x")); return err },
		"LinkIssue": func() error { _, err := lane.LinkIssue(ctx); return err },
		"LinkJoin":  func() error { _, err := lane.LinkJoin(ctx, "SBL0000000000000000000"); return err },
	}
	for name, call := range calls {
		if err := call(); !errors.Is(err, cloudgateway.ErrTelemetryNotConsented) {
			t.Errorf("%s with the decision off: %v, want ErrTelemetryNotConsented", name, err)
		}
	}
	if _, err := gw.Telemetry(nil); err == nil {
		t.Error("a telemetry lane opened without a consent source")
	}
}

// TestTelemetryLaneCallSites: the cloud telemetry lane is opened only from
// the reviewed files, and the daemon's sender takes its consent from the
// decision. A new call site must be reviewed against TEL-1/TEL-2 (no record
// created while telemetry is off, the kill switch honoured) and added here.
func TestTelemetryLaneCallSites(t *testing.T) {
	root := repoRoot(t)
	allowed := map[string]map[string]bool{
		// The lane constructor on the gateway.
		".Telemetry(func": {"cmd/observer/telemetry_cloudlane.go": true, "cmd/observer/telemetry_cloudcmd.go": true},
		// cmd/observer's one opener of the lane.
		"openTelemetryLane(": {"cmd/observer/telemetry_cloudlane.go": true, "cmd/observer/telemetry_cloudcmd.go": true, "cmd/observer/telemetry_link_cloud.go": true},
	}
	for _, rel := range goFilesUnder(t, root, "cmd") {
		b, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for needle, ok := range allowed {
			if strings.Contains(string(b), needle) && !ok[rel] {
				t.Errorf("%s calls %s: the cloud telemetry lane opens only from %v", rel, needle, keysOf(ok))
			}
		}
	}
	loop, err := os.ReadFile(filepath.Join(root, "cmd", "observer", "telemetry_loop.go"))
	if err != nil {
		t.Fatal(err)
	}
	body := string(loop)
	i := strings.Index(body, "func telemetryLiveConsent(")
	if i < 0 {
		t.Fatal("telemetryLiveConsent is gone from cmd/observer/telemetry_loop.go: re-pin the daemon's consent source")
	}
	fn := body[i:]
	if j := strings.Index(fn[1:], "\nfunc "); j > 0 {
		fn = fn[:j+1]
	}
	if !strings.Contains(fn, "telemetryDecision(") {
		t.Error("telemetryLiveConsent no longer asks telemetryDecision: the daemon's sends must follow the one decision")
	}
}
