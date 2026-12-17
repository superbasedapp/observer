package telemetrygate

import (
	"strings"
	"testing"
)

// TestDecide is one case per table row, plus the cases the release ruling
// names (default on unsigned, never default-on signed in, notice first).
func TestDecide(t *testing.T) {
	base := Facts{Enabled: true, Tier: "baseline", NoticeRecorded: true}
	with := func(mut func(*Facts)) Facts {
		f := base
		mut(&f)
		return f
	}
	tests := []struct {
		name string
		f    Facts
		on   bool
		tier string
		rule Rule
	}{
		{"kill switch wins over a recorded consent", with(func(f *Facts) { f.KillSwitch = true; f.ConsentTier = "baseline" }), false, "off", RuleKillSwitch},
		{"loop disabled", with(func(f *Facts) { f.Enabled = false }), false, "off", RuleLoopDisabled},
		{"tier off", with(func(f *Facts) { f.Tier = "off" }), false, "off", RuleTierOff},
		{"unknown tier reads off", with(func(f *Facts) { f.Tier = "loud" }), false, "off", RuleTierOff},
		{"signed in, default tier, no consent: off", with(func(f *Facts) { f.SignedIn = true }), false, "off", RuleSignedInNoConsent},
		{"signed in, consent for another tier: off", with(func(f *Facts) { f.SignedIn = true; f.ConsentTier = "deep" }), false, "off", RuleSignedInNoConsent},
		{"signed in, consent off recorded, tier edited back: off", with(func(f *Facts) { f.SignedIn = true; f.ConsentTier = "off" }), false, "off", RuleSignedInNoConsent},
		{"signed in with a recorded consent: on", with(func(f *Facts) { f.SignedIn = true; f.ConsentTier = "baseline" }), true, "baseline", RuleOnByConsent},
		{"signed in, legacy usage consent matches baseline", with(func(f *Facts) { f.SignedIn = true; f.ConsentTier = "usage" }), true, "baseline", RuleOnByConsent},
		{"sign-in unreadable, no consent: off", with(func(f *Facts) { f.SignInUnknown = true }), false, "off", RuleSignInUnknown},
		{"sign-in unreadable, notice not recorded: the sign-in row decides", with(func(f *Facts) { f.SignInUnknown = true; f.NoticeRecorded = false }), false, "off", RuleSignInUnknown},
		{"sign-in unreadable with a recorded consent: on", with(func(f *Facts) { f.SignInUnknown = true; f.ConsentTier = "baseline" }), true, "baseline", RuleOnByConsent},
		{"notice not recorded: waits", with(func(f *Facts) { f.NoticeRecorded = false }), false, "off", RuleNoticePending},
		// A recorded consent does not stand for the current notice (v1.49.2
		// review R2-M1): a 1.49.1 consent, signed in or not, at any tier,
		// waits until this version's notice is recorded.
		{"notice not recorded, consent recorded: waits", with(func(f *Facts) { f.NoticeRecorded = false; f.ConsentTier = "baseline" }), false, "off", RuleNoticePending},
		{"signed in, consent recorded, notice not recorded: waits", with(func(f *Facts) { f.SignedIn = true; f.NoticeRecorded = false; f.ConsentTier = "baseline" }), false, "off", RuleNoticePending},
		{"sign-in unreadable, consent recorded, notice not recorded: waits", with(func(f *Facts) { f.SignInUnknown = true; f.NoticeRecorded = false; f.ConsentTier = "baseline" }), false, "off", RuleNoticePending},
		{"deep consent recorded, notice not recorded: waits", with(func(f *Facts) { f.Tier = "deep"; f.ConsentTier = "deep"; f.NoticeRecorded = false }), false, "off", RuleNoticePending},
		{"enrichment consent recorded, notice not recorded: waits", with(func(f *Facts) { f.Tier = "enrichment"; f.ConsentTier = "enrichment"; f.NoticeRecorded = false }), false, "off", RuleNoticePending},
		{"notice pending wins over a server pause of a consent", with(func(f *Facts) {
			f.NoticeRecorded = false
			f.ConsentTier = "baseline"
			f.Server = ServerFacts{Checked: true, Ceiling: "off"}
		}), false, "off", RuleNoticePending},
		{"signed in and notice not recorded: the sign-in row decides", with(func(f *Facts) { f.SignedIn = true; f.NoticeRecorded = false }), false, "off", RuleSignedInNoConsent},
		{"unsigned default with the notice recorded: on", base, true, "baseline", RuleOnByDefault},
		{"unsigned, deep consent recorded: on at deep", with(func(f *Facts) { f.Tier = "deep"; f.ConsentTier = "deep" }), true, "deep", RuleOnByConsent},
		{"deep without a recorded consent: off", with(func(f *Facts) { f.Tier = "deep" }), false, "off", RuleAboveDefault},
		{"enrichment without a recorded consent: off", with(func(f *Facts) { f.Tier = "enrichment" }), false, "off", RuleAboveDefault},
		{"deep with a baseline consent: off", with(func(f *Facts) { f.Tier = "deep"; f.ConsentTier = "baseline" }), false, "off", RuleAboveDefault},
		{"signed in at deep without consent: the sign-in row decides", with(func(f *Facts) { f.Tier = "deep"; f.SignedIn = true }), false, "off", RuleSignedInNoConsent},
		{"error tier is within the default: on", with(func(f *Facts) { f.Tier = "error" }), true, "error", RuleOnByDefault},
		// The server's answers (v1.49.2, node e2e F3): after every local row.
		{"server ceiling off pauses the default", with(func(f *Facts) { f.Server = ServerFacts{Checked: true, Ceiling: "off"} }), false, "off", RulePausedByServer},
		{"server ceiling off pauses a recorded consent", with(func(f *Facts) { f.ConsentTier = "baseline"; f.Server = ServerFacts{Checked: true, Ceiling: "off"} }), false, "off", RulePausedByServer},
		{"unknown server ceiling reads off: paused", with(func(f *Facts) { f.Server = ServerFacts{Checked: true, Ceiling: "loud"} }), false, "off", RulePausedByServer},
		{"server ceiling deep keeps baseline", with(func(f *Facts) { f.Server = ServerFacts{Checked: true, Ceiling: "deep"} }), true, "baseline", RuleOnByDefault},
		{"server ceiling baseline lowers a deep consent", with(func(f *Facts) {
			f.Tier = "deep"
			f.ConsentTier = "deep"
			f.Server = ServerFacts{Checked: true, Ceiling: "baseline"}
		}), true, "baseline", RuleOnByConsent},
		{"server not asked: the local facts decide", with(func(f *Facts) { f.Server = ServerFacts{Ceiling: "off"} }), true, "baseline", RuleOnByDefault},
		{"server stop answer stops", with(func(f *Facts) { f.Server = ServerFacts{Stopped: true} }), false, "off", RuleStoppedByServer},
		{"a local off row wins over the server's answer", with(func(f *Facts) { f.Tier = "off"; f.Server = ServerFacts{Checked: true, Ceiling: "off"} }), false, "off", RuleTierOff},
		{"notice pending wins over the server's answer", with(func(f *Facts) { f.NoticeRecorded = false; f.Server = ServerFacts{Stopped: true} }), false, "off", RuleNoticePending},
		{"kill switch wins over the server's answer", with(func(f *Facts) { f.KillSwitch = true; f.Server = ServerFacts{Checked: true, Ceiling: "deep"} }), false, "off", RuleKillSwitch},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := Decide(tc.f)
			if d.On != tc.on || d.Tier != tc.tier || d.Rule != tc.rule {
				t.Fatalf("Decide(%+v) = %+v, want on=%v tier=%s rule=%s", tc.f, d, tc.on, tc.tier, tc.rule)
			}
			if d.Rule.Text(true) == "" || d.Rule.Text(false) == "" {
				t.Fatalf("rule %s has no text", d.Rule)
			}
		})
	}
}

// TestEveryRuleHasText keeps the table and its words in step, for a reader
// with a dashboard and one without.
func TestEveryRuleHasText(t *testing.T) {
	for _, r := range rows {
		for _, dashboard := range []bool{true, false} {
			if r.rule.Text(dashboard) == "" {
				t.Errorf("rule %s has no text (dashboard %v)", r.rule, dashboard)
			}
		}
	}
}

// TestRuleTextFollowsTheDashboard pins the build- and mode-aware words
// (headless plan phase 1): for a reader a dashboard serves, a rule names the
// dashboard's place beside its CLI step, as before; for one no dashboard
// serves (a build without it, a daemon started with --no-dashboard) it
// names the CLI step alone and nothing else changes.
func TestRuleTextFollowsTheDashboard(t *testing.T) {
	dashboardPlace := []string{"dashboard", "Settings, Account"}
	tests := []struct {
		rule Rule
		// place is the dashboard's place the text names when a dashboard
		// serves the reader ("" when the rule names none).
		place string
		// cli is the step both forms name.
		cli string
	}{
		{RuleKillSwitch, "", "OBSERVER_TELEMETRY"},
		{RuleLoopDisabled, "", "[telemetry] enabled = false"},
		{RuleTierOff, "", "consent tier is off"},
		{RuleAboveDefault, "the switch in Settings, Account", "observer telemetry consent deep or enrichment"},
		{RuleSignedInNoConsent, "the switch in Settings, Account", "observer telemetry consent baseline"},
		{RuleSignInUnknown, "the switch in Settings, Account", "observer telemetry consent baseline"},
		{RuleNoticePending, "open the dashboard", "run observer telemetry consent with the tier you want; observer telemetry consent off turns it off"},
		{RuleStoppedByServer, "", "change the consent or the config"},
		{RulePausedByServer, "", "resumes on its own"},
		{RuleOnByConsent, "", "you turned it on"},
		{RuleOnByDefault, "", "observer telemetry consent off"},
	}
	if len(tests) != len(rows) {
		t.Fatalf("%d cases for %d rules: add the new rule here", len(tests), len(rows))
	}
	for _, tc := range tests {
		t.Run(string(tc.rule), func(t *testing.T) {
			with, without := tc.rule.Text(true), tc.rule.Text(false)
			for _, text := range []string{with, without} {
				if !strings.Contains(text, tc.cli) {
					t.Errorf("text does not name %q: %q", tc.cli, text)
				}
			}
			for _, p := range dashboardPlace {
				if strings.Contains(without, p) {
					t.Errorf("text for a reader without a dashboard names %q: %q", p, without)
				}
			}
			if tc.place == "" {
				if with != without {
					t.Errorf("a rule that names no dashboard place changed: %q, %q", with, without)
				}
				return
			}
			if !strings.Contains(with, tc.place) {
				t.Errorf("text for a reader with a dashboard lost %q: %q", tc.place, with)
			}
		})
	}
	// The notice row keeps its words byte for byte where a dashboard serves.
	const notice = "waiting: nothing is collected or sent until this version's notice has been shown to you, even if you turned telemetry on before (start the daemon in a terminal, open the dashboard, or run observer telemetry consent with the tier you want; observer telemetry consent off turns it off)"
	if got := RuleNoticePending.Text(true); got != notice {
		t.Errorf("notice row with a dashboard = %q, want %q", got, notice)
	}
	const noticeCLI = "waiting: nothing is collected or sent until this version's notice has been shown to you, even if you turned telemetry on before (start the daemon in a terminal, or run observer telemetry consent with the tier you want; observer telemetry consent off turns it off)"
	if got := RuleNoticePending.Text(false); got != noticeCLI {
		t.Errorf("notice row without a dashboard = %q, want %q", got, noticeCLI)
	}
}

// TestNeedsSignIn: the credential store is read only when the sign-in row
// can still decide.
func TestNeedsSignIn(t *testing.T) {
	tests := []struct {
		name string
		f    Facts
		want bool
	}{
		{"kill switch", Facts{KillSwitch: true, Enabled: true, Tier: "baseline"}, false},
		{"disabled", Facts{Tier: "baseline"}, false},
		{"tier off", Facts{Enabled: true, Tier: "off"}, false},
		{"consented", Facts{Enabled: true, Tier: "baseline", ConsentTier: "baseline"}, false},
		{"default", Facts{Enabled: true, Tier: "baseline"}, true},
	}
	for _, tc := range tests {
		if got := NeedsSignIn(tc.f); got != tc.want {
			t.Errorf("%s: NeedsSignIn = %v, want %v", tc.name, got, tc.want)
		}
	}
	// NeedsSignIn must agree with the table: when it says no, flipping
	// SignedIn never changes the decision.
	for _, f := range []Facts{
		{KillSwitch: true, Enabled: true, Tier: "baseline"},
		{Tier: "baseline"},
		{Enabled: true, Tier: "off"},
		{Enabled: true, Tier: "baseline", ConsentTier: "baseline", NoticeRecorded: true},
	} {
		a, b := f, f
		a.SignedIn, b.SignedIn = false, true
		if !NeedsSignIn(f) && Decide(a) != Decide(b) {
			t.Errorf("%+v: NeedsSignIn=false but SignedIn changes the decision (%+v vs %+v)", f, Decide(a), Decide(b))
		}
	}
}

// TestClamp: the server ceiling is intersected with the local tier, never
// adopted (TEL-4). One row per shape.
func TestClamp(t *testing.T) {
	tests := []struct{ local, ceiling, want string }{
		{"baseline", "deep", "baseline"}, // ceiling above: unchanged
		{"usage", "deep", "baseline"},    // legacy usage reads baseline
		{"deep", "deep", "deep"},         // equal
		{"enrichment", "enrichment", "enrichment"},
		{"enrichment", "deep", "baseline"}, // the TEL-4 case: never deep
		{"deep", "enrichment", "baseline"}, // nor the other way
		{"deep", "baseline", "baseline"},   // clamped
		{"deep", "usage", "baseline"},      // clamped, legacy ceiling
		{"enrichment", "baseline", "baseline"},
		{"deep", "error", "error"},     // two steps
		{"error", "baseline", "error"}, // never raised
		{"error", "deep", "error"},
		{"deep", "off", "off"},     // server forbids everything
		{"deep", "", "off"},        // empty ceiling fails closed
		{"deep", "garbage", "off"}, // unknown ceiling fails closed
		{"off", "deep", "off"},     // off stays off
		{"garbage", "deep", "off"}, // unknown local reads off
	}
	for _, tc := range tests {
		if got := Clamp(tc.local, tc.ceiling); got != tc.want {
			t.Errorf("Clamp(%q, %q) = %q, want %q", tc.local, tc.ceiling, got, tc.want)
		}
	}
}

// TestAdmits: deep and enrichment are separate branches above baseline.
func TestAdmits(t *testing.T) {
	tests := []struct {
		have, want string
		ok         bool
	}{
		{"deep", "baseline", true},
		{"enrichment", "baseline", true},
		{"deep", "enrichment", false},
		{"enrichment", "deep", false},
		{"baseline", "deep", false},
		{"usage", "baseline", true},
		{"baseline", "error", true},
		{"error", "baseline", false},
		{"off", "off", true},
		{"garbage", "baseline", false},
	}
	for _, tc := range tests {
		if got := Admits(tc.have, tc.want); got != tc.ok {
			t.Errorf("Admits(%q, %q) = %v, want %v", tc.have, tc.want, got, tc.ok)
		}
	}
	for tier, want := range map[string]bool{"deep": true, "enrichment": true, "baseline": false, "usage": false, "error": false, "off": false} {
		if AboveDefault(tier) != want {
			t.Errorf("AboveDefault(%q) = %v", tier, !want)
		}
	}
}

// TestDecideLimited: Limited is set exactly when the server's ceiling lowers
// the tier of an On decision.
func TestDecideLimited(t *testing.T) {
	base := Facts{Enabled: true, Tier: "deep", ConsentTier: "deep", NoticeRecorded: true}
	for _, tc := range []struct {
		name    string
		server  ServerFacts
		tier    string
		limited bool
	}{
		{"not asked", ServerFacts{}, "deep", false},
		{"ceiling deep", ServerFacts{Checked: true, Ceiling: "deep"}, "deep", false},
		{"ceiling baseline", ServerFacts{Checked: true, Ceiling: "baseline"}, "baseline", true},
		{"ceiling error", ServerFacts{Checked: true, Ceiling: "error"}, "error", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := base
			f.Server = tc.server
			d := Decide(f)
			if !d.On || d.Tier != tc.tier || d.Limited != tc.limited {
				t.Fatalf("Decide = %+v, want on tier=%s limited=%v", d, tc.tier, tc.limited)
			}
		})
	}
}
