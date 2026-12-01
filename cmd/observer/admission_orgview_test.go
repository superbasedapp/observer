package main

import (
	"net/http"
	"strings"
	"testing"
)

// TestAdmissionDaemonViewOf pins how the status command reads the daemon's
// answer (e2e v1.47.0 I-5): a live body, the organization hiding the policy
// (404 governance_hidden), and every other answer as no daemon.
func TestAdmissionDaemonViewOf(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		want   string
	}{
		{"live", http.StatusOK, `{"available":true,"enabled":true,"mode":"enforce","criteria_count":3,"judge_hosting":"org_relay"}`, admissionDaemonLive},
		{"hidden by the organization", http.StatusNotFound, `{"error":"governance_hidden","family":"node.governance"}`, admissionDaemonHidden},
		{"admission not enabled", http.StatusNotFound, "admission not enabled", admissionDaemonNone},
		{"bad body", http.StatusOK, "{", admissionDaemonNone},
		{"server error", http.StatusInternalServerError, "", admissionDaemonNone},
	} {
		v := admissionDaemonViewOf(tc.status, []byte(tc.body))
		if v.State != tc.want {
			t.Errorf("%s: state %q, want %q", tc.name, v.State, tc.want)
		}
		if tc.want == admissionDaemonLive && (v.Mode != "enforce" || v.CriteriaCount != 3 || v.JudgeHosting != "org_relay") {
			t.Errorf("%s: view %+v lost the live fields", tc.name, v)
		}
	}
}

// TestAdmissionStatusSource is the status command's source table, one case
// per row: the daemon's live view when it answers, a plain "cannot see it"
// when the organization hides it or no daemon runs while an org version is
// installed, and the local config unchanged otherwise.
func TestAdmissionStatusSource(t *testing.T) {
	org := admissionOrgFacts{OrgName: "Acme", OrgVersion: 4, ObsEnabled: true}
	obsOff := admissionOrgFacts{OrgName: "Acme", OrgVersion: 4}
	for _, tc := range []struct {
		name     string
		view     admissionDaemonView
		facts    admissionOrgFacts
		wantLive bool
		want     []string // substrings of the notice, in order; nil: no notice
	}{
		{"daemon live, org policy", admissionDaemonView{State: admissionDaemonLive}, org, true, []string{"the running daemon", "Acme", "v4 included"}},
		{"daemon live, no org policy", admissionDaemonView{State: admissionDaemonLive}, admissionOrgFacts{}, true, []string{"the running daemon: the policy in force"}},
		{"hidden by the organization", admissionDaemonView{State: admissionDaemonHidden}, org, false, []string{"hides its policy here", "cannot show the policy in force", "v4 is installed", "local config only (NOT what is enforced"}},
		{"no daemon, org version installed", admissionDaemonView{State: admissionDaemonNone}, org, false, []string{"v4 is installed", "no running daemon", "local config only"}},
		{"no daemon, no org", admissionDaemonView{State: admissionDaemonNone}, admissionOrgFacts{}, false, nil},
		{"hidden, obs on: the version decides admit()", admissionDaemonView{State: admissionDaemonHidden}, org, false, []string{"v4 is installed on this machine and decides admit() calls here"}},
		{"hidden, obs off: admit() is not served", admissionDaemonView{State: admissionDaemonHidden}, obsOff, false, []string{"v4 is installed on this machine, but admit() is not served here because observability is off"}},
		{"no daemon, obs off: admit() is not served", admissionDaemonView{State: admissionDaemonNone}, obsOff, false, []string{"v4 is installed", "no running daemon", "admit() is not served here because observability is off", "local config only"}},
	} {
		live, notice := admissionStatusSource(tc.view, tc.facts)
		if live != tc.wantLive {
			t.Errorf("%s: live %v, want %v", tc.name, live, tc.wantLive)
		}
		joined := strings.Join(notice, "\n")
		if tc.want == nil && joined != "" {
			t.Errorf("%s: notice %q, want none", tc.name, joined)
		}
		rest := joined
		for _, w := range tc.want {
			i := strings.Index(rest, w)
			if i < 0 {
				t.Errorf("%s: notice %q lacks %q (in order)", tc.name, joined, w)
				break
			}
			rest = rest[i+len(w):]
		}
		if !tc.facts.ObsEnabled && (strings.Contains(joined, "decides admit()") || strings.Contains(joined, "enforces it")) {
			t.Errorf("%s: notice %q claims admit() is decided while observability is off", tc.name, joined)
		}
	}
}

// TestWithOrgJudgeRoute: a managed machine with no judge of its own judges
// through the organization; the config-only view said "no judge" (I-5). With
// local admission off, the org route still applies when the organization's
// version or the running daemon puts admission in force, and otherwise the
// local "admission is off" line is labelled as local config instead of
// contradicting the notice above it (review of I-5). One case per branch.
func TestWithOrgJudgeRoute(t *testing.T) {
	const offSummary = "admission is off on this machine: no check runs here (an app lane call is still priced and budgeted)"
	none := admissionJudgeEffect{
		AdmissionEnabled: true, Judge: judgeKindNone, Hosting: "off",
		Summary:  "no judge: judged criteria fall back to the deterministic checks",
		Warnings: []string{"x"},
	}
	off := admissionJudgeEffect{AdmissionEnabled: false, Judge: judgeKindNone, Hosting: "off", Summary: offSummary, Warnings: []string{}}
	machine := admissionJudgeEffect{AdmissionEnabled: true, Judge: judgeKindMachine, Model: "m"}
	noDaemon := admissionDaemonView{State: admissionDaemonNone}
	hidden := admissionDaemonView{State: admissionDaemonHidden}
	liveOn := admissionDaemonView{State: admissionDaemonLive, Enabled: true, Mode: "enforce"}
	liveOff := admissionDaemonView{State: admissionDaemonLive, Enabled: false, Mode: "observe"}
	for _, tc := range []struct {
		name      string
		e         admissionJudgeEffect
		v         admissionDaemonView
		f         admissionOrgFacts
		wantJudge string
		want      []string // substrings of the summary
		notWant   string   // a substring the summary must not carry ("" skips)
	}{
		{"org route, admission on", none, noDaemon, admissionOrgFacts{JudgeViaOrg: true}, judgeKindOrg, []string{"organization's admission judge"}, ""},
		{"no org route", none, noDaemon, admissionOrgFacts{}, judgeKindNone, []string{"no judge"}, ""},
		// JudgeViaOrg is only ever true when the machine names no judge
		// (govern rule 2 wins otherwise), so the facts decide.
		{"machine judge, org facts decide", machine, noDaemon, admissionOrgFacts{JudgeViaOrg: true}, judgeKindOrg, []string{"organization's admission judge"}, ""},
		{"local off, nothing beyond config", off, noDaemon, admissionOrgFacts{JudgeViaOrg: true}, judgeKindNone, []string{"admission is off on this machine"}, ""},
		{"local off, daemon live but off", off, liveOff, admissionOrgFacts{}, judgeKindNone, []string{"admission is off on this machine"}, ""},
		// The review case: managed, no per-machine config, org v3 installed,
		// Policies hidden. The org judge decides through the relay.
		{"local off, org v3 installed, page hidden, org judge", off, hidden, admissionOrgFacts{OrgVersion: 3, JudgeViaOrg: true, ObsEnabled: true}, judgeKindOrg, []string{"organization's admission judge"}, "no check runs here"},
		{"local off, org v3 installed, no org judge", off, hidden, admissionOrgFacts{OrgName: "Acme", OrgVersion: 3, ObsEnabled: true}, judgeKindNone, []string{"local config has admission off", "Acme", "v3 applies here", "cannot say which judge"}, "no check runs here"},
		// The live case: obs on, admission off locally, page visible, the
		// daemon says mode enforce.
		{"local off, daemon live and enabled, org judge", off, liveOn, admissionOrgFacts{JudgeViaOrg: true, ObsEnabled: true}, judgeKindOrg, []string{"organization's admission judge"}, "no check runs here"},
		{"local off, daemon live and enabled, no org judge", off, liveOn, admissionOrgFacts{ObsEnabled: true}, judgeKindNone, []string{"local config has admission off", "the running daemon's admission policy applies here"}, "no check runs here"},
	} {
		got := withOrgJudgeRoute(tc.e, tc.v, tc.f)
		if got.Judge != tc.wantJudge {
			t.Errorf("%s: judge %q, want %q (%+v)", tc.name, got.Judge, tc.wantJudge, got)
		}
		for _, w := range tc.want {
			if !strings.Contains(got.Summary, w) {
				t.Errorf("%s: summary %q lacks %q", tc.name, got.Summary, w)
			}
		}
		if tc.notWant != "" && strings.Contains(got.Summary, tc.notWant) {
			t.Errorf("%s: summary %q still says %q", tc.name, got.Summary, tc.notWant)
		}
		if tc.wantJudge == judgeKindOrg && (got.Hosting != "org_relay" || len(got.Warnings) != 0) {
			t.Errorf("%s: org route %+v", tc.name, got)
		}
	}
}

// TestAdmissionTestNotice: the dry run says it is local-only when an org
// version decides here (I-5), and says nothing otherwise.
func TestAdmissionTestNotice(t *testing.T) {
	if n := admissionTestNotice(admissionOrgFacts{}); n != nil {
		t.Errorf("no org policy: %q", n)
	}
	n := strings.Join(admissionTestNotice(admissionOrgFacts{OrgName: "Acme", OrgVersion: 2, ObsEnabled: true}), "\n")
	for _, w := range []string{"Acme", "v2", "decides admit() calls", "local config only", "may not be the one enforced"} {
		if !strings.Contains(n, w) {
			t.Errorf("notice %q lacks %q", n, w)
		}
	}
	// Observability off: no obs route is registered, so nothing decides
	// admit() here; the notice must not say the version does.
	n = strings.Join(admissionTestNotice(admissionOrgFacts{OrgName: "Acme", OrgVersion: 2}), "\n")
	for _, w := range []string{"v2 is installed on this machine", "admit() is not served here because observability is off", "local config only"} {
		if !strings.Contains(n, w) {
			t.Errorf("obs off: notice %q lacks %q", n, w)
		}
	}
	if strings.Contains(n, "decides admit()") {
		t.Errorf("obs off: notice %q claims the version decides admit()", n)
	}
}
