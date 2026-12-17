//go:build !sbo_omit_terminals

package main

import (
	"context"
	"reflect"
	"testing"
)

// TestConsentCallerVia pins the judgement of this CLI process with the
// terminals component: an ancestor that is a live agent session's process,
// or an agent session marker in an ancestor's environment, makes the run an
// agent's; neither leaves it a person's.
func TestConsentCallerVia(t *testing.T) {
	chain := func(int) []int { return []int{200, 300} }
	cases := []struct {
		name    string
		live    map[int]string
		marker  string
		agent   bool
		session string
		rule    string
	}{
		{name: "ancestor is a live agent session", live: map[int]string{300: "sess-anc"}, agent: true, session: "sess-anc", rule: "I1-agent-ancestor"},
		{name: "ancestor carries the session marker", marker: "sess-env", agent: true, session: "sess-env", rule: "I2-agent-env-marker"},
		{name: "a person's terminal", rule: "I5-cli"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := launchInitiator{
				ancestors: chain,
				liveSession: func(_ context.Context, pid int) (string, bool) {
					s, ok := tc.live[pid]
					return s, ok
				},
				envMarker: func([]int) (string, bool) { return tc.marker, tc.marker != "" },
			}
			got := consentCallerVia(context.Background(), l, 100)
			if got.agent != tc.agent || got.session != tc.session || got.rule != tc.rule {
				t.Fatalf("got %+v, want agent=%v session=%q rule=%q", got, tc.agent, tc.session, tc.rule)
			}
		})
	}
}

// TestAncestryConsentCallerReadsOwnMarker: this process's own marker
// decides with no database opened.
func TestAncestryConsentCallerReadsOwnMarker(t *testing.T) {
	t.Setenv("CLAUDE_CODE_SESSION_ID", "sess-own")
	got := ancestryConsentCaller(context.Background(), "/nonexistent/config.toml")
	if !got.agent || got.session != "sess-own" {
		t.Fatalf("got %+v", got)
	}
}

// TestProductionConsentCallerIsTheAncestryOne: the terminals build judges
// with the ancestry reader, not the environment alone (TestMain stubs the
// variable after recording what init set).
func TestProductionConsentCallerIsTheAncestryOne(t *testing.T) {
	if consentCallerAtInit == nil || reflect.ValueOf(consentCallerAtInit).Pointer() != reflect.ValueOf(ancestryConsentCaller).Pointer() {
		t.Fatal("the terminals build does not judge consent verbs with the ancestry reader")
	}
}
