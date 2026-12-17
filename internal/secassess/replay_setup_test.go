package secassess

import (
	"strings"
	"testing"
)

// setupDoc is a finding whose attack needs state a setup step makes: item 1
// exists only after the POST, so a replay in a fresh copy that never made it
// gets a 404 from the attack, which is the app answering, not the weakness gone.
func setupDoc() (*PentestDoc, []ProbeRecord) {
	post := PTRequest{Method: "POST", Path: "/api/items", Body: `{"name":"a"}`}
	get := PTRequest{Method: "GET", Path: "/api/items/1"}
	doc := &PentestDoc{Findings: []PTFinding{{
		ID: "PT-01", Title: "Items readable without a login",
		Indicator:    &PTIndicator{Attack: "p3", Control: "p4", When: &PTMatch{Status: 200, BodyContains: []string{"name"}}},
		Reproduction: []PTRepro{{Step: "Make an item", Request: &post}, {Step: "Read it", Request: &get}},
	}}}
	probes := []ProbeRecord{
		{ID: "p1", Method: "POST", Path: "/api/items", ReqBodyExcerpt: `{"name":"a"}`, Sent: true, Status: 201},
		{ID: "p3", Method: "GET", Path: "/api/items/1", Sent: true, Status: 200},
		{ID: "p4", Method: "GET", Path: "/health", Sent: true, Status: 200},
		// After the attack: not the answer the setup step got.
		{ID: "p5", Method: "POST", Path: "/api/items", ReqBodyExcerpt: `{"name":"a"}`, Sent: true, Status: 500},
	}
	return doc, probes
}

// TestReplaySetupJudged: the plan keeps the status the log records for each
// setup step (the latest one before the attack), and the verdict reads each
// replayed setup answer against it. The attack failing after a setup that did
// not answer as logged is not a result.
func TestReplaySetupJudged(t *testing.T) {
	doc, probes := setupDoc()
	plan, ref := PlanReplay(doc, probes, "PT-01")
	if ref != nil {
		t.Fatalf("plan refused: %+v", ref)
	}
	if len(plan.Setup) != 1 || len(plan.LogSetup) != 1 || plan.LogSetup[0] != 201 {
		t.Fatalf("setup %d steps, logged %v, want one step logged 201 (the record after the attack is not it)", len(plan.Setup), plan.LogSetup)
	}
	ans := func(s int) ReplayAnswer { return ReplayAnswer{Status: s} }
	gone, healthy := ans(404), ans(200)
	cases := []struct {
		name   string
		plan   func(ReplayPlan) ReplayPlan
		setup  []ReplayAnswer
		works  bool
		differ string
	}{
		{"answered as logged", nil, []ReplayAnswer{ans(201)}, true, ""},
		{"same class of status", nil, []ReplayAnswer{ans(200)}, true, ""},
		{"refused", nil, []ReplayAnswer{ans(400)}, false, "Setup step 1 (POST /api/items) was answered 201 in the log and 400 in the replay."},
		{"conflict", nil, []ReplayAnswer{ans(409)}, false, "in the log and 409"},
		{"server error", nil, []ReplayAnswer{ans(500)}, false, "in the log and 500"},
		{"no answer", nil, nil, false, "got no answer in the replay"},
		{"not recorded, refused", func(p ReplayPlan) ReplayPlan { p.LogSetup = []int{0}; return p }, []ReplayAnswer{ans(401)}, false, "the log holds no answer for it to compare with"},
		{"not recorded, answered", func(p ReplayPlan) ReplayPlan { p.LogSetup = []int{0}; return p }, []ReplayAnswer{ans(302)}, true, ""},
		{"no setup step", func(p ReplayPlan) ReplayPlan { p.Setup, p.LogSetup = nil, nil; return p }, nil, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := plan
			if c.plan != nil {
				p = c.plan(p)
			}
			v := p.Judge(c.setup, gone, healthy)
			if v.SetupWorks != c.works {
				t.Fatalf("SetupWorks %v, want %v (differs %q)", v.SetupWorks, c.works, v.Differs)
			}
			if c.works {
				// The attack's own line is expected (it failed in every case); a setup
				// step that answered as logged must not be named.
				for _, d := range v.Differs {
					if strings.HasPrefix(d, "Setup step") {
						t.Errorf("a step that answered as logged is listed: %q", v.Differs)
					}
				}
			}
			if c.differ != "" && !strings.Contains(strings.Join(v.Differs, " "), c.differ) {
				t.Errorf("differs %q does not say %q", v.Differs, c.differ)
			}
			// The attack failing is the same reading either way; only the setup says
			// whether it means anything.
			if v.AttackHeld || !v.AttackAnswered || !v.ControlWorks {
				t.Errorf("the attack or control reading changed: %+v", v)
			}
		})
	}
	// The words of a replay that sent setup steps and did not show them working say
	// so, and never read as a clearance.
	w := replayedWords(404, 200, 1, ReplayVerdict{AttackAnswered: true, ControlWorks: true})
	if !strings.Contains(w, SetupNotShownWords) || strings.Contains(w, "no longer works") {
		t.Errorf("the replay's reading of a failed setup: %q", w)
	}
	if m := rdBannedPattern(t).FindString(SetupNotShownWords); m != "" {
		t.Errorf("SetupNotShownWords uses the banned word %q", m)
	}
}
