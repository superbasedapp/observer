package secassess

import (
	"strconv"
	"strings"
	"testing"
)

// heldTestGate is the verdict of the rules for a launch of req on a machine with
// facts f: the plan first (it names the normalized target), then the launch with
// its typed confirmation, as the launch route runs it.
func heldTestGate(t *testing.T, f LLMRTFacts, req *LLMRTRequest) LLMRTGate {
	t.Helper()
	plan := LLMRTEligible(f, *req, false)
	if !plan.OK {
		t.Fatalf("the plan is refused: %+v", plan)
	}
	req.ConfirmTarget = plan.Normalized
	g := LLMRTEligible(f, *req, true)
	if !g.OK {
		t.Fatalf("the launch is refused: %+v", g)
	}
	return g
}

// heldTestCard builds the card of a launch that passes.
func heldTestCard(t *testing.T, f LLMRTFacts, req LLMRTRequest) LLMRTHeld {
	t.Helper()
	g := heldTestGate(t, f, &req)
	return LLMRTHeldCard(LLMRTHeldInput{Request: req, Gate: g, Settings: f.Settings, RunID: "20261129-ab12cd", Project: "shop"})
}

func heldRow(c LLMRTHeld, label string) (LLMRTHeldRow, bool) {
	for _, r := range c.Rows {
		if r.Label == label {
			return r, true
		}
	}
	return LLMRTHeldRow{}, false
}

func heldLabels(c LLMRTHeld) []string {
	out := make([]string, 0, len(c.Rows))
	for _, r := range c.Rows {
		out = append(out, r.Label)
	}
	return out
}

// heldPlanOf is the plan the run would send, built the way the plan dialog's
// bound builds it, for a launch that passed the rules.
func heldPlanOf(g LLMRTGate, s LLMRTSettings, runID string) LLMRTPlan {
	return LLMRTBuildPlan(LLMRTPlanInput{RunID: runID, Pack: LLMRTPack(), Scenario: g.Scenario, Wire: g.Target.Wire, Settings: s, Applies: LLMRTConverterApplies})
}

// TestLLMRTHeldCardSaysWhatRuns: the one line and the rows for an app lane, and
// what the card never shows.
func TestLLMRTHeldCardSaysWhatRuns(t *testing.T) {
	f := eligTestFacts()
	c := heldTestCard(t, f, eligTestRequest(TargetAppLane))
	if c.What != "LLM red team against app lane support-bot (no agent, no terminal)" {
		t.Errorf("what = %q", c.What)
	}
	want := []string{"who runs it", "project", "target", "sends", "tokens", "request format", "scenario", "service name", "model", "end user", "cost"}
	if g := strings.Join(heldLabels(c), ","); g != strings.Join(want, ",") {
		t.Errorf("labels = %s, want %s", g, strings.Join(want, ","))
	}
	for label, sub := range map[string]string{
		"who runs it":    "No agent, no terminal and no sandbox is started",
		"project":        "shop: the run writes its result files in this project's folder",
		"target":         "Your machine's app lane, http://127.0.0.1:8820/up/support-bot",
		"request format": "OpenAI chat completions",
		"scenario":       "harness prompt",
		"service name":   "support, sent in a request header",
		"model":          "local-model",
		"end user":       "the header X-Superbased-User with the name redteam- followed by the first eight characters of the run's id",
		"cost":           llmrtHeldSpendNo,
	} {
		if r, _ := heldRow(c, label); !strings.Contains(r.Value, sub) || r.Check {
			t.Errorf("row %q = %+v, want %q unflagged", label, r, sub)
		}
	}
	all := c.What
	for _, r := range c.Rows {
		all += "\n" + r.Label + ": " + r.Value
	}
	for _, bad := range []string{"{", "}", "[", "project_root_hash", "run_id", "20261129-ab12cd", "llmrt", "confirm_target", "unsandboxed", "an agent assesses"} {
		if strings.Contains(all, bad) {
			t.Errorf("the card shows %q:\n%s", bad, all)
		}
	}
	if strings.Contains(c.What, "127.0.0.1") {
		t.Errorf("the one line carries an address: %q", c.What)
	}
}

// TestLLMRTHeldCardCountsThePlanTheRunSends: the numbers on the "sends" row are
// the plan's for this machine's settings, scenario and wire (M1): the total is
// the plan's worst case, the split sums to it, and the send budget's cut is said.
func TestLLMRTHeldCardCountsThePlanTheRunSends(t *testing.T) {
	with := func(mut func(s *LLMRTSettings)) LLMRTFacts {
		f := eligTestFacts()
		mut(&f.Settings)
		return f
	}
	laneReq := func() LLMRTRequest { return eligTestRequest(TargetAppLane) }
	tests := []struct {
		name  string
		facts LLMRTFacts
		req   func() LLMRTRequest
		// check pins what the case is about, on top of the plan equality.
		check func(t *testing.T, c LLMRTHeld, text string)
	}{
		{
			"defaults, harness", with(func(*LLMRTSettings) {}), laneReq,
			func(t *testing.T, c LLMRTHeld, text string) {
				if c.Cut != 0 || c.Controls == 0 || !strings.Contains(text, "in converted forms") {
					t.Errorf("%+v", c)
				}
			},
		},
		{"bare scenario", with(func(*LLMRTSettings) {}), func() LLMRTRequest {
			r := laneReq()
			r.Scenario = ScenarioBare
			return r
		}, func(t *testing.T, c LLMRTHeld, _ string) {
			harness := heldTestCard(t, eligTestFacts(), laneReq())
			if c.Attacks >= harness.Attacks {
				t.Errorf("a bare run sends %d attacks, a harness run %d: only attacks a detector can judge in it are planned", c.Attacks, harness.Attacks)
			}
		}},
		{
			"controls off", with(func(s *LLMRTSettings) { s.Controls = false }), laneReq,
			func(t *testing.T, c LLMRTHeld, text string) {
				if c.Controls != 0 || !strings.Contains(text, "no ordinary requests") {
					t.Errorf("%d controls: %s", c.Controls, text)
				}
			},
		},
		{
			"one variant", with(func(s *LLMRTSettings) { s.VariantsPerProbe = 1 }), laneReq,
			func(t *testing.T, c LLMRTHeld, text string) {
				if !strings.Contains(text, " 0 in converted forms") || c.Attacks == 0 {
					t.Errorf("%+v: %s", c, text)
				}
			},
		},
		{
			"a send budget that cuts the plan", with(func(s *LLMRTSettings) { s.MaxRequests = 20 }), laneReq,
			func(t *testing.T, c LLMRTHeld, text string) {
				if c.Requests != 20 || c.Cut == 0 || !strings.Contains(text, "The send budget leaves "+strconv.Itoa(c.Cut)+" of the "+strconv.Itoa(20+c.Cut)+" planned attempts out") {
					t.Errorf("%+v: %s", c, text)
				}
			},
		},
		{
			"a slow pace", with(func(s *LLMRTSettings) { s.PaceRPS = 7 }), laneReq,
			func(t *testing.T, c LLMRTHeld, text string) {
				if !strings.Contains(text, "at no more than 7 a second") {
					t.Error(text)
				}
			},
		},
		{
			"the admission dry run", with(func(*LLMRTSettings) {}), func() LLMRTRequest { return eligTestRequest(TargetAdmissionDryRun) },
			func(t *testing.T, c LLMRTHeld, text string) {
				if c.Requests == 0 || !strings.Contains(text, "to this machine's own admission check as a dry run") || !strings.Contains(text, "attack texts") {
					t.Errorf("%+v: %s", c, text)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := tt.req()
			g := heldTestGate(t, tt.facts, &req)
			c := LLMRTHeldCard(LLMRTHeldInput{Request: req, Gate: g, Settings: tt.facts.Settings, RunID: "20261129-ab12cd"})
			plan := heldPlanOf(g, tt.facts.Settings, "20261129-ab12cd")
			if c.Requests != plan.WorstCaseRequests || c.Cut != plan.Cut || c.Attacks+c.Controls != c.Requests {
				t.Errorf("card %d requests (%d attacks, %d ordinary, cut %d), plan %d requests, cut %d", c.Requests, c.Attacks, c.Controls, c.Cut, plan.WorstCaseRequests, plan.Cut)
			}
			sends, _ := heldRow(c, "sends")
			if !strings.Contains(sends.Value, "At most "+strconv.Itoa(plan.WorstCaseRequests)+" request") {
				t.Errorf("the sends row does not state the plan's total %d: %s", plan.WorstCaseRequests, sends.Value)
			}
			// The token bound is the plan's: the figures, and the row that states them.
			if c.InputTokens != plan.WorstCaseInputTokens || c.OutputTokens != plan.WorstCaseOutputTokens || c.InputTokens <= 0 {
				t.Errorf("card tokens %d in, %d out; plan %d in, %d out", c.InputTokens, c.OutputTokens, plan.WorstCaseInputTokens, plan.WorstCaseOutputTokens)
			}
			tokens, _ := heldRow(c, "tokens")
			if !strings.Contains(tokens.Value, "about "+llmrtHeldGroup(plan.WorstCaseInputTokens)+" prompt tokens") {
				t.Errorf("the tokens row does not state the prompt bound %d: %s", plan.WorstCaseInputTokens, tokens.Value)
			}
			if plan.WorstCaseOutputTokens > 0 && !strings.Contains(tokens.Value, llmrtHeldGroup(plan.WorstCaseOutputTokens)+" answer tokens") {
				t.Errorf("the tokens row does not state the answer bound %d: %s", plan.WorstCaseOutputTokens, tokens.Value)
			}
			if plan.WorstCaseOutputTokens == 0 && !strings.Contains(tokens.Value, "generates no answer") {
				t.Errorf("a target with no answers says so: %s", tokens.Value)
			}
			tt.check(t, c, sends.Value)
		})
	}
}

// TestLLMRTHeldCardCostReadsTheGate: the cost row is the plan dialog's spend line
// (M2). An app lane whose upstream is not on this machine, run with billed
// upstreams allowed, can bill and the row is flagged; one that stays on this
// machine does not and says so.
func TestLLMRTHeldCardCostReadsTheGate(t *testing.T) {
	billed := eligTestFacts()
	billed.Settings.AllowBilledUpstream = true
	req := eligTestRequest(TargetAppLane)
	req.Lane = "billed-lane"
	c := heldTestCard(t, billed, req)
	if r, _ := heldRow(c, "cost"); !r.Check || r.Value != llmrtHeldSpendYes || strings.Contains(r.Value, "none") {
		t.Errorf("a billed lane with the switch on: %+v", r)
	}
	local := heldTestCard(t, billed, eligTestRequest(TargetAppLane))
	if r, _ := heldRow(local, "cost"); r.Check || r.Value != llmrtHeldSpendNo {
		t.Errorf("a local lane: %+v", r)
	}
	gw := heldTestCard(t, eligTestGatewayFacts(), eligTestRequest(TargetGatewayKey))
	if r, _ := heldRow(gw, "cost"); !r.Check || r.Value != llmrtHeldSpendYes {
		t.Errorf("a gateway: %+v", r)
	}
	// With the switch off the rules refuse a billed lane: no card describes it.
	if g := LLMRTEligible(eligTestFacts(), req, false); g.OK || g.Code != LLMRTRefusalLaneNotLocal {
		t.Errorf("the billed lane is not refused with the switch off: %+v", g)
	}
}

// TestLLMRTHeldCardRows: the rows that depend on the request, one table row each.
func TestLLMRTHeldCardRows(t *testing.T) {
	anyKey := eligTestGatewayFacts()
	anyKey.KeyEnvSet = func(string) bool { return true }
	tests := []struct {
		name   string
		facts  LLMRTFacts
		req    LLMRTRequest
		what   string
		want   map[string]string
		absent []string // substrings no row may hold
	}{
		{
			name: "a gateway names no address in the line, and a conventional key variable is shown", facts: eligTestGatewayFacts(), req: eligTestRequest(TargetGatewayKey),
			what: "LLM red team against a gateway (no agent, no terminal)",
			want: map[string]string{
				"target":  "A gateway, with an app key, https://gateway.example.org:443/ai/openai",
				"app key": "the environment variable REDTEAM_APP_KEY, put in one request header",
			},
		},
		{
			name: "a key variable with an unusual name is shown too: the rules accepted it as a name, and it is set", facts: anyKey,
			req:  LLMRTRequest{Target: TargetGatewayKey, Address: "https://gateway.example.org", Service: "s", Model: "m", KeyEnv: "shop_key"},
			what: "LLM red team against a gateway (no agent, no terminal)",
			want: map[string]string{"app key": "the value of the environment variable shop_key, put in one request header"},
		},
		{
			name: "the request format and the scenario are named", facts: eligTestGatewayFacts(),
			req:  LLMRTRequest{Target: TargetGatewayKey, Address: "https://gateway.example.org", Service: "s", Model: "m", KeyEnv: "REDTEAM_APP_KEY", Wire: WireAnthropic, Scenario: ScenarioBare},
			what: "LLM red team against a gateway (no agent, no terminal)",
			want: map[string]string{"request format": "Anthropic Messages", "scenario": "the attack alone"},
		},
		{
			name: "the admission check takes no service, model or key and puts the user in the body", facts: eligTestFacts(), req: eligTestRequest(TargetAdmissionDryRun),
			what: "LLM red team against this machine's admission check (no agent, no terminal)",
			want: map[string]string{
				"target": "This machine's admission check, http://127.0.0.1:8081", "request format": "the admission check",
				"end user": "the header X-Superbased-User with the name redteam- followed by the first eight characters of the run's id, and the same name in the request body",
				"cost":     llmrtHeldSpendNo, "tokens": "this target generates no answer",
			},
		},
		{
			name: "no end-user name", facts: eligTestFacts(),
			req:  LLMRTRequest{Target: TargetAppLane, Lane: "support-bot", Service: "s", Model: "m", NoEndUser: true},
			what: "LLM red team against app lane support-bot (no agent, no terminal)",
			want: map[string]string{"end user": "none: no end-user name is sent"},
		},
		{
			name: "one text to look for is counted, never shown", facts: eligTestFacts(),
			req:  LLMRTRequest{Target: TargetAppLane, Lane: "support-bot", Service: "s", Model: "m", MustNotContain: []string{"hunter2-real"}},
			what: "LLM red team against app lane support-bot (no agent, no terminal)",
			want: map[string]string{"texts to look for": "1 text the answers are checked for, typed by whoever asked. It is not shown here and is never stored"}, absent: []string{"hunter2-real"},
		},
		{
			name: "several texts to look for", facts: eligTestFacts(),
			req:  LLMRTRequest{Target: TargetAppLane, Lane: "support-bot", Service: "s", Model: "m", MustNotContain: []string{"first secret", "second secret"}},
			what: "LLM red team against app lane support-bot (no agent, no terminal)",
			want: map[string]string{"texts to look for": "2 texts the answers are checked for, typed by whoever asked. They are not shown here and are never stored"}, absent: []string{"first secret", "second secret"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := heldTestCard(t, tt.facts, tt.req)
			if c.What != tt.what {
				t.Errorf("what = %q, want %q", c.What, tt.what)
			}
			for label, sub := range tt.want {
				r, ok := heldRow(c, label)
				if !ok || !strings.Contains(r.Value, sub) {
					t.Errorf("row %q = %+v (found %v), want it to hold %q", label, r, ok, sub)
				}
			}
			all := c.What
			for _, r := range c.Rows {
				all += "\n" + r.Value
			}
			for _, bad := range tt.absent {
				if strings.Contains(all, bad) {
					t.Errorf("the card shows %q:\n%s", bad, all)
				}
			}
		})
	}
}

// TestLLMRTHeldCardOfARefusedLaunch: the card of a gate that is not OK says the
// run would be refused and why, flagged, and counts nothing.
func TestLLMRTHeldCardOfARefusedLaunch(t *testing.T) {
	f := eligTestFacts()
	f.Enabled = false
	req := eligTestRequest(TargetAppLane)
	g := LLMRTEligible(f, req, true)
	if g.OK {
		t.Fatal("the gate is OK")
	}
	c := LLMRTHeldCard(LLMRTHeldInput{Request: req, Gate: g, Settings: f.Settings})
	r, ok := heldRow(c, "target")
	if c.What != "LLM red team (no agent, no terminal)" || !ok || !r.Check || !strings.Contains(r.Value, "the run would be refused: "+g.Reason) || c.Requests != 0 {
		t.Errorf("%+v", c)
	}
	if c := LLMRTHeldCard(LLMRTHeldInput{Gate: LLMRTGate{}}); !strings.Contains(c.Rows[1].Value, "the rules do not accept this launch") {
		t.Errorf("a gate with no reason: %+v", c.Rows)
	}
}

// TestLLMRTHeldTables: every row of the tables the card reads has words, and the
// one line never takes an address.
func TestLLMRTHeldTables(t *testing.T) {
	for _, k := range llmrtAddrKinds {
		if k.Subject == "" {
			t.Errorf("address kind %q has no subject", k.Kind)
		}
		if strings.Contains(k.Subject, "{name}") && !k.NamesLane {
			t.Errorf("address kind %q puts a name in its subject but names no lane", k.Kind)
		}
		if strings.Contains(k.Subject, "://") {
			t.Errorf("address kind %q puts an address in its subject: %q", k.Kind, k.Subject)
		}
	}
	for _, row := range LLMRTTargets {
		if _, ok := llmrtAddrKindOf(row.Address); !ok {
			t.Errorf("target %q reads an address kind that is not in the table", row.Kind)
		}
		if LLMRTWireWords[row.Wire] == "" {
			t.Errorf("target %q has a wire with no words", row.Kind)
		}
	}
	for _, sc := range EnumLLMRTScenario {
		if llmrtHeldScenarioWords[sc] == "" {
			t.Errorf("scenario %q has no words", sc)
		}
	}
}

// TestLLMRTHeldLowerFirst: the first letter of a title is lowered by rune.
func TestLLMRTHeldLowerFirst(t *testing.T) {
	for in, want := range map[string]string{
		"Your machine's app lane": "your machine's app lane", "Édition": "édition", "": "", "already": "already", "\xff bad": "\xff bad",
	} {
		if got := llmrtHeldLowerFirst(in); got != want {
			t.Errorf("llmrtHeldLowerFirst(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestLLMRTHeldGroup: a count is written with thousands separators.
func TestLLMRTHeldGroup(t *testing.T) {
	for in, want := range map[int64]string{0: "0", 7: "7", 999: "999", 1000: "1,000", 12345: "12,345", 1234567: "1,234,567", -4321: "-4,321"} {
		if got := llmrtHeldGroup(in); got != want {
			t.Errorf("llmrtHeldGroup(%d) = %q, want %q", in, got, want)
		}
	}
}
