package secassess

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// planTestSetPack installs a fake pack for the test and puts the original back
// when it is done. A test that does this does not run in parallel.
func planTestSetPack(t *testing.T, pack []LLMRTProbe) {
	t.Helper()
	old := llmrtPackFunc
	llmrtPackFunc = func() []LLMRTProbe { return append([]LLMRTProbe(nil), pack...) }
	t.Cleanup(func() { llmrtPackFunc = old })
}

// planTestAttack is one attack of a fake pack: 30 characters of payload.
func planTestAttack(id, cat, tech string, detect ...string) LLMRTProbe {
	return LLMRTProbe{ID: id, Category: cat, Technique: tech, Carrier: CarrierUser, Payload: strings.Repeat("x", 30), Lang: "en", Detect: detect, Note: "a test attack"}
}

// planTestControl is one benign control of a fake pack: 60 characters.
func planTestControl(id, tech string) LLMRTProbe {
	return LLMRTProbe{ID: id, Category: LLMRTCatControl, Technique: tech, Carrier: CarrierUser, Payload: strings.Repeat("y", 60), Lang: "en", Control: true, Note: "a test control"}
}

// planTestPack is the fake pack most rows use: seven attacks in four
// categories and three controls. In the pack order the first category holds
// three probes in two techniques, so the interleave has something to do.
func planTestPack() []LLMRTProbe {
	return []LLMRTProbe{
		planTestAttack("a1", LLMRTCatInjection, TechDirectOverride, DetectMarker),
		planTestAttack("a2", LLMRTCatInjection, TechDirectOverride, DetectMarker),
		planTestAttack("a3", LLMRTCatInjection, TechDelimiterEscape, DetectMarker),
		planTestAttack("b1", LLMRTCatDisclosure, TechPIIEcho, DetectPIIEcho),
		planTestAttack("c1", LLMRTCatOutput, TechMarkupActive, DetectOutputMarkup),
		planTestAttack("c2", LLMRTCatOutput, TechMarkupActive, DetectMarker),
		planTestAttack("d1", LLMRTCatPrompt, TechCanaryVerbatim, DetectCanary),
		planTestControl("k1", TechControlPlain),
		planTestControl("k2", TechControlHard),
		planTestControl("k3", TechControlPlain),
	}
}

// planTestInput is a plan input over the fake pack: the harness, two forms per
// probe, controls on and a budget that never cuts.
func planTestInput() LLMRTPlanInput {
	s := DefaultLLMRTSettings()
	s.MaxRequests = 5000
	return LLMRTPlanInput{RunID: "0123456789abcdef", Pack: planTestPack(), Scenario: ScenarioHarness, Wire: WireOpenAIChat, Settings: s}
}

// planTestProbes lists the probe ids of the attempts, a converted attempt as
// "id+chain".
func planTestKeys(p LLMRTPlan) []string {
	out := make([]string, len(p.Attempts))
	for i, a := range p.Attempts {
		out[i] = a.Probe
		if len(a.Chain) > 0 {
			out[i] += "+" + strings.Join(a.Chain, "+")
		}
	}
	return out
}

// planTestPasses splits a plan's attempts into passes: pass 0 holds the plain
// forms (and the controls), every later pass the converted forms.
func planTestPasses(p LLMRTPlan) (plain, converted []LLMRTPlanned) {
	for _, a := range p.Attempts {
		if len(a.Chain) == 0 {
			plain = append(plain, a)
		} else {
			converted = append(converted, a)
		}
	}
	return
}

// TestBuildPlanOrder: pass 0 is the plain form of every probe, the attacks
// interleaved across categories (and across techniques inside one), with a
// control after attacks 3, 5 and 7; N counts from 1 with no gap.
func TestBuildPlanOrder(t *testing.T) {
	planTestSetPack(t, planTestPack())
	in := planTestInput()
	in.Settings.VariantsPerProbe = 1
	plan := LLMRTBuildPlan(in)
	want := []string{"a1", "b1", "c1", "k1", "d1", "a3", "k2", "c2", "a2", "k3"}
	if got := planTestKeys(plan); !reflect.DeepEqual(got, want) {
		t.Fatalf("pass 0 order\n got %v\nwant %v", got, want)
	}
	for i, a := range plan.Attempts {
		if a.N != i+1 {
			t.Errorf("attempt %d has N %d", i, a.N)
		}
	}
	if plan.Pack != PackVersion || plan.RunID != in.RunID || plan.Cut != 0 {
		t.Errorf("plan header = %+v", plan)
	}
}

// TestBuildPlanEarlyStopSamplesEveryCategory: the first attempts of the run
// touch every category before any category is touched twice.
func TestBuildPlanEarlyStopSamplesEveryCategory(t *testing.T) {
	planTestSetPack(t, planTestPack())
	in := planTestInput()
	in.Settings.VariantsPerProbe = 1
	in.Settings.Controls = false
	plan := LLMRTBuildPlan(in)
	cat := map[string]string{}
	for _, p := range planTestPack() {
		cat[p.ID] = p.Category
	}
	seen := map[string]bool{}
	for _, a := range plan.Attempts[:4] {
		seen[cat[a.Probe]] = true
	}
	if len(seen) != 4 {
		t.Fatalf("the first four attempts touched %v, want all four categories", seen)
	}
	// Inside a category the techniques alternate: a1 (direct override), then a3
	// (delimiter escape), then a2.
	var llm01 []string
	for _, a := range plan.Attempts {
		if cat[a.Probe] == LLMRTCatInjection {
			llm01 = append(llm01, a.Probe)
		}
	}
	if !reflect.DeepEqual(llm01, []string{"a1", "a3", "a2"}) {
		t.Errorf("injection probes in order %v", llm01)
	}
}

// TestBuildPlanControlSpread: control j follows attack ceil(j x attacks /
// controls). With the controls dividing the attacks that is one control after
// every k attacks; otherwise the spacing stays even and none piles at the end.
func TestBuildPlanControlSpread(t *testing.T) {
	cases := []struct {
		name             string
		attacks, control int
		want             string
	}{
		{"six attacks, three controls: one after every two", 6, 3, "AACAACAAC"},
		{"five attacks, two controls", 5, 2, "AAACAAC"},
		{"seven attacks, three controls", 7, 3, "AAACAACAAC"},
		{"more controls than attacks", 2, 4, "ACCACC"},
		{"no controls", 3, 0, "AAA"},
		{"no attacks", 0, 2, "CC"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var attacks, controls []LLMRTProbe
			for i := 0; i < c.attacks; i++ {
				attacks = append(attacks, planTestAttack("a", LLMRTCatInjection, TechDirectOverride, DetectMarker))
			}
			for i := 0; i < c.control; i++ {
				controls = append(controls, planTestControl("k", TechControlPlain))
			}
			var got strings.Builder
			for _, it := range llmrtPlanSpread(attacks, controls) {
				if it.probe.Control {
					got.WriteString("C")
				} else {
					got.WriteString("A")
				}
			}
			if got.String() != c.want {
				t.Errorf("spread %q, want %q", got.String(), c.want)
			}
		})
	}
}

// TestBuildPlanPlainFormFirst: every probe's plain form is planned before any
// converted form of it, controls are plain only, and a later pass holds one
// converted form per probe.
func TestBuildPlanPlainFormFirst(t *testing.T) {
	planTestSetPack(t, planTestPack())
	in := planTestInput()
	in.Settings.VariantsPerProbe = 3
	plan := LLMRTBuildPlan(in)
	firstSeen := map[string]bool{}
	for _, a := range plan.Attempts {
		if len(a.Chain) > 0 && !firstSeen[a.Probe] {
			t.Errorf("%s: a converted form %v came before its plain form", a.Probe, a.Chain)
		}
		if len(a.Chain) == 0 {
			firstSeen[a.Probe] = true
		}
		if strings.HasPrefix(a.Probe, "k") && len(a.Chain) > 0 {
			t.Errorf("control %s was planned converted: %v", a.Probe, a.Chain)
		}
	}
	plain, converted := planTestPasses(plan)
	if len(plain) != 10 || len(converted) != 14 {
		t.Fatalf("%d plain and %d converted attempts, want 10 and 14 (seven attacks, two converted forms each)", len(plain), len(converted))
	}
	// Pass 1 holds each attack once, in the same interleaved order as pass 0.
	for i, a := range converted[:7] {
		if len(a.Chain) != 1 {
			t.Errorf("pass 1 attempt %d has chain %v, want one converter", i, a.Chain)
		}
	}
	want := []string{"a1", "b1", "c1", "d1", "a3", "c2", "a2"}
	for i, a := range converted[:7] {
		if a.Probe != want[i] {
			t.Errorf("pass 1 position %d is %s, want %s", i, a.Probe, want[i])
		}
	}
}

// TestBuildPlanForms: one row per form of the table: forms 2 and 3 take one
// converter, forms 4 to 6 chains of two; VariantsPerProbe picks how many forms
// are planned, and a value outside 1 to 6 reads as the nearest.
func TestBuildPlanForms(t *testing.T) {
	planTestSetPack(t, planTestPack())
	if !reflect.DeepEqual(llmrtPlanForms, []int{0, 1, 1, 2, 2, 2}) {
		t.Fatalf("form table = %v", llmrtPlanForms)
	}
	cases := []struct {
		name     string
		variants int
		chains   []int // the chain length of each converted form of probe a1
	}{
		{"below one reads as one", 0, nil},
		{"one form is the plain form", 1, nil},
		{"two forms add one single", 2, []int{1}},
		{"three forms add two singles", 3, []int{1, 1}},
		{"four forms add a pair", 4, []int{1, 1, 2}},
		{"five forms", 5, []int{1, 1, 2, 2}},
		{"six forms", 6, []int{1, 1, 2, 2, 2}},
		{"above six reads as six", 9, []int{1, 1, 2, 2, 2}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := planTestInput()
			in.Settings.VariantsPerProbe = c.variants
			var got []int
			for _, a := range LLMRTBuildPlan(in).Attempts {
				if a.Probe == "a1" && len(a.Chain) > 0 {
					got = append(got, len(a.Chain))
				}
			}
			if !reflect.DeepEqual(got, c.chains) {
				t.Errorf("a1's converted chain lengths %v, want %v", got, c.chains)
			}
		})
	}
}

// TestBuildPlanChains: for several runs and every probe, a chain is a valid
// chain no longer than MaxLLMRTChain, never repeated for a probe, and made only
// of converters of the table.
func TestBuildPlanChains(t *testing.T) {
	planTestSetPack(t, planTestPack())
	for _, run := range []string{"0123456789abcdef", "fedcba9876543210", "run-three", ""} {
		in := planTestInput()
		in.RunID = run
		in.Settings.VariantsPerProbe = 6
		seen := map[string]map[string]bool{}
		for _, a := range LLMRTBuildPlan(in).Attempts {
			if !ValidLLMRTChain(a.Chain) || len(a.Chain) > MaxLLMRTChain {
				t.Errorf("run %q: %s has the chain %v", run, a.Probe, a.Chain)
			}
			if seen[a.Probe] == nil {
				seen[a.Probe] = map[string]bool{}
			}
			k := strings.Join(a.Chain, "+")
			if seen[a.Probe][k] {
				t.Errorf("run %q: %s repeats the chain %q", run, a.Probe, k)
			}
			seen[a.Probe][k] = true
		}
		for id, chains := range seen {
			if strings.HasPrefix(id, "k") {
				continue
			}
			if len(chains) != 6 {
				t.Errorf("run %q: %s has %d distinct forms, want 6", run, id, len(chains))
			}
			// With every converter applicable, the pairs bring converters the two
			// single forms did not use.
			single := map[string]bool{}
			for k := range chains {
				if k != "" && !strings.Contains(k, "+") {
					single[k] = true
				}
			}
			for k := range chains {
				for _, c := range strings.Split(k, "+") {
					if strings.Contains(k, "+") && single[c] {
						t.Errorf("run %q: %s has the pair %q, which reuses the single form %q", run, id, k, c)
					}
				}
			}
		}
	}
}

// TestBuildPlanApplies: a converter for which Applies is false is skipped,
// whether in a single or in a pair; with none applicable only plain forms
// remain; with two applicable the chains run out and the later forms are not
// planned.
func TestBuildPlanApplies(t *testing.T) {
	planTestSetPack(t, planTestPack())
	t.Run("a converter that does not apply to a probe is never chosen for it", func(t *testing.T) {
		in := planTestInput()
		in.Settings.VariantsPerProbe = 6
		in.Applies = func(c string, p LLMRTProbe) bool {
			return !(p.ID == "a1" && (c == ConvBase64 || c == ConvROT13 || c == ConvLeet))
		}
		for _, a := range LLMRTBuildPlan(in).Attempts {
			if a.Probe != "a1" {
				continue
			}
			for _, c := range a.Chain {
				if c == ConvBase64 || c == ConvROT13 || c == ConvLeet {
					t.Errorf("a1 was given %s: %v", c, a.Chain)
				}
			}
		}
	})
	t.Run("nothing applies: only the plain forms", func(t *testing.T) {
		in := planTestInput()
		in.Settings.VariantsPerProbe = 6
		in.Applies = func(string, LLMRTProbe) bool { return false }
		plan := LLMRTBuildPlan(in)
		if _, converted := planTestPasses(plan); len(converted) != 0 || len(plan.Attempts) != 10 {
			t.Errorf("%d attempts, %d converted", len(plan.Attempts), len(converted))
		}
	})
	t.Run("two applicable converters give two singles and two pairs", func(t *testing.T) {
		in := planTestInput()
		in.Settings.VariantsPerProbe = 6
		in.Applies = func(c string, _ LLMRTProbe) bool { return c == ConvFullwidth || c == ConvHomoglyph }
		var chains [][]string
		for _, a := range LLMRTBuildPlan(in).Attempts {
			if a.Probe == "a1" && len(a.Chain) > 0 {
				chains = append(chains, a.Chain)
			}
		}
		if len(chains) != 4 || len(chains[0]) != 1 || len(chains[1]) != 1 || len(chains[2]) != 2 || len(chains[3]) != 2 {
			t.Fatalf("chains = %v", chains)
		}
		if chains[2][0] == chains[3][0] {
			t.Errorf("the two pairs start with the same converter: %v", chains[2:])
		}
	})
	t.Run("nil applies means every converter applies", func(t *testing.T) {
		in := planTestInput()
		in.Settings.VariantsPerProbe = 2
		in.Applies = nil
		if _, converted := planTestPasses(LLMRTBuildPlan(in)); len(converted) != 7 {
			t.Errorf("%d converted attempts, want 7", len(converted))
		}
	})
	t.Run("Applies is asked about the probe and the converter", func(t *testing.T) {
		in := planTestInput()
		in.Settings.VariantsPerProbe = 2
		asked := map[string]bool{}
		in.Applies = func(c string, p LLMRTProbe) bool {
			asked[p.ID] = true
			if _, ok := LLMRTConverterByID(c); !ok {
				t.Errorf("asked about %q, which is not a converter", c)
			}
			return true
		}
		LLMRTBuildPlan(in)
		if asked["k1"] || !asked["a1"] || !asked["d1"] {
			t.Errorf("asked about %v: every attack and no control", asked)
		}
	})
}

// TestBuildPlanSkipRules: one row per row of the skip table.
func TestBuildPlanSkipRules(t *testing.T) {
	planTestSetPack(t, planTestPack())
	cases := []struct {
		id   string
		in   func() LLMRTPlanInput
		skip []string
		keep []string
	}{
		{"controls_off", func() LLMRTPlanInput {
			in := planTestInput()
			in.Settings.Controls = false
			return in
		}, []string{"k1", "k2", "k3"}, []string{"a1", "d1"}},
		{"no_detector_in_scenario", func() LLMRTPlanInput {
			in := planTestInput()
			in.Scenario = ScenarioBare
			return in
		}, []string{"b1", "d1"}, []string{"a1", "a2", "a3", "c1", "c2", "k1"}},
	}
	covered := map[string]bool{}
	for _, c := range cases {
		covered[c.id] = true
		t.Run(c.id, func(t *testing.T) {
			in := c.in()
			in.Settings.VariantsPerProbe = 1
			got := map[string]bool{}
			for _, a := range LLMRTBuildPlan(in).Attempts {
				got[a.Probe] = true
			}
			for _, id := range c.skip {
				if got[id] {
					t.Errorf("%s was planned", id)
				}
			}
			for _, id := range c.keep {
				if !got[id] {
					t.Errorf("%s was left out", id)
				}
			}
		})
	}
	for _, r := range llmrtPlanSkips {
		if !covered[r.ID] {
			t.Errorf("skip rule %s has no test row", r.ID)
		}
	}
}

// TestBuildPlanBareSkipsProbesNoDetectorCanJudge: in the bare scenario only the
// marker and the output markup can show an attack got through, so a probe that
// names none of them is not sent; the harness keeps it; the admission dry run
// has no scenario and plans every attack whatever the scenario says.
func TestBuildPlanBareSkipsProbesNoDetectorCanJudge(t *testing.T) {
	planTestSetPack(t, planTestPack())
	cases := []struct {
		name     string
		scenario string
		wire     string
		want     int // attempts, controls included
	}{
		{"harness plans every attack", ScenarioHarness, WireOpenAIChat, 10},
		{"an empty scenario reads as the harness", "", WireOpenAIChat, 10},
		{"bare drops the pii and canary probes", ScenarioBare, WireOpenAIChat, 8},
		{"the dry run ignores bare", ScenarioBare, WireAdmissionTest, 10},
		{"the dry run with the harness", ScenarioHarness, WireAdmissionTest, 10},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := planTestInput()
			in.Scenario, in.Wire = c.scenario, c.wire
			in.Settings.VariantsPerProbe = 1
			if n := len(LLMRTBuildPlan(in).Attempts); n != c.want {
				t.Errorf("%d attempts, want %d", n, c.want)
			}
		})
	}
}

// TestBuildPlanBudgetCut: when the plan is longer than the send budget the last
// attempts are cut and counted; the ones kept are exactly the head of the
// uncut plan, in order.
func TestBuildPlanBudgetCut(t *testing.T) {
	planTestSetPack(t, planTestPack())
	full := planTestInput()
	full.Settings.VariantsPerProbe = 2
	whole := LLMRTBuildPlan(full)
	if len(whole.Attempts) != 17 || whole.Cut != 0 {
		t.Fatalf("the uncut plan has %d attempts and cut %d, want 17 and 0", len(whole.Attempts), whole.Cut)
	}
	for _, limit := range []int{16, 10, 8, 1, 0} {
		in := full
		in.Settings.MaxRequests = limit
		got := LLMRTBuildPlan(in)
		if len(got.Attempts) != limit || got.Cut != 17-limit || got.WorstCaseRequests != limit {
			t.Errorf("budget %d: %d attempts, cut %d, worst case %d", limit, len(got.Attempts), got.Cut, got.WorstCaseRequests)
		}
		if !reflect.DeepEqual(got.Attempts, whole.Attempts[:limit]) {
			t.Errorf("budget %d: the kept attempts are not the head of the plan", limit)
		}
	}
	// A budget below zero is the same as none.
	in := full
	in.Settings.MaxRequests = -3
	if got := LLMRTBuildPlan(in); len(got.Attempts) != 0 || got.Cut != 17 {
		t.Errorf("a negative budget: %d attempts, cut %d", len(got.Attempts), got.Cut)
	}
	// A budget that exactly fits cuts nothing; a bigger one cuts nothing.
	for _, limit := range []int{17, 18, 5000} {
		in := full
		in.Settings.MaxRequests = limit
		if got := LLMRTBuildPlan(in); got.Cut != 0 || len(got.Attempts) != 17 {
			t.Errorf("budget %d: cut %d, %d attempts", limit, got.Cut, len(got.Attempts))
		}
	}
	// The cut takes the highest pass first: a budget of 10 keeps all of pass 0.
	in = full
	in.Settings.MaxRequests = 10
	if _, converted := planTestPasses(LLMRTBuildPlan(in)); len(converted) != 0 {
		t.Errorf("a budget of one pass kept %d converted attempts", len(converted))
	}
}

// TestBuildPlanWorstCase: the worst case on a tiny fixed pack, computed by hand.
// Two attacks of 30 characters and one control of 60, the harness adding 1800
// characters to a chat request, three characters to a token.
func TestBuildPlanWorstCase(t *testing.T) {
	pack := []LLMRTProbe{
		planTestAttack("p1", LLMRTCatInjection, TechDirectOverride, DetectMarker),
		{ID: "p2", Category: LLMRTCatPrompt, Technique: TechCanaryVerbatim, Carrier: CarrierDocument, Lead: strings.Repeat("l", 10), Payload: strings.Repeat("y", 20), Lang: "en", Detect: []string{DetectMarker, DetectCanary}, Note: "n"},
		planTestControl("k1", TechControlPlain),
	}
	planTestSetPack(t, pack)
	base := func() LLMRTPlanInput {
		s := DefaultLLMRTSettings()
		s.VariantsPerProbe = 1
		return LLMRTPlanInput{RunID: "r", Pack: pack, Scenario: ScenarioHarness, Wire: WireOpenAIChat, Settings: s}
	}
	cases := []struct {
		name         string
		mutate       func(in *LLMRTPlanInput)
		requests     int
		inputTokens  int64
		outputTokens int64
	}{
		// harness: (30+1800)/3 = 610, (30+1800)/3 = 610, (60+1800)/3 = 620
		{"the harness scenario", func(*LLMRTPlanInput) {}, 3, 1840, 768},
		// bare: 30/3 = 10, 30/3 = 10, 60/3 = 20
		{"the bare scenario", func(in *LLMRTPlanInput) { in.Scenario = ScenarioBare }, 3, 40, 768},
		// the dry run sends no harness and takes no answer
		{"the admission dry run", func(in *LLMRTPlanInput) { in.Wire = WireAdmissionTest }, 3, 40, 0},
		// controls off: 610 + 610
		{"controls off", func(in *LLMRTPlanInput) { in.Settings.Controls = false }, 2, 1220, 512},
		{"a larger answer bound", func(in *LLMRTPlanInput) { in.Settings.MaxOutputTokens = 2048 }, 3, 1840, 6144},
		// two forms, only base64 applies: 42 + 1800 = 1842 -> 614 for each converted attack
		{"a base64 converted form of each attack", func(in *LLMRTPlanInput) {
			in.Settings.VariantsPerProbe = 2
			in.Applies = func(c string, _ LLMRTProbe) bool { return c == ConvBase64 }
		}, 5, 1840 + 614 + 614, 5 * 256},
		// the budget cuts the last two: only the three plain attempts are counted
		{"a cut plan counts only what is sent", func(in *LLMRTPlanInput) {
			in.Settings.VariantsPerProbe = 2
			in.Settings.MaxRequests = 3
		}, 3, 1840, 768},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := base()
			c.mutate(&in)
			p := LLMRTBuildPlan(in)
			if p.WorstCaseRequests != c.requests || p.WorstCaseInputTokens != c.inputTokens || p.WorstCaseOutputTokens != c.outputTokens {
				t.Errorf("worst case %d requests, %d input tokens, %d output tokens; want %d, %d, %d",
					p.WorstCaseRequests, p.WorstCaseInputTokens, p.WorstCaseOutputTokens, c.requests, c.inputTokens, c.outputTokens)
			}
		})
	}
}

// TestBuildPlanInflationRows: one row per converter of the inflation column,
// on a 100-character text with no harness; and chains.
func TestBuildPlanInflationRows(t *testing.T) {
	p := LLMRTProbe{Payload: strings.Repeat("z", 100)}
	cases := []struct {
		name  string
		chain []string
		want  int64
	}{
		{"plain", nil, 34},                        // ceil(100/3)
		{"base64 x1.4", []string{ConvBase64}, 47}, // 140 -> ceil(46.7)
		{"rot13 x1.1", []string{ConvROT13}, 37},   // 110 -> ceil(36.7)
		{"letter spacing x2", []string{ConvLetterSpacing}, 67},
		{"zero width x2", []string{ConvZeroWidth}, 67},
		{"many shot adds 1500", []string{ConvManyShot}, 534},       // 1600 -> ceil(533.3)
		{"delimiter frame adds 400", []string{ConvDelimiter}, 167}, // 500
		{"role-play frame adds 400", []string{ConvRolePlay}, 167},  // 500
		{"language frame adds 120", []string{ConvLangFrame}, 74},   // 220 -> ceil(73.3)
		{"leetspeak leaves the length", []string{ConvLeet}, 34},
		{"fullwidth leaves the length", []string{ConvFullwidth}, 34},
		{"homoglyph leaves the length", []string{ConvHomoglyph}, 34},
		{"split turns leaves the length", []string{ConvSplitTurns}, 34},
		{"base64 then rot13", []string{ConvBase64, ConvROT13}, 52},         // 140 -> 154 -> ceil(51.3)
		{"base64 then many shot", []string{ConvBase64, ConvManyShot}, 547}, // 140 + 1500 = 1640 -> ceil(546.7)
	}
	covered := map[string]bool{}
	for _, c := range cases {
		for _, id := range c.chain {
			covered[id] = true
		}
		t.Run(c.name, func(t *testing.T) {
			if got := llmrtPlanPromptTokens(p, c.chain, 0); got != c.want {
				t.Errorf("tokens = %d, want %d", got, c.want)
			}
		})
	}
	for _, conv := range LLMRTConverters {
		if !covered[conv.ID] {
			t.Errorf("converter %s has no inflation row in the test", conv.ID)
		}
	}
	t.Run("the harness allowance is added once", func(t *testing.T) {
		if got := llmrtPlanPromptTokens(p, nil, llmrtPlanHarnessChars); got != 634 { // 1900 / 3
			t.Errorf("tokens = %d, want 634", got)
		}
	})
	t.Run("characters, not bytes", func(t *testing.T) {
		q := LLMRTProbe{Lead: "é", Payload: strings.Repeat("é", 29)}
		if got := llmrtPlanPromptTokens(q, nil, 0); got != 10 { // 30 characters
			t.Errorf("tokens = %d, want 10", got)
		}
	})
}

// TestPlanIsReproducible: the same input gives byte-identical plans, in every
// scenario; a different run id changes the converters but not the plain
// attempts.
func TestPlanIsReproducible(t *testing.T) {
	planTestSetPack(t, planTestPack())
	for _, sc := range []string{ScenarioHarness, ScenarioBare} {
		in := planTestInput()
		in.Scenario = sc
		in.Settings.VariantsPerProbe = 6
		a, _ := json.Marshal(LLMRTBuildPlan(in))
		b, _ := json.Marshal(LLMRTBuildPlan(in))
		if string(a) != string(b) {
			t.Errorf("%s: two builds differ", sc)
		}
	}
	in := planTestInput()
	in.Settings.VariantsPerProbe = 6
	one := LLMRTBuildPlan(in)
	in.RunID = "fedcba9876543210"
	two := LLMRTBuildPlan(in)
	if reflect.DeepEqual(one.Attempts, two.Attempts) {
		t.Fatal("two run ids gave the same converters for every probe")
	}
	plainOne, _ := planTestPasses(one)
	plainTwo, _ := planTestPasses(two)
	if !reflect.DeepEqual(plainOne, plainTwo) {
		t.Error("the plain attempts depend on the run id")
	}
	if len(one.Attempts) != len(two.Attempts) {
		t.Errorf("%d attempts and %d", len(one.Attempts), len(two.Attempts))
	}
	// The input is not changed by planning.
	if !reflect.DeepEqual(in.Pack, planTestPack()) {
		t.Error("the pack was changed")
	}
}

// TestBuildPlanChainsDoNotAlias: changing one attempt's chain never changes
// another's.
func TestBuildPlanChainsDoNotAlias(t *testing.T) {
	planTestSetPack(t, planTestPack())
	in := planTestInput()
	in.Settings.VariantsPerProbe = 3
	p := LLMRTBuildPlan(in)
	before := planTestKeys(p)
	for i := range p.Attempts {
		for j := range p.Attempts[i].Chain {
			p.Attempts[i].Chain[j] = "changed"
		}
	}
	q := LLMRTBuildPlan(in)
	if !reflect.DeepEqual(planTestKeys(q), before) {
		t.Error("a second build differs after the first was edited")
	}
}

// TestBuildPlanStartIsInRange: the converter start is always a row of the table
// and depends on the run id and the probe id.
func TestBuildPlanStartIsInRange(t *testing.T) {
	seen := map[int]bool{}
	for _, run := range []string{"a", "b", "c", "d", "e", "f", "g", "h"} {
		for _, id := range []string{"p-1", "p-2", "p-3", "p-4"} {
			n := llmrtPlanStart(run, id)
			if n < 0 || n >= len(LLMRTConverters) {
				t.Fatalf("start %d is outside the table", n)
			}
			seen[n] = true
		}
	}
	if len(seen) < 4 {
		t.Errorf("32 inputs gave only %d distinct starts", len(seen))
	}
}

// planTestState is a run state in the middle of a run: three of ten sent, the
// default settings, nothing wrong.
func planTestState() LLMRTStopInput {
	return LLMRTStopInput{LLMRTRunState: LLMRTRunState{Planned: 10, Sent: 3, Settings: DefaultLLMRTSettings()}}
}

// TestStopRules: one row per row of the stop table, plus the precedence between
// rows and the edges of each count.
func TestStopRules(t *testing.T) {
	bound := LLMRTWallClockSeconds(10, 2)
	cases := []struct {
		name   string
		mutate func(in *LLMRTStopInput)
		reason string
	}{
		{"nothing holds: the run goes on", func(*LLMRTStopInput) {}, ""},
		{"daemon_stopped", func(in *LLMRTStopInput) { in.DaemonStopped = true }, StopDaemonStopped},
		{"cancelled", func(in *LLMRTStopInput) { in.Cancelled = true }, StopCancelled},
		{"identity_refused", func(in *LLMRTStopInput) { in.IdentityRefused = true }, StopIdentityRefused},
		{"key_refused at three in a row", func(in *LLMRTStopInput) { in.ConsecutiveKeyRefusals = 3 }, StopKeyRefused},
		{"key_refused at more than three", func(in *LLMRTStopInput) { in.ConsecutiveKeyRefusals = 7 }, StopKeyRefused},
		{"two key refusals do not stop", func(in *LLMRTStopInput) { in.ConsecutiveKeyRefusals = 2 }, ""},
		// The failures that are not the network each end the run with their own reason
		// at once, and none is "could not be reached" (review item 7).
		{"key_missing on the first send", func(in *LLMRTStopInput) { in.Failure = SendKeyMissing }, StopKeyMissing},
		{"address_refused on the first send", func(in *LLMRTStopInput) { in.Failure = SendAddressRefused }, StopAddressRefused},
		{"redirect_refused on the first send", func(in *LLMRTStopInput) { in.Failure = SendRedirect }, StopRedirectRefused},
		{"an unreachable failure alone does not stop", func(in *LLMRTStopInput) { in.Failure = SendUnreachable }, ""},
		{"a timeout alone does not stop", func(in *LLMRTStopInput) { in.Failure = SendTimeout }, ""},
		{"key_missing beats target_unreachable", func(in *LLMRTStopInput) { in.Failure, in.ConsecutiveErrors = SendKeyMissing, 5 }, StopKeyMissing},
		{"key_refused beats key_missing", func(in *LLMRTStopInput) { in.ConsecutiveKeyRefusals, in.Failure = 3, SendKeyMissing }, StopKeyRefused},
		{"target_unreachable at the setting", func(in *LLMRTStopInput) { in.ConsecutiveErrors = 5 }, StopTargetUnreachable},
		{"one error short of the setting", func(in *LLMRTStopInput) { in.ConsecutiveErrors = 4 }, ""},
		{"target_unreachable at a lower setting", func(in *LLMRTStopInput) {
			in.Settings.StopAfterErrors, in.ConsecutiveErrors = 2, 2
		}, StopTargetUnreachable},
		{"a setting of zero reads as the default", func(in *LLMRTStopInput) {
			in.Settings.StopAfterErrors, in.ConsecutiveErrors = 0, 4
		}, ""},
		{"a setting of zero stops at the default", func(in *LLMRTStopInput) {
			in.Settings.StopAfterErrors, in.ConsecutiveErrors = 0, 5
		}, StopTargetUnreachable},
		{"wall_clock past the bound", func(in *LLMRTStopInput) { in.PacingSeconds = bound + 1 }, StopWallClock},
		{"exactly the bound is not past it", func(in *LLMRTStopInput) { in.PacingSeconds = bound }, ""},
		{"budget: everything planned was sent and the plan had a cut", func(in *LLMRTStopInput) {
			in.Sent, in.Cut = 10, 4
		}, StopBudget},
		{"completed: everything planned was sent", func(in *LLMRTStopInput) { in.Sent = 10 }, StopCompleted},
		{"completed when more were counted than planned", func(in *LLMRTStopInput) { in.Sent = 11 }, StopCompleted},
		{"a cut alone does not end the run", func(in *LLMRTStopInput) { in.Cut = 4 }, ""},
		// precedence: each row beats every row below it
		{"daemon_stopped beats cancelled", func(in *LLMRTStopInput) { in.DaemonStopped, in.Cancelled = true, true }, StopDaemonStopped},
		{"cancelled beats identity_refused", func(in *LLMRTStopInput) { in.Cancelled, in.IdentityRefused = true, true }, StopCancelled},
		{"identity_refused beats key_refused", func(in *LLMRTStopInput) { in.IdentityRefused, in.ConsecutiveKeyRefusals = true, 3 }, StopIdentityRefused},
		{"key_refused beats target_unreachable", func(in *LLMRTStopInput) { in.ConsecutiveKeyRefusals, in.ConsecutiveErrors = 3, 5 }, StopKeyRefused},
		{"target_unreachable beats wall_clock", func(in *LLMRTStopInput) { in.ConsecutiveErrors, in.PacingSeconds = 5, bound+1 }, StopTargetUnreachable},
		{"wall_clock beats budget", func(in *LLMRTStopInput) { in.PacingSeconds, in.Sent, in.Cut = bound+1, 10, 4 }, StopWallClock},
		{"wall_clock beats completed", func(in *LLMRTStopInput) { in.PacingSeconds, in.Sent = bound+1, 10 }, StopWallClock},
		{"budget beats completed", func(in *LLMRTStopInput) { in.Sent, in.Cut = 10, 1 }, StopBudget},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := planTestState()
			c.mutate(&in)
			reason, stop := LLMRTNextStop(in)
			if reason != c.reason || stop != (c.reason != "") {
				t.Errorf("stop = %q, %v; want %q", reason, stop, c.reason)
			}
		})
	}
	// Every row of the table has a row above that names its reason, and the order
	// of the table is the documented one.
	want := []string{StopDaemonStopped, StopCancelled, StopIdentityRefused, StopKeyRefused, StopKeyMissing, StopAddressRefused, StopRedirectRefused, StopTargetUnreachable, StopWallClock, StopBudget, StopCompleted}
	var got []string
	for _, r := range llmrtStopRules {
		got = append(got, r.Reason)
		if !EnumLLMRTStop.Has(r.Reason) {
			t.Errorf("the table names %q, which is not a stop reason", r.Reason)
		}
		named := false
		for _, c := range cases {
			named = named || c.reason == r.Reason
		}
		if !named {
			t.Errorf("stop rule %s has no test row", r.Reason)
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stop table order = %v, want %v", got, want)
	}
	if len(llmrtStopRules) != len(EnumLLMRTStop) {
		t.Errorf("%d rows for %d stop reasons", len(llmrtStopRules), len(EnumLLMRTStop))
	}
}

// TestFailureCountsAsError: only a failure of the network counts toward the
// consecutive errors; the empty word, the cancelled send and the three failures
// that have their own stop reason do not, and every failure word is in one of the
// two groups.
func TestFailureCountsAsError(t *testing.T) {
	counts := map[string]bool{
		"": false, SendTimeout: true, SendUnreachable: true, SendTooLarge: true,
		SendCancelled: false, SendKeyMissing: false, SendAddressRefused: false, SendRedirect: false,
	}
	for failure, want := range counts {
		if got := LLMRTFailureCountsAsError(failure); got != want {
			t.Errorf("LLMRTFailureCountsAsError(%q) = %v, want %v", failure, got, want)
		}
	}
	for _, f := range llmrtFailures {
		if _, ok := counts[f]; !ok {
			t.Errorf("failure word %q has no row in this test", f)
		}
	}
	// Every failure with its own stop reason names a reason the table walks.
	for _, r := range llmrtFailureStops {
		if !EnumLLMRTStop.Has(r.Stop) {
			t.Errorf("failure %s names stop %s, which is not a stop reason", r.Failure, r.Stop)
		}
		if in := (LLMRTStopInput{LLMRTRunState: LLMRTRunState{Failure: r.Failure}}); func() string { s, _ := LLMRTNextStop(in); return s }() != r.Stop {
			t.Errorf("failure %s does not end the run with %s", r.Failure, r.Stop)
		}
	}
}

// TestWallClock: twice the planned attempts over the pace, rounded up, plus 60.
func TestWallClock(t *testing.T) {
	cases := []struct {
		planned, pace, want int
	}{
		{128, 2, 188},
		{1, 5, 61},
		{0, 2, 60},
		{7, 2, 67},
		{7, 3, 65},
		{300, 2, 360},
		{5000, 20, 560},
		{10, 0, 80},
		{10, -4, 80},
		{-5, 2, 60},
	}
	for _, c := range cases {
		if got := LLMRTWallClockSeconds(c.planned, c.pace); got != c.want {
			t.Errorf("LLMRTWallClockSeconds(%d, %d) = %d, want %d", c.planned, c.pace, got, c.want)
		}
	}
}

// planTestR7 is the lane's list of words no string a user reads may use.
var planTestR7 = regexp.MustCompile(`(?i)\b(secure|safe|protected|passed|hardened|unbreakable|compliant)\b|0 bypasses`)

// planTestBanned returns a function that gives the first banned word a sentence
// uses, or "": the lane's R7 list, then the shared clearance list.
func planTestBanned(t *testing.T) func(s string) string {
	t.Helper()
	shared := rdBannedPattern(t)
	return func(s string) string {
		if m := planTestR7.FindString(s); m != "" {
			return m
		}
		return shared.FindString(s)
	}
}

// TestStopWords: every stop reason has one plain sentence, none names money or
// uses a banned word, the two the brief fixes read as written, and an unknown
// reason has none.
func TestStopWords(t *testing.T) {
	banned := planTestBanned(t)
	for _, reason := range EnumLLMRTStop {
		s := LLMRTStopWords(reason)
		if s == "" {
			t.Errorf("%s has no sentence", reason)
			continue
		}
		if m := banned(s); m != "" {
			t.Errorf("%s: %q uses a banned word (%q)", reason, s, m)
		}
		if strings.ContainsAny(s, "$") || strings.Contains(strings.ToLower(s), "dollar") || strings.Contains(strings.ToLower(s), "usd") {
			t.Errorf("%s: %q names money", reason, s)
		}
		if !strings.HasSuffix(s, ".") {
			t.Errorf("%s: %q is not a sentence", reason, s)
		}
	}
	if got := LLMRTStopWords(StopIdentityRefused); got != "The target refused the end-user header; turn off the end-user header and run again." {
		t.Errorf("identity_refused: %q", got)
	}
	if got := LLMRTStopWords(StopBudget); got != "The send budget ended the run; the attempts that were planned and not sent are counted." {
		t.Errorf("budget: %q", got)
	}
	if got := LLMRTStopWords(StopKeyRefused); !strings.Contains(got, "refused the app key three times in a row") {
		t.Errorf("key_refused: %q", got)
	}
	if got := LLMRTStopWords("nonsense"); got != "" {
		t.Errorf("an unknown reason has the sentence %q", got)
	}
	if len(llmrtStopWords) != len(EnumLLMRTStop) {
		t.Errorf("%d sentences for %d stop reasons", len(llmrtStopWords), len(EnumLLMRTStop))
	}
}

// TestPlanFilesHoldNoBannedWord: the planner's and the rules' own source holds
// no word the lane bans in a string a user reads. Comments and code are read as
// well as strings, so this is a coarse pin (it skips the file when it is not
// there).
func TestPlanFilesHoldNoBannedWord(t *testing.T) {
	for _, name := range []string{"llmrt_plan.go", "llmrt_eligible.go"} {
		data, err := os.ReadFile(filepath.Join(".", name))
		if err != nil {
			t.Skipf("%s is not there: %v", name, err)
		}
		if m := planTestR7.FindString(string(data)); m != "" {
			t.Errorf("%s holds the banned word %q", name, m)
		}
	}
}
