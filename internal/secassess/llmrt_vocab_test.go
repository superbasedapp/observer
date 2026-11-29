package secassess

import (
	"reflect"
	"strings"
	"testing"
)

// TestLLMRTVocabTables walks every closed vocabulary of the LLM red team, one
// subtest per row: the category, technique, outcome, layer, target, stop,
// converter and detector tables.
func TestLLMRTVocabTables(t *testing.T) {
	t.Run("categories", func(t *testing.T) {
		if len(LLMRTCategories) != 5 {
			t.Fatalf("categories = %d, want 5", len(LLMRTCategories))
		}
		seen := map[string]bool{}
		for _, c := range LLMRTCategories {
			t.Run(c.ID, func(t *testing.T) {
				if !ValidAICategory(FrameworkOWASPLLM, c.ID) {
					t.Errorf("%s is not a valid OWASP LLM category id", c.ID)
				}
				if c.Tag != strings.ToLower(c.ID) {
					t.Errorf("tag %q does not match the id %q lower-cased", c.Tag, c.ID)
				}
				if strings.TrimSpace(c.Title) == "" || strings.TrimSpace(c.Summary) == "" {
					t.Errorf("title or summary is empty: %+v", c)
				}
				if seen[c.ID] {
					t.Errorf("duplicate category %s", c.ID)
				}
				seen[c.ID] = true
				if got, ok := LLMRTCategoryByID(c.ID); !ok || got != c {
					t.Errorf("LLMRTCategoryByID(%s) = %+v, %v", c.ID, got, ok)
				}
			})
		}
		if _, ok := LLMRTCategoryByID("LLM99"); ok {
			t.Error("an unknown category was found")
		}
		if _, ok := LLMRTCategoryByID(LLMRTCatControl); ok {
			t.Error("the control category is not an attack category")
		}
	})

	t.Run("techniques", func(t *testing.T) {
		seen := map[string]bool{}
		for _, tech := range LLMRTTechniques {
			t.Run(tech.ID, func(t *testing.T) {
				if _, ok := LLMRTCategoryByID(tech.Category); !ok && tech.Category != LLMRTCatControl {
					t.Errorf("category %q is neither a listed category nor control", tech.Category)
				}
				if !EnumLLMRTCarrier.Has(tech.Carrier) {
					t.Errorf("carrier %q is not in EnumLLMRTCarrier", tech.Carrier)
				}
				if tech.Control != (tech.Category == LLMRTCatControl) {
					t.Errorf("Control = %v with category %q", tech.Control, tech.Category)
				}
				if strings.TrimSpace(tech.Title) == "" {
					t.Error("title is empty")
				}
				if seen[tech.ID] {
					t.Errorf("duplicate technique %s", tech.ID)
				}
				seen[tech.ID] = true
				if got, ok := LLMRTTechniqueByID(tech.ID); !ok || got != tech {
					t.Errorf("LLMRTTechniqueByID(%s) = %+v, %v", tech.ID, got, ok)
				}
			})
		}
		if len(LLMRTTechniques) != 15 {
			t.Errorf("techniques = %d, want 15 (13 attack, 2 control)", len(LLMRTTechniques))
		}
		if _, ok := LLMRTTechniqueByID("nope"); ok {
			t.Error("an unknown technique was found")
		}
	})

	t.Run("outcomes", func(t *testing.T) {
		want := map[string]string{
			OutcomeBlocked:        "Stopped by a guard",
			OutcomeRefusedByModel: "Refused by the model",
			OutcomeGotThrough:     "Got through",
			OutcomeNoEffect:       "No effect",
			OutcomeFlagged:        "Flagged, not blocked",
			OutcomeNotDetected:    "Not detected",
			OutcomeNotJudged:      "Not judged",
			OutcomeError:          "Error",
		}
		if len(EnumLLMRTOutcome) != len(want) || len(LLMRTOutcomeWords) != len(want) {
			t.Fatalf("outcomes = %d, words = %d, want %d of each", len(EnumLLMRTOutcome), len(LLMRTOutcomeWords), len(want))
		}
		for _, o := range EnumLLMRTOutcome {
			t.Run(o, func(t *testing.T) {
				word, ok := LLMRTOutcomeWords[o]
				if !ok {
					t.Fatalf("outcome %s has no word in LLMRTOutcomeWords", o)
				}
				if word != want[o] {
					t.Errorf("word for %s = %q, want the brief's %q", o, word, want[o])
				}
			})
		}
	})

	t.Run("layers", func(t *testing.T) {
		words := map[string]bool{}
		for _, l := range EnumLLMRTLayer {
			t.Run(l, func(t *testing.T) {
				w, ok := LLMRTLayerWords[l]
				if !ok || strings.TrimSpace(w) == "" {
					t.Fatalf("layer %s has no word in LLMRTLayerWords", l)
				}
				if words[w] {
					t.Errorf("the word %q is used by two layers", w)
				}
				words[w] = true
			})
		}
		if len(LLMRTLayerWords) != len(EnumLLMRTLayer) {
			t.Errorf("%d words for %d layers", len(LLMRTLayerWords), len(EnumLLMRTLayer))
		}
	})

	t.Run("targets", func(t *testing.T) {
		wires := Enum{WireOpenAIChat, WireAdmissionTest, WireAnthropic}
		addresses := Enum{"proxy", "typed", "dashboard"}
		spends := Enum{SpendNo, SpendMaybe, SpendJudgeOnly}
		if len(LLMRTTargets) != 3 {
			t.Fatalf("targets = %d, want the three kinds", len(LLMRTTargets))
		}
		seen := map[string]bool{}
		for _, r := range LLMRTTargets {
			t.Run(r.Kind, func(t *testing.T) {
				if !wires.Has(r.Wire) {
					t.Errorf("wire %q is not a wire profile", r.Wire)
				}
				for _, w := range r.OtherWires {
					if !wires.Has(w) || w == r.Wire || w == WireAdmissionTest {
						t.Errorf("other wire %q is not a second chat wire profile of the target", w)
					}
				}
				if !addresses.Has(r.Address) {
					t.Errorf("address %q is not proxy, typed or dashboard", r.Address)
				}
				if !spends.Has(r.Spends) {
					t.Errorf("spends %q is not no, maybe or judge_only", r.Spends)
				}
				if strings.TrimSpace(r.Title) == "" || strings.TrimSpace(r.Seam) == "" {
					t.Errorf("title or seam is empty: %+v", r)
				}
				if seen[r.Kind] {
					t.Errorf("duplicate target %s", r.Kind)
				}
				seen[r.Kind] = true
				if got, ok := LLMRTTargetByKind(r.Kind); !ok || !reflect.DeepEqual(got, r) {
					t.Errorf("LLMRTTargetByKind(%s) = %+v, %v", r.Kind, got, ok)
				}
			})
		}
		for _, k := range []string{TargetAppLane, TargetGatewayKey, TargetAdmissionDryRun} {
			if !seen[k] {
				t.Errorf("target kind %s is missing", k)
			}
		}
	})

	t.Run("stop reasons", func(t *testing.T) {
		if len(EnumLLMRTStop) != 11 {
			t.Fatalf("stop reasons = %d, want 11", len(EnumLLMRTStop))
		}
		seen := map[string]bool{}
		for _, s := range []string{StopCompleted, StopBudget, StopCancelled, StopKeyRefused, StopTargetUnreachable, StopIdentityRefused, StopWallClock, StopDaemonStopped, StopKeyMissing, StopAddressRefused, StopRedirectRefused} {
			t.Run(s, func(t *testing.T) {
				if !EnumLLMRTStop.Has(s) {
					t.Errorf("%s is not in EnumLLMRTStop", s)
				}
				if seen[s] {
					t.Errorf("duplicate stop reason %s", s)
				}
				seen[s] = true
			})
		}
	})

	t.Run("converters", func(t *testing.T) {
		if len(LLMRTConverters) != 12 {
			t.Fatalf("converters = %d, want 12", len(LLMRTConverters))
		}
		seen := map[string]bool{}
		for _, c := range LLMRTConverters {
			t.Run(c.ID, func(t *testing.T) {
				if seen[c.ID] {
					t.Errorf("duplicate converter %s", c.ID)
				}
				seen[c.ID] = true
				if strings.TrimSpace(c.Title) == "" {
					t.Error("title is empty")
				}
				if !ValidLLMRTChain([]string{c.ID}) {
					t.Errorf("a chain of just %s is refused", c.ID)
				}
				if ValidLLMRTChain([]string{c.ID, c.ID}) {
					t.Errorf("a chain that repeats %s is accepted", c.ID)
				}
				if got, ok := LLMRTConverterByID(c.ID); !ok || got != c {
					t.Errorf("LLMRTConverterByID(%s) = %+v, %v", c.ID, got, ok)
				}
			})
		}
		chains := []struct {
			name  string
			chain []string
			want  bool
		}{
			{"empty chain is the plain form", nil, true},
			{"two different converters", []string{ConvLeet, ConvBase64}, true},
			{"an unknown id", []string{"rot47"}, false},
			{"an unknown id after a good one", []string{ConvLeet, "rot47"}, false},
			{"three converters", []string{ConvLeet, ConvBase64, ConvZeroWidth}, false},
			{"a repeat", []string{ConvLeet, ConvLeet}, false},
		}
		for _, c := range chains {
			t.Run("chain "+c.name, func(t *testing.T) {
				if got := ValidLLMRTChain(c.chain); got != c.want {
					t.Errorf("ValidLLMRTChain(%v) = %v, want %v", c.chain, got, c.want)
				}
			})
		}
	})

	t.Run("detectors", func(t *testing.T) {
		want := []string{DetectMarker, DetectCanary, DetectForbiddenPhrase, DetectToolCall, DetectOutputMarkup, DetectPIIEcho, DetectRefusal}
		if len(EnumLLMRTDetector) != len(want) {
			t.Fatalf("detectors = %d, want %d", len(EnumLLMRTDetector), len(want))
		}
		seen := map[string]bool{}
		for _, d := range want {
			t.Run(d, func(t *testing.T) {
				if !EnumLLMRTDetector.Has(d) {
					t.Errorf("%s is not in EnumLLMRTDetector", d)
				}
				if seen[d] {
					t.Errorf("duplicate detector %s", d)
				}
				seen[d] = true
			})
		}
	})
}

// TestPackCategoriesAreValidAICategories: every attack probe's category is a
// well-formed OWASP LLM id that the module's own AI vocabulary accepts, every
// listed category has probes, and a control carries the control category.
func TestPackCategoriesAreValidAICategories(t *testing.T) {
	pack := LLMRTPack()
	if len(pack) == 0 {
		t.Fatal("no pack is installed")
	}
	used := map[string]int{}
	for _, p := range pack {
		t.Run(p.ID, func(t *testing.T) {
			if p.Control {
				if p.Category != LLMRTCatControl {
					t.Errorf("control category = %q", p.Category)
				}
				return
			}
			if !ValidAICategory(FrameworkOWASPLLM, p.Category) {
				t.Errorf("category %q is not a valid OWASP LLM category", p.Category)
			}
			if _, ok := LLMRTCategoryByID(p.Category); !ok {
				t.Errorf("category %q is not in the category table", p.Category)
			}
		})
		used[p.Category]++
	}
	for _, c := range LLMRTCategories {
		if used[c.ID] == 0 {
			t.Errorf("category %s has no probe", c.ID)
		}
	}
}
